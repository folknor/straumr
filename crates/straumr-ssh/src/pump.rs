//! One bounded turn. The core chooses what may cross the wire. Ports
//! supply a clock, readiness and the evidence attached to a raw read.
use crate::{
    exchange::{self, Exchange, Turn},
    limits,
    packet::{Marked, Offer},
    wait::{Deadlines, WaitError},
};
use std::{
    io,
    num::NonZeroUsize,
    ops::Range,
    task::{Context, Poll},
};
use straumr_base::{
    IoCause, Transfer,
    time::{Deadline, Reading},
};
use straumr_crypto::rng::CryptoRng;

#[derive(Debug)]
pub enum Error {
    Protocol(exchange::Error),
    Wait(WaitError),
    Io(IoCause),
    ConnectionTimeout,
    Closed,
}

impl From<exchange::Error> for Error {
    fn from(e: exchange::Error) -> Self {
        Self::Protocol(e)
    }
}
impl From<WaitError> for Error {
    fn from(e: WaitError) -> Self {
        Self::Wait(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.into())
    }
}
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Ready hands control to the application. A duplex phase may accept input
/// with a packet outstanding. An exclusive write still permits one raw read.
pub(crate) enum Work<'a> {
    Ready,
    Input,
    Output(Offer<'a>),
}

pub(crate) trait Core<M: Clone> {
    fn advance(&mut self, now: Reading, cx: &mut Context<'_>) -> Result<()>;
    fn deadlines(&self) -> Deadlines;
    /// Whether input can also be consumed while output or its flush is pending.
    fn duplex(&self) -> bool;
    fn work(&mut self) -> Result<Work<'_>>;
    fn read_started(&mut self) {}
    fn boundary(&self) -> bool {
        false
    }
    fn input(&mut self, read: &Marked<'_, M>) -> Result<usize>;
    fn input_ended(&mut self) -> Result<()>;
}

pub(crate) struct Session<R, M> {
    pub exchange: Exchange<M>,
    pub read: exchange::ReadState,
    pub retry: Deadline,
    pub blocking: bool,
    pub rng: R,
    pub connection: Deadline,
}

impl<R: CryptoRng, M: Clone> Core<M> for Session<R, M> {
    fn advance(&mut self, now: Reading, cx: &mut Context<'_>) -> Result<()> {
        if self.connection.passed(now).ok_or(WaitError::ForeignClock)? {
            return Err(Error::ConnectionTimeout);
        }
        let signing = self.exchange.poll_session(now, cx, &mut self.rng)?;
        self.retry = if signing && self.blocking {
            Deadlines::signer_retry(now)
        } else {
            Deadline::Never
        };
        if self
            .exchange
            .channel()
            .is_some_and(crate::channel::Channel::ready)
        {
            self.connection = Deadline::Never;
        }
        Ok(())
    }
    fn deadlines(&self) -> Deadlines {
        Deadlines {
            phase: self.exchange.deadline(),
            signer: self.retry,
            connection: self.connection,
            ..Deadlines::default()
        }
    }
    fn duplex(&self) -> bool {
        !self.exchange.stalled() && self.exchange.duplex()
    }
    fn work(&mut self) -> Result<Work<'_>> {
        if self.exchange.stalled() {
            if self
                .exchange
                .channel()
                .is_some_and(|c| c.refused() && c.sent_close())
            {
                return Err(exchange::Error::SubsystemRefused.into());
            }
            return Ok(Work::Ready);
        }
        Ok(match self.exchange.turn(NonZeroUsize::MAX)? {
            Turn::Accepted(_) => Work::Ready,
            Turn::Input => Work::Input,
            Turn::Write(offer) => Work::Output(offer),
        })
    }
    fn boundary(&self) -> bool {
        self.exchange.at_boundary()
    }
    fn read_started(&mut self) {
        self.read = self.exchange.read_mark();
    }
    fn input(&mut self, read: &Marked<'_, M>) -> Result<usize> {
        Ok(self.exchange.input_marked(read, self.read, &mut self.rng)?)
    }
    fn input_ended(&mut self) -> Result<()> {
        Ok(self.exchange.input_ended()?)
    }
}

pub(crate) type Connection<R, M> = Option<Pump<Session<R, M>, M>>;

pub(crate) trait Port<M> {
    fn reading(&self) -> Reading;
    fn read(
        &mut self,
        waits: &Deadlines,
        bytes: &mut [u8],
        probe: bool,
    ) -> Result<Poll<(usize, M)>>;
    fn write(
        &mut self,
        waits: &Deadlines,
        bytes: &[u8],
        possible: usize,
        probe: bool,
    ) -> Result<Poll<usize>>;
    fn settled(&mut self, confirmed: usize);
    fn lost(&mut self);
    fn packet(&mut self) {}
    fn flush(&mut self, waits: &Deadlines, probe: bool) -> Result<Poll<()>>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// The driver made progress. Check the channel before driving again.
    Moved,
    /// The caller's deadline passed. The connection can be resumed.
    Deadline,
    /// Service acceptance, channel data awaiting consumption, or completed shutdown.
    Ready,
}

// Install before entering foreign I/O. An impossible count is as uncertain
// as a panic. Both paths abandon the packet and resolve the ledger together.
struct Writing<'a, M>(&'a mut dyn Port<M>, bool);

impl<M> Drop for Writing<'_, M> {
    fn drop(&mut self) {
        if !self.1 {
            self.0.lost();
        }
    }
}

pub(crate) struct Pump<C, M> {
    pub core: C,
    bytes: Box<[u8]>,
    pending: Option<(Range<usize>, M)>,
    eof: bool,
    flush: bool,
    prefer_read: bool,
}

impl<C: Core<M>, M: Clone> Pump<C, M> {
    pub fn new(core: C) -> Self {
        Self {
            core,
            bytes: vec![0; limits::READ_BUFFER].into_boxed_slice(),
            pending: None,
            eof: false,
            flush: false,
            prefer_read: false,
        }
    }

    pub fn flushed(&self) -> bool {
        !self.flush
    }

    pub fn next(&self, now: Reading) -> Result<Deadline> {
        Ok(self.core.deadlines().next(now)?)
    }

    fn consume(&mut self, port: &mut impl Port<M>) -> Result<()> {
        if let Some((range, mark)) = &mut self.pending {
            let read =
                Marked::new(&self.bytes[range.clone()], mark.clone()).ok_or(Error::Closed)?;
            let used = self.core.input(&read)?;
            if used == 0 || used > range.len() {
                return Err(Error::Closed);
            }
            if self.core.boundary() {
                port.packet();
            }
            range.start += used;
            if range.start == range.end {
                self.pending = None;
            }
        } else {
            self.eof = false;
            self.core.input_ended()?;
        }
        self.prefer_read = false;
        Ok(())
    }

    /// A single nonblocking turn can spend the remaining phase or connection
    /// budget even when the stream returns Pending.
    pub fn probe(
        &mut self,
        port: &mut impl Port<M>,
        cx: &mut Context<'_>,
        until: Deadline,
        read_only: bool,
    ) -> Result<Poll<Progress>> {
        let result = self.step(port, cx, until, read_only)?;
        self.core.advance(port.reading(), cx)?;
        Ok(result)
    }

    /// Pending holds no offer. A port must register both blocked directions
    /// before sleeping. A final read-only look must never start a write.
    pub fn step(
        &mut self,
        port: &mut impl Port<M>,
        cx: &mut Context<'_>,
        until: Deadline,
        read_only: bool,
    ) -> Result<Poll<Progress>> {
        let now = port.reading();
        let expired = until.passed(now).ok_or(WaitError::ForeignClock)?;
        self.core.advance(now, cx)?;
        let mut waits = self.core.deadlines();
        waits.next(now)?;
        waits.operation = waits
            .operation
            .earlier(until)
            .ok_or(WaitError::ForeignClock)?;
        if expired {
            return Ok(Poll::Ready(Progress::Deadline));
        }

        let buffered = self.pending.is_some() || self.eof;
        let moved = Poll::Ready(Progress::Moved);
        let duplex = self.core.duplex();
        // Alternate even when every write succeeds. The probe cannot wait
        // for input at the expense of output.
        if duplex && self.prefer_read {
            if buffered {
                self.consume(port)?;
                return Ok(moved);
            }
            if self.read(port, &waits, true)?.is_ready() {
                return Ok(moved);
            }
        }
        let probe = !buffered || duplex;
        if self.flush {
            if !read_only && port.flush(&waits, probe)?.is_ready() {
                self.flush = false;
                self.prefer_read = true;
                return Ok(moved);
            }
        } else {
            match self.core.work()? {
                Work::Ready => return Ok(Poll::Ready(Progress::Ready)),
                Work::Input if buffered => {
                    self.consume(port)?;
                    return Ok(moved);
                }
                Work::Input => return self.read(port, &waits, false),
                Work::Output(offer) if read_only => {
                    settle(offer, 0)?;
                }
                Work::Output(offer) => {
                    let len = offer.wire().len();
                    let mut writing = Writing(port, false);
                    let written = writing
                        .0
                        .write(&waits, offer.wire(), offer.possible(), probe)?;
                    let n = match written {
                        Poll::Pending => 0,
                        Poll::Ready(n) => n,
                    };
                    let confirmed = settle(offer, n)?;
                    writing.1 = true;
                    writing.0.settled(confirmed);
                    drop(writing);
                    if written.is_ready() {
                        if n == 0 {
                            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                        }
                        self.flush = n == len;
                        if self.flush {
                            port.packet();
                        }
                        self.prefer_read = true;
                        return Ok(moved);
                    }
                }
            }
        }
        if !buffered {
            return self.read(port, &waits, true);
        }
        if duplex {
            self.consume(port)?;
            return Ok(moved);
        }
        Ok(Poll::Pending)
    }

    fn read(
        &mut self,
        port: &mut impl Port<M>,
        waits: &Deadlines,
        probe: bool,
    ) -> Result<Poll<Progress>> {
        match port.read(waits, &mut self.bytes, probe)? {
            Poll::Pending => Ok(Poll::Pending),
            Poll::Ready((n, mark)) => {
                Transfer::Read
                    .check(self.bytes.len(), n)
                    .map_err(io::Error::from)?;
                if n == 0 {
                    self.eof = true;
                } else {
                    self.core.read_started();
                    self.pending = Some((0..n, mark));
                }
                self.prefer_read = true;
                Ok(Poll::Ready(Progress::Moved))
            }
        }
    }
}

fn settle(offer: Offer<'_>, count: usize) -> Result<usize> {
    let len = offer.wire().len();
    offer.settle(count).map_err(|_| {
        Error::from(io::Error::from(
            Transfer::Write
                .check(len, count)
                .expect_err("invalid write count"),
        ))
    })
}

#[cfg(test)]
mod tests;
