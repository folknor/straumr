//! Caller-driven SSH over one connected, bounded stream.
pub use crate::pump::{Error, Progress};
use crate::{
    exchange::{Evidence, Exchange},
    pump::{Core, Initial, Port, Pump, Result},
    settings::Server,
    trust::HostTrust,
    wait::{Blocking, Deadlines, WaitError},
};
use std::{
    io,
    task::{Context, Poll, Waker},
    time::Duration,
};
use straumr_base::{
    IoCause,
    entropy::OsRng,
    time::{self, Cutoff, Deadline, Reading},
};
use straumr_crypto::rng::CryptoRng;
use straumr_host::stream::{
    self, AfterRead, AfterWrite, Bound, BoundedIo, Budget, Exchanged, Look, Operation, Step,
    WritePolicy, transport::Pacing,
};

/// Owns the connected stream, authenticated transport and any read-ahead.
/// The current stopping point is encrypted acceptance of ssh-userauth.
pub struct Client<'a, S, R = OsRng> {
    port: Socket<S>,
    pump: Option<Pump<Initial<'a, R>, ()>>,
}

impl<'a, S: BoundedIo> Client<'a, S> {
    pub fn start(
        stream: Blocking<S>,
        trust: &'a HostTrust,
        server: &Server,
        connection: Deadline,
    ) -> Result<Self> {
        Self::with_rng(stream, trust, server, connection, OsRng)
    }
}

impl<'a, S: BoundedIo, R: CryptoRng> Client<'a, S, R> {
    pub fn with_rng(
        stream: Blocking<S>,
        trust: &'a HostTrust,
        server: &Server,
        connection: Deadline,
        rng: R,
    ) -> Result<Self> {
        let port = Socket::new(stream);
        let now = port.reading();
        if connection.passed(now).ok_or(WaitError::ForeignClock)? {
            return Err(Error::ConnectionTimeout);
        }
        let exchange = Exchange::start(trust, server, now)?;
        Ok(Self {
            port,
            pump: Some(Pump::new(Initial {
                exchange,
                rng,
                connection,
            })),
        })
    }

    /// Earliest required wake while parked. Never after service acceptance.
    pub fn next_deadline(&self) -> Result<Deadline> {
        let pump = self.pump.as_ref().ok_or(Error::Closed)?;
        if self.evidence().is_some() {
            return Ok(Deadline::Never);
        }
        pump.next(self.port.reading())
    }

    /// Run until progress, service acceptance, or the caller's absolute end.
    /// A caller deadline leaves the connection resumable. Protocol and
    /// transport failures, including unwinding through a call, end it.
    pub fn maintain(&mut self, until: Deadline) -> Result<Progress> {
        if !self.port.stream.clock().accepts(until) {
            return Err(WaitError::ForeignClock.into());
        }
        if self.evidence().is_some() {
            return Ok(Progress::Ready);
        }
        let mut pump = self.pump.take().ok_or(Error::Closed)?;
        let result = self.port.drive(&mut pump, until)?;
        // A wait, a transport call or local verification can consume the
        // remaining budget. Do not expose acceptance until time is checked.
        pump.core
            .advance(self.port.reading(), &mut Context::from_waker(Waker::noop()))?;
        self.pump = Some(pump);
        Ok(result)
    }

    pub fn evidence(&self) -> Option<Evidence<'_>> {
        self.pump.as_ref()?.core.exchange.evidence()
    }

    /// Finish the exchange within the original connection and phase budgets.
    pub fn handshake(&mut self) -> Result<Evidence<'_>> {
        while self.maintain(Deadline::Never)? != Progress::Ready {}
        self.evidence().ok_or(Error::Closed)
    }
}

struct Socket<S> {
    stream: Blocking<S>,
    read: Operation,
    write: Operation,
    read_probe: Operation,
    write_probe: Operation,
    blocked: Option<IoCause>,
    mode: Mode,
    interrupted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Exchange,
    Slice,
}

impl<S: BoundedIo> Socket<S> {
    fn new(stream: Blocking<S>) -> Self {
        Self {
            stream,
            read: Operation::default(),
            write: Operation::default(),
            read_probe: Operation::default(),
            write_probe: Operation::default(),
            blocked: None,
            mode: Mode::Normal,
            interrupted: false,
        }
    }

    fn drive<C: Core<()>>(&mut self, pump: &mut Pump<C, ()>, until: Deadline) -> Result<Progress> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut budget = Budget::default();
        self.mode = Mode::Normal;
        loop {
            self.blocked = None;
            self.interrupted = false;
            if let Poll::Ready(progress) = pump.step(self, &mut cx, until, false)? {
                return Ok(progress);
            }
            if self.interrupted {
                budget.retry()?;
                continue;
            }
            let Some(no_room) = self.blocked.take() else {
                // A bound ended a call. Recheck time before resuming.
                continue;
            };
            self.mode = Mode::Exchange;
            let end = stream::exchange(&no_room, |look| {
                self.interrupted = false;
                match pump.step(self, &mut cx, until, look == Look::ReadOnly) {
                    Ok(Poll::Pending) if self.interrupted => Step::Interrupted,
                    Ok(Poll::Pending) => Step::Blocked,
                    Ok(Poll::Ready(p)) => Step::Done(Ok(p)),
                    Err(e) => Step::Done(Err(e)),
                }
            });
            self.blocked = None;
            self.mode = Mode::Normal;
            match end {
                Exchanged::Done(done) => return done,
                Exchanged::Failed(e) => return Err(Error::Io(e)),
                Exchanged::Deferred => return Err(stream::deferred().into()),
                Exchanged::NotNow(e) if self.read.resume_paced(&e) => {}
                // No two-way watch. Give the writer a short bounded wait,
                // then sample the reader again without waiting.
                Exchanged::NotNow(_) | Exchanged::Unable => self.mode = Mode::Slice,
            }
        }
    }

    fn output<T>(
        &mut self,
        waits: &Deadlines,
        probe: bool,
        work: impl FnOnce(&mut S) -> io::Result<T>,
    ) -> Result<Poll<T>> {
        let (stream, hard) = self.stream.for_call(waits)?;
        let slice = match self.mode {
            Mode::Normal if probe => Some(Duration::ZERO),
            Mode::Slice if probe => Some(Pacing::LAYERED.length()),
            _ => None,
        };
        let result = call(&mut self.write, &mut self.write_probe, hard, slice, || {
            work(stream)
        })?;
        match result {
            Ok(value) => Ok(Poll::Ready(value)),
            Err(e) => {
                match stream::after_write(&e) {
                    AfterWrite::Interrupted => self.interrupted = true,
                    AfterWrite::NoRoom => {
                        if !self.write.resume_paced(&e) {
                            if slice.is_some()
                                && !self.write_probe.resume(&e)
                                && self.mode == Mode::Slice
                            {
                                // The transport exhausted its own wait or an enclosing
                                // caller suspended it. Do not spin on an unmarked retry.
                                return Err(e.into());
                            }
                            if probe {
                                self.blocked = Some(e.into());
                            } else {
                                return Err(e.into());
                            }
                        }
                    }
                    AfterWrite::Final | AfterWrite::Deferred => return Err(e.into()),
                }
                Ok(Poll::Pending)
            }
        }
    }
}

// The zero wait must still permit an attempt. Nest that limit inside
// the real hard stop so the latter can forbid even the first write.
fn call<T>(
    op: &mut Operation,
    probe: &mut Operation,
    hard: Bound,
    slice: Option<Duration>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<io::Result<T>> {
    let short = slice.map(|length| Bound {
        cutoff: Cutoff::after(hard.cutoff.clock().clone(), length),
        write: WritePolicy::FinalAttempt,
        transport: hard.transport,
    });
    Ok(op.within(Some(hard), || probe.within(short, work))??)
}

impl<S: BoundedIo> Port<()> for Socket<S> {
    fn reading(&self) -> Reading {
        time::now(self.stream.clock().clock().as_ref())
    }

    fn read(
        &mut self,
        waits: &Deadlines,
        bytes: &mut [u8],
        probe: bool,
    ) -> Result<Poll<(usize, ())>> {
        let (stream, hard) = self.stream.for_call(waits)?;
        let slice = (probe && self.mode != Mode::Exchange).then_some(Duration::ZERO);
        let result = call(&mut self.read, &mut self.read_probe, hard, slice, || {
            stream.read(bytes)
        })?;
        match result {
            Ok(n) => Ok(Poll::Ready((n, ()))),
            Err(e) => {
                match stream::after_read(&e) {
                    AfterRead::Interrupted => self.interrupted = true,
                    AfterRead::NotReady if self.mode == Mode::Exchange => {}
                    AfterRead::NotReady if self.read.resume_paced(&e) => {}
                    AfterRead::NotReady if probe => {
                        self.read_probe.resume(&e);
                    }
                    AfterRead::NotReady
                    | AfterRead::Deferred
                    | AfterRead::Final
                    | AfterRead::Recalled
                    | AfterRead::NewsOfLoss => return Err(e.into()),
                }
                Ok(Poll::Pending)
            }
        }
    }
    fn write(
        &mut self,
        waits: &Deadlines,
        bytes: &[u8],
        possible: usize,
        probe: bool,
    ) -> Result<Poll<usize>> {
        debug_assert_eq!(possible, 0);
        self.output(waits, probe, |stream| stream.write(bytes))
    }
    fn settled(&mut self, confirmed: usize) {
        debug_assert_eq!(confirmed, 0);
    }
    fn flush(&mut self, waits: &Deadlines, probe: bool) -> Result<Poll<()>> {
        self.output(waits, probe, S::flush)
    }
}

#[cfg(test)]
mod tests;
