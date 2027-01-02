//! Caller-driven SSH over a connected Tokio stream. Supply the clock that
//! produced the connection deadline, typically [straumr_host::TokioClock].
//! Keep its runtime running while driving the connection.
//!
//! Dropping a handshake or maintenance future parks the connection. The
//! client retains partial packets and read-ahead. No task drives it while
//! parked, and its original absolute deadlines still apply on resumption.
pub use crate::pump::{Error, Progress};
use crate::{
    channel::Channel,
    exchange::{Evidence, Exchange},
    login::Identity,
    packet::{Accepted, Ledger},
    pump::{Connection, Core, Port, Pump, Result, Session},
    settings::{Login, Server},
    trust::HostTrust,
    wait::{Deadlines, WaitError},
};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use straumr_base::{
    Shared,
    entropy::OsRng,
    time::{self, Alarm, Clock, Deadline, Reading},
};
use straumr_crypto::rng::CryptoRng;
use straumr_host::stream::Budget;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One connected stream with one SFTP channel.
pub struct Client<S, R = OsRng, L: Ledger = ()> {
    stream: S,
    clock: Shared<dyn Clock>,
    ledger: L,
    pump: Connection<R, L::Mark>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// Resolve trust before any I/O. Use operating system entropy.
    pub fn start(
        stream: S,
        clock: impl Into<Shared<dyn Clock>>,
        trust: &HostTrust,
        server: &Server,
        connection: Deadline,
    ) -> Result<Self> {
        Self::with_rng(stream, clock, trust, server, connection, OsRng)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, R: CryptoRng> Client<S, R> {
    pub fn with_rng(
        stream: S,
        clock: impl Into<Shared<dyn Clock>>,
        trust: &HostTrust,
        server: &Server,
        connection: Deadline,
        rng: R,
    ) -> Result<Self> {
        Self::tracked(stream, clock, trust, server, connection, rng, ())
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, R: CryptoRng, L: Ledger> Client<S, R, L> {
    pub fn tracked(
        stream: S,
        clock: impl Into<Shared<dyn Clock>>,
        trust: &HostTrust,
        server: &Server,
        connection: Deadline,
        rng: R,
        ledger: L,
    ) -> Result<Self> {
        let clock = clock.into();
        let now = time::now(clock.as_ref());
        if connection.passed(now).ok_or(WaitError::ForeignClock)? {
            return Err(Error::ConnectionTimeout);
        }
        let exchange = Exchange::start(trust, server, now)?;
        Ok(Self {
            stream,
            clock,
            ledger,
            pump: Some(Pump::new(Session {
                read: Default::default(),
                retry: Deadline::Never,
                blocking: false,
                exchange,
                rng,
                connection,
            })),
        })
    }

    pub fn evidence(&self) -> Option<Evidence<'_>> {
        self.pump.as_ref()?.core.exchange.evidence()
    }

    fn exchange_mut(&mut self) -> Result<&mut Exchange<L::Mark>> {
        Ok(&mut self.pump.as_mut().ok_or(Error::Closed)?.core.exchange)
    }

    /// Successful setup, both closes, drained channel data and the final transport flush.
    pub fn finished(&self) -> bool {
        self.pump
            .as_ref()
            .is_some_and(|pump| pump.flushed() && pump.core.exchange.finished())
    }

    /// After the handshake, begin login and drive until the channel exists
    /// and [accepts the subsystem](Channel::ready).
    pub fn login(&mut self, plan: Login<Identity>) -> Result<()> {
        let now = time::now(self.clock.as_ref());
        let core = &mut self.pump.as_mut().ok_or(Error::Closed)?.core;
        core.exchange.advance(now, &mut core.rng)?;
        Ok(core.exchange.login(plan)?)
    }

    pub fn channel(&self) -> Option<&Channel<L::Mark>> {
        self.pump.as_ref()?.core.exchange.channel()
    }
    pub fn consume_data(&mut self, bytes: usize) -> Result<()> {
        Ok(self.exchange_mut()?.consume_data(bytes)?)
    }
    pub fn send(&mut self, bytes: &[u8]) -> Result<Accepted> {
        let now = time::now(self.clock.as_ref());
        let core = &mut self.pump.as_mut().ok_or(Error::Closed)?.core;
        core.exchange.advance(now, &mut core.rng)?;
        Ok(core.exchange.send(bytes, &mut core.rng)?)
    }
    pub fn renew(&mut self) -> Result<()> {
        Ok(self.exchange_mut()?.renew()?)
    }
    pub fn renewals(&self) -> Result<u64> {
        Ok(self
            .pump
            .as_ref()
            .ok_or(Error::Closed)?
            .core
            .exchange
            .renewals())
    }
    pub fn send_eof(&mut self) -> Result<()> {
        Ok(self.exchange_mut()?.send_eof()?)
    }
    pub fn close(&mut self) -> Result<()> {
        Ok(self.exchange_mut()?.close_channel()?)
    }
    /// Take the latest server-requested DEBUG display with control characters escaped.
    pub fn take_debug(&mut self) -> Result<Option<String>> {
        Ok(self.exchange_mut()?.take_debug())
    }
    /// Take the login banners received so far. Escape untrusted text before display.
    pub fn take_banners(&mut self) -> Result<Vec<(String, String)>> {
        Ok(self.exchange_mut()?.take_banners())
    }
    pub fn ledger(&mut self) -> &mut L {
        &mut self.ledger
    }

    /// Earliest required wake while parked. The handshake parks at service acceptance until login.
    pub fn next_deadline(&self) -> Result<Deadline> {
        let pump = self.pump.as_ref().ok_or(Error::Closed)?;
        if self.evidence().is_some() {
            return Ok(pump.core.connection);
        }
        pump.next(time::now(self.clock.as_ref()))
    }

    /// Stop at the first progress, application handoff ([`Progress::Ready`]) or caller deadline.
    pub async fn maintain(&mut self, until: Deadline) -> Result<Progress> {
        self.drive(until, false).await
    }

    /// Drive through service acceptance within the original budgets.
    pub async fn handshake(&mut self) -> Result<Evidence<'_>> {
        self.drive(Deadline::Never, true).await?;
        self.evidence().ok_or(Error::Closed)
    }

    async fn drive(&mut self, until: Deadline, handshake: bool) -> Result<Progress> {
        // The wait belongs to this future. Cancellation drops its timer too.
        let mut alarm = Alarm::off(self.clock.clone());
        poll_fn(|cx| self.poll_drive(cx, &mut alarm, until, Drive::Duplex { handshake })).await
    }

    /// Poll one maintenance turn with a caller-owned alarm on this client's
    /// clock. Retain it across pending polls and disarm it on cancellation.
    pub fn poll_maintain(
        &mut self,
        cx: &mut Context<'_>,
        alarm: &mut Alarm,
        until: Deadline,
    ) -> Poll<Result<Progress>> {
        self.poll_drive(cx, alarm, until, Drive::Duplex { handshake: false })
    }

    /// Try one input turn without writing or flushing queued output.
    /// Use an alarm on the same clock as for [`Self::poll_maintain`].
    /// A pending probe does not arm a timer for the next deadline.
    pub fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        alarm: &mut Alarm,
        until: Deadline,
    ) -> Poll<Result<Progress>> {
        self.poll_drive(cx, alarm, until, Drive::Input)
    }

    fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        alarm: &mut Alarm,
        until: Deadline,
        mode: Drive,
    ) -> Poll<Result<Progress>> {
        if !Shared::ptr_eq(&self.clock, alarm.cutoff().clock()) {
            return Poll::Ready(Err(WaitError::ForeignClock.into()));
        }
        until
            .passed(alarm.reading())
            .ok_or(WaitError::ForeignClock)?;
        if self.evidence().is_some() {
            return Poll::Ready(Ok(Progress::Ready));
        }

        // Restore only after a successful poll. Unwinding through a
        // transport with unknown delivery must never allow a retry.
        let mut pump = self.pump.take().ok_or(Error::Closed)?;
        let mut port = Socket {
            stream: &mut self.stream,
            ledger: &mut self.ledger,
            alarm,
            cx: Context::from_waker(cx.waker()),
        };
        let result = match mode {
            Drive::Duplex { handshake } => port.drive(&mut pump, cx, until, handshake)?,
            Drive::Input => pump.probe(&mut port, cx, until, true)?,
        };
        self.pump = Some(pump);
        result.map(Ok)
    }
}

#[derive(Clone, Copy)]
enum Drive {
    Input,
    Duplex { handshake: bool },
}

struct Socket<'a, 'cx, S, L> {
    ledger: &'a mut L,
    stream: &'a mut S,
    alarm: &'a mut Alarm,
    cx: Context<'cx>,
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Ledger> Socket<'_, '_, S, L> {
    fn drive<C: Core<L::Mark>>(
        &mut self,
        pump: &mut Pump<C, L::Mark>,
        cx: &mut Context<'_>,
        until: Deadline,
        handshake: bool,
    ) -> Result<Poll<Progress>> {
        let mut budget = Budget::default();
        while budget.spend() {
            let progress = pump.step(self, cx, until, false)?;
            let now = self.reading();
            match progress {
                Poll::Ready(Progress::Moved) if handshake => continue,
                Poll::Ready(_) => {
                    // Verification or a transport poll can spend the rest of
                    // the budget. Recheck before exposing progress.
                    pump.core.advance(now, cx)?;
                    return Ok(progress);
                }
                Poll::Pending => {
                    let end = pump
                        .next(now)?
                        .earlier(until)
                        .ok_or(WaitError::ForeignClock)?;
                    if self.alarm.poll_until(cx, end).is_pending() {
                        return Ok(Poll::Pending);
                    }
                }
            }
        }
        time::repoll(self.cx.waker());
        Ok(Poll::Pending)
    }

    fn attempt<T>(
        &mut self,
        waits: &Deadlines,
        poll: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Result<Poll<T>> {
        let now = self.reading();
        if waits
            .next(now)?
            .passed(now)
            .ok_or(WaitError::ForeignClock)?
        {
            return Ok(Poll::Pending);
        }
        match poll(Pin::new(&mut *self.stream), &mut self.cx) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                time::repoll(self.cx.waker());
                Ok(Poll::Pending)
            }
            Poll::Ready(result) => Ok(Poll::Ready(result?)),
            Poll::Pending => Ok(Poll::Pending),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Ledger> Port<L::Mark> for Socket<'_, '_, S, L> {
    fn reading(&self) -> Reading {
        self.alarm.reading()
    }

    fn read(
        &mut self,
        waits: &Deadlines,
        bytes: &mut [u8],
        _: bool,
    ) -> Result<Poll<(usize, L::Mark)>> {
        let mut buf = ReadBuf::new(bytes);
        let read = self.attempt(waits, |s, cx| s.poll_read(cx, &mut buf))?;
        Ok(read.map(|()| (buf.filled().len(), self.ledger.arrival())))
    }

    fn write(
        &mut self,
        waits: &Deadlines,
        bytes: &[u8],
        possible: usize,
        _: bool,
    ) -> Result<Poll<usize>> {
        self.ledger.offer(possible);
        self.attempt(waits, |s, cx| s.poll_write(cx, bytes))
    }

    fn packet(&mut self) {
        self.ledger.packet();
    }
    fn lost(&mut self) {
        self.ledger.lose();
    }
    fn settled(&mut self, confirmed: usize) {
        self.ledger.settle(confirmed);
    }

    fn flush(&mut self, waits: &Deadlines, _: bool) -> Result<Poll<()>> {
        self.attempt(waits, S::poll_flush)
    }
}

#[cfg(test)]
mod tests;
