//! Caller-driven SSH over a connected Tokio stream. Supply the clock that
//! produced the connection deadline, typically [straumr_host::TokioClock].
//! Keep its runtime running while driving the connection.
//!
//! Dropping a handshake or maintenance future parks the connection. The
//! client retains partial packets and read-ahead. No task drives it while
//! parked, and its original absolute deadlines still apply on resumption.
pub use crate::pump::{Error, Progress};
use crate::{
    exchange::{Evidence, Exchange},
    pump::{Core, Initial, Port, Pump, Result},
    settings::Server,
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

/// One connected stream through encrypted acceptance of ssh-userauth.
pub struct Client<'a, S, R = OsRng> {
    stream: S,
    clock: Shared<dyn Clock>,
    pump: Option<Pump<Initial<'a, R>, ()>>,
}

impl<'a, S: AsyncRead + AsyncWrite + Unpin> Client<'a, S> {
    /// Resolve trust before any I/O. Use operating system entropy.
    pub fn start(
        stream: S,
        clock: impl Into<Shared<dyn Clock>>,
        trust: &'a HostTrust,
        server: &Server,
        connection: Deadline,
    ) -> Result<Self> {
        Self::with_rng(stream, clock, trust, server, connection, OsRng)
    }
}

impl<'a, S: AsyncRead + AsyncWrite + Unpin, R: CryptoRng> Client<'a, S, R> {
    pub fn with_rng(
        stream: S,
        clock: impl Into<Shared<dyn Clock>>,
        trust: &'a HostTrust,
        server: &Server,
        connection: Deadline,
        rng: R,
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
            pump: Some(Pump::new(Initial {
                exchange,
                rng,
                connection,
            })),
        })
    }

    pub fn evidence(&self) -> Option<Evidence<'_>> {
        self.pump.as_ref()?.core.exchange.evidence()
    }

    /// Earliest required wake while parked. Never after service acceptance.
    pub fn next_deadline(&self) -> Result<Deadline> {
        let pump = self.pump.as_ref().ok_or(Error::Closed)?;
        if self.evidence().is_some() {
            return Ok(Deadline::Never);
        }
        pump.next(time::now(self.clock.as_ref()))
    }

    /// Stop at the first progress, service acceptance or caller deadline.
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
        until
            .passed(alarm.reading())
            .ok_or(WaitError::ForeignClock)?;
        if self.evidence().is_some() {
            return Ok(Progress::Ready);
        }
        poll_fn(|cx| {
            // Restore only after a successful poll. Unwinding through a
            // transport with unknown delivery must never allow a retry.
            let mut pump = self.pump.take().ok_or(Error::Closed)?;
            let mut port = Socket {
                stream: &mut self.stream,
                alarm: &mut alarm,
                cx: Context::from_waker(cx.waker()),
            };
            let result = port.drive(&mut pump, cx, until, handshake)?;
            self.pump = Some(pump);
            result.map(Ok)
        })
        .await
    }
}

struct Socket<'a, 'cx, S> {
    stream: &'a mut S,
    alarm: &'a mut Alarm,
    cx: Context<'cx>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Socket<'_, '_, S> {
    fn drive<C: Core<()>>(
        &mut self,
        pump: &mut Pump<C, ()>,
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

impl<S: AsyncRead + AsyncWrite + Unpin> Port<()> for Socket<'_, '_, S> {
    fn reading(&self) -> Reading {
        self.alarm.reading()
    }

    fn read(&mut self, waits: &Deadlines, bytes: &mut [u8], _: bool) -> Result<Poll<(usize, ())>> {
        let mut buf = ReadBuf::new(bytes);
        let read = self.attempt(waits, |s, cx| s.poll_read(cx, &mut buf))?;
        Ok(read.map(|()| (buf.filled().len(), ())))
    }

    fn write(
        &mut self,
        waits: &Deadlines,
        bytes: &[u8],
        possible: usize,
        _: bool,
    ) -> Result<Poll<usize>> {
        debug_assert_eq!(possible, 0);
        self.attempt(waits, |s, cx| s.poll_write(cx, bytes))
    }

    fn settled(&mut self, confirmed: usize) {
        debug_assert_eq!(confirmed, 0);
    }

    fn flush(&mut self, waits: &Deadlines, _: bool) -> Result<Poll<()>> {
        self.attempt(waits, S::poll_flush)
    }
}

#[cfg(test)]
mod tests;
