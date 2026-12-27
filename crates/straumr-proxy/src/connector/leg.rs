//! One connection of a handshake with a proxy.
use super::{
    attempt::{Attempt, AttemptProgress},
    tunnel::Inner,
    verdict::Reach,
};
use crate::{
    ConnectStep, Error, Handshake, Result,
    drive::{Line, Progress, poll_drive},
    logins::Permit,
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

/// Drive this leg until the tunnel opens or the proxy asks for a fresh connection.
/// `admit` gets a permit if the login turns out to need one that is not there.
pub(super) async fn negotiate<F: Future<Output = Result<Option<Permit>>>>(
    io: &mut Inner,
    handshake: &mut Handshake,
    seen: &AttemptProgress,
    permit: &mut Option<Permit>,
    admit: impl FnOnce() -> F,
) -> Result<Progress> {
    let mut started = false;
    let mut admission = std::pin::pin!(async { admit().await });
    let mut asked = permit.is_some();
    std::future::poll_fn(|cx| {
        let mut leg = Leg {
            io: &mut *io,
            cx,
            attempt: &seen.attempt,
            seen,
            permit: &mut *permit,
            admission: admission.as_mut(),
            asked: &mut asked,
            started: &mut started,
        };
        poll_drive(handshake, &mut leg)
    })
    .await
}

struct Leg<'a, 'c, F> {
    io: &'a mut Inner,
    cx: &'a mut Context<'c>,
    attempt: &'a Attempt,
    seen: &'a AttemptProgress,
    permit: &'a mut Option<Permit>,
    admission: Pin<&'a mut F>,
    /// Whether that was waited for already, or is not needed.
    asked: &'a mut bool,
    /// Whether the message to write was begun.
    started: &'a mut bool,
}
/// Only the stream's own errors are of the proxy's TLS. An error of a login
/// provider can look the same and is about something else. No kind asks for a
/// second try: what waits here is pending, so an error is the stream's end.
fn broken(over_tls: bool) -> impl Fn(io::Error) -> Error {
    move |error| match straumr_tls::tls::Error::of(&error) {
        // An end that is only not announced is that of the connection.
        Some(tls) if over_tls && *tls != straumr_tls::tls::Error::Truncated => Error::ProxyTls {
            source: error,
            fault: crate::ProxyTlsFault::Handshake,
        },
        _ => Error::Io(error),
    }
}
impl<F: Future<Output = Result<Option<Permit>>>> Line for Leg<'_, '_, F> {
    fn write(&mut self, bytes: &[u8], credentials: bool) -> Poll<Result<usize>> {
        if std::mem::replace(self.started, true) {
            self.attempt.go_on()?;
        } else {
            self.attempt.start_message()?;
        }
        let broken = broken(self.io.is_tls());
        let (io, cx) = (&mut *self.io, &mut *self.cx);
        let write = || Pin::new(io).poll_write(cx, bytes).map_err(broken);
        match self.permit {
            Some(permit) if credentials => permit.poll_send(write),
            _ => write(),
        }
    }
    fn flush(&mut self) -> Poll<Result<()>> {
        // TLS can still hold the message, which goes out with this.
        self.attempt.go_on()?;
        let broken = broken(self.io.is_tls());
        Pin::new(&mut *self.io).poll_flush(self.cx).map_err(broken)
    }
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>> {
        let broken = broken(self.io.is_tls());
        let read = Pin::new(&mut *self.io).poll_read(self.cx, buf);
        // Before anything is made of it: whoever judges the attempt meanwhile has to know.
        if matches!(read, Poll::Ready(Ok(n)) if n > 0) {
            self.seen.reach.advance(Reach::Answered);
        }
        read.map_err(broken)
    }
    fn before_login(&mut self, handshake: &mut Handshake) -> Poll<Result<()>> {
        self.attempt.start(ConnectStep::Login)?;
        if handshake.needs_credentials() {
            if !*self.asked {
                *self.permit = std::task::ready!(self.admission.as_mut().poll(self.cx))?;
                *self.asked = true;
                if let Some(permit) = self.permit {
                    handshake.share(permit.nonces());
                }
                // That can have taken a while.
                self.attempt.start(ConnectStep::Login)?;
            }
            if let Some(permit) = self.permit {
                permit.check()?;
            }
        }
        Poll::Ready(Ok(()))
    }
    fn heard(&mut self, handshake: &mut Handshake, settled: bool) -> Result<()> {
        *self.started = false;
        self.seen.answered();
        // Before anything else can fail or wait: other attempts have to know.
        if let Some(permit) = self.permit {
            if settled {
                permit.answered();
            }
            if let Some(news) = handshake.news() {
                permit.record(news);
            }
            // Only the origin is waited for now. Without a password there is no
            // verdict that would end the turn.
            if handshake.past_login() {
                permit.pass_turn();
            }
        }
        // For the rest of a reply it is the proxy that is waited for again.
        let resumed = matches!(handshake.step(), crate::Step::Receive(_));
        if resumed {
            if self.attempt.step() == ConnectStep::Login {
                self.attempt.start_message()?;
            } else {
                // One last poll can finish an outstanding read, but a
                // continuously readable stream must not outrun the timer.
                self.attempt.go_on()?;
            }
        }
        Ok(())
    }
}
