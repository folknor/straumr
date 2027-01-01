//! One connection of a handshake with a proxy.
use super::{
    attempt::{AttemptProgress, RouteAttempt},
    tunnel::Inner,
};
use crate::drive::{Line, Progress, poll_drive};
use crate::error::{RouteError as Error, RouteResult as Result, RouteStep};
use crate::handshake::Handshake;
use crate::logins::Permit;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

/// Drive this leg until the tunnel opens or the proxy asks for a fresh connection.
/// `admit` gets a permit if the login turns out to need one that is not there.
pub(super) async fn negotiate<F: Future<Output = crate::error::HandshakeResult<Permit>>>(
    io: &mut Inner,
    handshake: &mut Handshake,
    seen: &AttemptProgress,
    permit: &mut Option<Permit>,
    admit: impl FnOnce() -> F,
) -> Result<Progress<std::convert::Infallible>> {
    let mut started = false;
    let mut admission = std::pin::pin!(async { admit().await });
    std::future::poll_fn(|cx| {
        let mut leg = Leg {
            io: &mut *io,
            cx,
            attempt: &seen.attempt,
            seen,
            permit: &mut *permit,
            admission: admission.as_mut(),
            started: &mut started,
        };
        poll_drive(handshake, &mut leg)
    })
    .await
}

struct Leg<'a, 'c, F> {
    io: &'a mut Inner,
    cx: &'a mut Context<'c>,
    attempt: &'a RouteAttempt,
    seen: &'a AttemptProgress,
    permit: &'a mut Option<Permit>,
    admission: Pin<&'a mut F>,
    /// Whether the message to write was begun.
    started: &'a mut bool,
}
/// Only the stream's own errors are of the proxy's TLS. An error of a login
/// provider can look the same and is about something else. No kind asks for a
/// second try: what waits here is pending, so an error is the stream's end.
fn broken(over_tls: bool) -> impl Fn(io::Error) -> Error {
    move |error| {
        if over_tls {
            super::proxy_tls::failure(error, super::proxy_tls::Stage::Established)
        } else {
            crate::error::HandshakeError::Io(error.into()).into()
        }
    }
}
impl<F: Future<Output = crate::error::HandshakeResult<Permit>>> Line<Error> for Leg<'_, '_, F> {
    fn write(&mut self, bytes: &[u8], credentials: bool) -> Poll<Result<usize>> {
        if std::mem::replace(self.started, true) {
            self.attempt.go_on()?;
        } else {
            self.attempt.start_message()?;
        }
        let broken = broken(self.io.is_tls());
        let (io, cx) = (&mut *self.io, &mut *self.cx);
        let write = || Pin::new(io).poll_write(cx, bytes).map_err(broken);
        if credentials {
            let permit = self
                .permit
                .as_mut()
                .ok_or(crate::error::HandshakeError::Internal(
                    crate::error::Invariant::LoginPlan,
                ))?;
            permit.poll_send(write)
        } else {
            write()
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
            self.seen.answered();
        }
        read.map_err(broken)
    }
    fn before_login(
        &mut self,
        handshake: &mut Handshake,
        needs_credentials: bool,
    ) -> Poll<Result<()>> {
        self.attempt.start(RouteStep::Login)?;
        if needs_credentials {
            let permit = match &mut *self.permit {
                Some(permit) => permit,
                slot @ None => {
                    let permit = std::task::ready!(self.admission.as_mut().poll(self.cx))?;
                    handshake.share(permit.nonces());
                    self.attempt.start(RouteStep::Login)?;
                    slot.insert(permit)
                }
            };
            permit.check()?;
        }
        Poll::Ready(Ok(()))
    }
    fn heard(&mut self, handshake: &Handshake) -> Result<()> {
        *self.started = false;
        // Before anything else can fail or wait: other attempts have to know.
        if let Some(permit) = self.permit {
            use crate::handshake::Observation;
            for fact in handshake.observations() {
                match fact {
                    Observation::Answered(_) => permit.answered(),
                    Observation::Judged(news) => permit.record(news),
                    // Without a password there is no verdict to end the turn.
                    Observation::PasswordDone => permit.pass_turn(),
                }
            }
        }
        // For the rest of a reply it is the proxy that is waited for again.
        if handshake.receiving() {
            if self.attempt.step() == RouteStep::Login {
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
