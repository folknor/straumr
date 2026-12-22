//! Blocking and polling drivers for the sans-IO handshake.
use crate::{Error, Handshake, Result, Step, handshake::HANDSHAKE_READ_SIZE};
use std::io::{self, Read, Write};

/// Where a driver stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Open,
    Reconnect,
}

pub(crate) fn handshake_io_error(error: io::Error) -> Error {
    // TLS to the proxy names a timeout that has ended it by another kind.
    let said = straumr_tls::transport_error(&error).unwrap_or(&error);
    match said.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout,
        _ => Error::Io(error),
    }
}

pub(crate) fn poll_drive(
    handshake: &mut Handshake,
    flushed: &mut bool,
    // What the stream's own error is. `write` says it of its own.
    failed: impl Fn(io::Error) -> Error,
    mut write: impl FnMut(&[u8], bool) -> std::task::Poll<Result<usize>>,
    mut flush: impl FnMut() -> std::task::Poll<io::Result<()>>,
    mut read: impl FnMut(&mut [u8]) -> std::task::Poll<io::Result<usize>>,
    mut received: impl FnMut(bool),
) -> std::task::Poll<Result<Progress>> {
    use std::task::{Poll, ready};
    let mut buf = [0; HANDSHAKE_READ_SIZE];
    loop {
        match handshake.step() {
            Step::Failed => return Poll::Ready(Err(Error::Misuse(crate::Misuse::OutOfOrder))),
            Step::Open => return Poll::Ready(Ok(Progress::Open)),
            Step::Reconnect => return Poll::Ready(Ok(Progress::Reconnect)),
            Step::Send(bytes) => match ready!(write(bytes, handshake.holds_secret())) {
                Ok(0) => return Poll::Ready(Err(handshake.eof())),
                Ok(n) => {
                    handshake.sent(n);
                    *flushed = false;
                }
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                if !*flushed {
                    match ready!(flush()) {
                        Ok(()) => *flushed = true,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Poll::Ready(Err(failed(e))),
                    }
                    continue;
                }
                let max = max.min(buf.len());
                match ready!(read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        // Only a whole reply says anything about the password:
                        // a broken reply, a misdriven handshake or a bug does not.
                        received(match &result {
                            Ok(()) => !matches!(handshake.step(), Step::Receive(_)),
                            Err(e) => !matches!(
                                e,
                                Error::Protocol(_) | Error::Misuse(_) | Error::Internal(_)
                            ),
                        });
                        result?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(failed(e))),
                }
            }
        }
    }
}

/// Run a handshake over a stream the caller owns. On `Open` the stream is the
/// tunnel and nothing of it has been read. Time limits are the stream's.
pub fn drive(io: &mut (impl Read + Write), handshake: &mut Handshake) -> Result<Progress> {
    use std::{cell::RefCell, task::Poll};
    let io = RefCell::new(io);
    let mut flushed = true;
    match poll_drive(
        handshake,
        &mut flushed,
        handshake_io_error,
        |bytes, _| Poll::Ready(io.borrow_mut().write(bytes).map_err(handshake_io_error)),
        || Poll::Ready(io.borrow_mut().flush()),
        |buf| Poll::Ready(io.borrow_mut().read(buf)),
        |_| {},
    ) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("blocking IO always returns Ready"),
    }
}
