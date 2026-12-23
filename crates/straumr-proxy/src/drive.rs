//! Blocking and polling drivers for the sans-IO handshake.
use crate::{Error, Handshake, Result, Step, handshake::HANDSHAKE_READ_SIZE};
use std::{
    io::{self, Read, Write},
    task::{Poll, ready},
};

/// Where a driver stopped. Only [`Open`](Self::Open) is a tunnel. Closed on
/// purpose, as [`Step`] is: whoever drives has to deal with every one.
#[must_use = "there is no tunnel yet unless this is `Open`"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Open,
    /// Go on with [`Handshake::reconnected`] and a fresh connection to the proxy.
    Reconnect,
}

/// What an I/O error interrupted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum During {
    Read,
    /// A write or a flush.
    Write,
}

/// What a driver does its I/O and its waiting with.
pub(crate) trait Line {
    /// `credentials`: these bytes are made of those of the proxy.
    fn write(&mut self, bytes: &[u8], credentials: bool) -> Poll<Result<usize>>;
    fn flush(&mut self) -> Poll<Result<()>>;
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>>;
    /// Asked before each step of a login.
    fn before_login(&mut self, handshake: &mut Handshake) -> Poll<Result<()>>;
    /// After what the proxy said was heard, and after each step of a login.
    /// `settled`: it was a whole reply and the answer to that, if one is due, is
    /// ready.
    fn heard(&mut self, handshake: &mut Handshake, settled: bool) -> Result<()>;
}

fn interrupted<T>(result: &Result<T>) -> bool {
    matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted)
}

/// Whether a reply has been heard to its end. A broken reply, a misdriven
/// handshake or a bug says nothing about the password.
fn settled(result: &Result<()>, handshake: &Handshake) -> bool {
    match result {
        Ok(()) => !matches!(handshake.step(), Step::Receive(_) | Step::Login),
        Err(e) => !matches!(
            e,
            Error::Protocol(_) | Error::Misuse(_) | Error::Internal(_)
        ),
    }
}

/// Any error but [`Error::NotReady`] ends the handshake.
pub(crate) fn poll_drive(
    handshake: &mut Handshake,
    line: &mut impl Line,
) -> Poll<Result<Progress>> {
    let result = ready!(advance(handshake, line));
    if result
        .as_ref()
        .is_err_and(|e| !matches!(e, Error::NotReady(_)))
    {
        handshake.fail();
    }
    Poll::Ready(result)
}

fn advance(handshake: &mut Handshake, line: &mut impl Line) -> Poll<Result<Progress>> {
    let mut buf = [0; HANDSHAKE_READ_SIZE];
    loop {
        handshake.before_write()?;
        match handshake.step() {
            Step::Failed => return Poll::Ready(Err(Error::Misuse(crate::Misuse::OutOfOrder))),
            Step::Open => return Poll::Ready(Ok(Progress::Open)),
            Step::Reconnect => return Poll::Ready(Ok(Progress::Reconnect)),
            Step::Send(bytes) => match ready!(line.write(bytes, handshake.sends_credentials())) {
                Ok(0) => {
                    return Poll::Ready(Err(Error::Io(io::ErrorKind::WriteZero.into())));
                }
                Ok(n) => handshake.sent(n),
                result if interrupted(&result) => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Flush => match ready!(line.flush()) {
                Ok(()) => handshake.flushed(),
                result if interrupted(&result) => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                let max = max.min(buf.len());
                match ready!(line.read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        let settled = settled(&result, handshake);
                        let heard = line.heard(handshake, settled);
                        result.and(heard)?;
                    }
                    result if interrupted(&result) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Step::Login => {
                ready!(line.before_login(handshake))?;
                let result = handshake.log_in();
                let settled = settled(&result, handshake);
                let heard = line.heard(handshake, settled);
                result.and(heard)?;
            }
        }
    }
}

struct Plain<S>(S);
impl<S> Plain<S> {
    /// The outer kind counts. TLS names a timeout that has ended it by another
    /// kind, with the timeout below.
    fn failed(error: io::Error, during: During) -> Error {
        match (error.kind(), during) {
            (io::ErrorKind::WouldBlock, _) | (io::ErrorKind::TimedOut, During::Read) => {
                Error::NotReady(error)
            }
            _ => Error::Io(error),
        }
    }
}
impl<S: Read + Write> Line for Plain<&mut S> {
    fn write(&mut self, bytes: &[u8], _: bool) -> Poll<Result<usize>> {
        let written = self.0.write(bytes);
        Poll::Ready(written.map_err(|e| Self::failed(e, During::Write)))
    }
    fn flush(&mut self) -> Poll<Result<()>> {
        let flushed = self.0.flush();
        Poll::Ready(flushed.map_err(|e| Self::failed(e, During::Write)))
    }
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>> {
        let read = self.0.read(buf);
        Poll::Ready(read.map_err(|e| Self::failed(e, During::Read)))
    }
    fn before_login(&mut self, _: &mut Handshake) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn heard(&mut self, _: &mut Handshake, _: bool) -> Result<()> {
        Ok(())
    }
}

/// Run a handshake over a stream the caller owns. On `Open` the stream is the
/// tunnel and nothing of it has been read.
///
/// Time limits are the stream's. If that for a read runs out, or a non-blocking
/// stream is not ready, that is [`Error::NotReady`], and the next call goes on where
/// this one stopped. A write or flush says so with `WouldBlock` alone, as a
/// [`TlsStream`](straumr_tls::TlsStream) does, and its `output_owed` tells whether it
/// waits to write while it is read from. Every other error ends the handshake.
///
/// A call that is interrupted is made again at once, so the stream has to keep the time
/// across that. A `TcpStream` with timeouts does not: signals that come more often put
/// them off for ever. Hand over a [`TimedSocket`](crate::TimedSocket) in its place, which
/// is the tunnel afterwards.
pub fn drive(io: &mut (impl Read + Write), handshake: &mut Handshake) -> Result<Progress> {
    match poll_drive(handshake, &mut Plain(io)) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("blocking IO always returns Ready"),
    }
}
