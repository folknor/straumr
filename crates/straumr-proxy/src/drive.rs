//! Blocking and polling drivers for the sans-IO handshake.
use crate::{Error, Handshake, Result, Step, tuning::handshake::HANDSHAKE_READ_SIZE};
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
    fn heard(&mut self, evidence: crate::Observation) -> Result<()>;
}

fn interrupted<T>(result: &Result<T>) -> bool {
    matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted)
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
                Ok(n) => handshake.sent(n)?,
                result if interrupted(&result) => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Flush => match ready!(line.flush()) {
                Ok(()) => handshake.flushed()?,
                result if interrupted(&result) => {}
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                let max = max.min(buf.len());
                match ready!(line.read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        let heard = line.heard(handshake.observation());
                        result.and(heard)?;
                    }
                    result if interrupted(&result) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Step::Login => {
                ready!(line.before_login(handshake))?;
                let result = handshake.log_in();
                let heard = line.heard(handshake.observation());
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
        if straumr_time::is_deferred(&error) {
            return Error::NotReady(error);
        }
        match (error.kind(), during) {
            (io::ErrorKind::WouldBlock, _) => Error::NotReady(error),
            (kind, During::Read) if straumr_time::terminal_timeout(kind).is_some() => {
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
    fn heard(&mut self, _: crate::Observation) -> Result<()> {
        Ok(())
    }
}

/// Run a handshake over a stream the caller owns. On `Open` the stream is the
/// tunnel and nothing of it has been read.
///
/// Time limits are the stream's. If that for a read runs out, or a non-blocking
/// stream is not ready, that is [`Error::NotReady`], and the next call goes on where
/// this one stopped. A write or flush signals a timeout with `WouldBlock` alone, as a
/// [`TlsStream`](straumr_tls::TlsStream) does, and its `output_owed` tells whether it
/// waits to write while it is read from. If the stream defers any of these operations
/// ([`straumr_time::is_deferred`]), `drive` also returns [`Error::NotReady`]. Resume
/// on a later turn. Every other error except an interruption ends the handshake.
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

#[test]
fn a_deferred_operation_returns_control_and_keeps_its_step() {
    struct Stream {
        attempt: u8,
        reply: &'static [u8],
    }

    impl Stream {
        fn next_attempt(&mut self) -> u8 {
            self.attempt += 1;
            self.attempt
        }
    }

    impl Write for Stream {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self.next_attempt() {
                1 => Err(straumr_time::deferred()),
                2 => Ok(bytes.len()),
                _ => panic!("repeated a completed write"),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self.next_attempt() {
                3 => Err(straumr_time::deferred()),
                4 => Ok(()),
                _ => panic!("flush out of turn"),
            }
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.next_attempt() {
                5 => Err(straumr_time::deferred()),
                6.. => self.reply.read(buf),
                _ => panic!("read out of turn"),
            }
        }
    }

    let proxy = crate::Proxy::parse("http://p").unwrap();
    let target = crate::Target::parse("https://o.x/").unwrap();
    let mut handshake = Handshake::new(&proxy, &target).unwrap();
    let mut stream = Stream {
        attempt: 0,
        reply: b"HTTP/1.1 200 OK\r\n\r\n",
    };
    for attempt in [1, 3, 5] {
        assert!(matches!(
            drive(&mut stream, &mut handshake),
            Err(Error::NotReady(e)) if straumr_time::is_deferred(&e)
        ));
        assert_eq!(stream.attempt, attempt);
    }
    assert_eq!(drive(&mut stream, &mut handshake).unwrap(), Progress::Open);
}

#[test]
fn other_errors_and_write_timeouts_still_end_the_handshake() {
    for error in [
        io::ErrorKind::Other.into(),
        io::Error::other(straumr_time::deferred()),
        io::ErrorKind::TimedOut.into(),
    ] {
        assert!(matches!(
            Plain::<()>::failed(error, During::Write),
            Error::Io(_)
        ));
    }
}
