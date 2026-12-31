//! Blocking and polling drivers for the sans-IO handshake.
use crate::{
    Handshake, HandshakeError as Error, HandshakeResult as Result, Step,
    tuning::handshake::HANDSHAKE_READ_SIZE,
};
use std::{
    io::{self, Read, Write},
    task::{Poll, ready},
};
use straumr_host::{Retry, Way, blocking_retry};

/// Where a driver stopped. Only [`Open`](Self::Open) is a tunnel. Closed on
/// purpose, as [`Step`] is: whoever drives has to deal with every one.
#[must_use = "there is no tunnel yet unless this is `Open`"]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Progress<W = io::Error> {
    /// The same stream and handshake can be driven again.
    NotReady(W),
    Open,
    /// Go on with [`Handshake::reconnected`] and a fresh connection to the proxy.
    Reconnect,
}

impl<W> std::fmt::Debug for Progress<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotReady(_) => "NotReady(..)",
            Self::Open => "Open",
            Self::Reconnect => "Reconnect",
        })
    }
}

/// What a driver does its I/O and its waiting with.
pub(crate) trait Line<E: From<Error>> {
    /// `credentials`: these bytes are made of those of the proxy.
    fn write(&mut self, bytes: &[u8], credentials: bool) -> Poll<std::result::Result<usize, E>>;
    fn flush(&mut self) -> Poll<std::result::Result<(), E>>;
    fn read(&mut self, buf: &mut [u8]) -> Poll<std::result::Result<usize, E>>;
    /// Asked before each step of a login.
    fn before_login(&mut self, handshake: &mut Handshake) -> Poll<std::result::Result<(), E>>;
    /// After what the proxy said was heard, and after each step of a login.
    fn heard(&mut self, evidence: crate::Observation) -> std::result::Result<(), E>;
}

pub(crate) fn poll_drive<E: From<Error>>(
    handshake: &mut Handshake,
    line: &mut impl Line<E>,
) -> Poll<std::result::Result<Progress<std::convert::Infallible>, E>> {
    let result = ready!(advance(handshake, line));
    if result.is_err() {
        handshake.fail();
    }
    Poll::Ready(result)
}

fn advance<E: From<Error>>(
    handshake: &mut Handshake,
    line: &mut impl Line<E>,
) -> Poll<std::result::Result<Progress<std::convert::Infallible>, E>> {
    let mut buf = [0; HANDSHAKE_READ_SIZE];
    loop {
        handshake.before_write()?;
        match handshake.step() {
            Step::Failed => {
                return Poll::Ready(Err(Error::Misuse(crate::Misuse::OutOfOrder).into()));
            }
            Step::Open => return Poll::Ready(Ok(Progress::Open)),
            Step::Reconnect => return Poll::Ready(Ok(Progress::Reconnect)),
            Step::Send(bytes) => match ready!(line.write(bytes, handshake.sends_credentials())) {
                Ok(0) => {
                    return Poll::Ready(Err(Error::Io(io::ErrorKind::WriteZero.into()).into()));
                }
                Ok(n) => handshake.sent(n)?,
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Flush => match ready!(line.flush()) {
                Ok(()) => handshake.flushed()?,
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                let max = max.min(buf.len());
                match ready!(line.read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof().into())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        let heard = line.heard(handshake.observation());
                        result?;
                        heard?;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Step::Login => {
                ready!(line.before_login(handshake))?;
                let result = handshake.log_in();
                let heard = line.heard(handshake.observation());
                result?;
                heard?;
            }
        }
    }
}

struct Plain<S>(S, Option<io::Error>);
impl<S> Plain<S> {
    fn call<T>(
        &mut self,
        way: Way,
        mut op: impl FnMut(&mut S) -> io::Result<T>,
    ) -> Poll<Result<T>> {
        loop {
            let error = match op(&mut self.0) {
                Ok(value) => return Poll::Ready(Ok(value)),
                Err(error) => error,
            };
            if blocking_retry(&error, way) != Retry::Final {
                self.1 = Some(error);
                return Poll::Pending;
            }
            if error.kind() != io::ErrorKind::Interrupted {
                return Poll::Ready(Err(Error::Io(error)));
            }
        }
    }
}
impl<S: Read + Write> Line<Error> for Plain<&mut S> {
    fn write(&mut self, bytes: &[u8], _: bool) -> Poll<Result<usize>> {
        self.call(Way::Write, |io| io.write(bytes))
    }
    fn flush(&mut self) -> Poll<Result<()>> {
        self.call(Way::Write, Write::flush)
    }
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>> {
        self.call(Way::Read, |io| io.read(buf))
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
/// stream is not ready, that is [`Progress::NotReady`], and the next call goes on where
/// this one stopped. A write or flush signals a timeout with `WouldBlock` alone, as a
/// [`TlsStream`](straumr_tls::TlsStream) does, and its `output_owed` tells whether it
/// waits to write while it is read from. If the stream defers any of these operations
/// ([`straumr_host::is_deferred`]), `drive` also returns [`Progress::NotReady`]. Resume
/// on a later turn. Every other error except an interruption ends the handshake. On Unix that
/// includes a `TimedOut` of the system itself, which has given the connection up.
///
/// A call that is interrupted is made again at once, so the stream has to keep the time
/// across that. A `TcpStream` with timeouts does not: signals that come more often put
/// them off for ever. Hand over a [`TimedSocket`](crate::TimedSocket) in its place, which
/// is the tunnel afterwards.
pub fn drive(io: &mut (impl Read + Write), handshake: &mut Handshake) -> Result<Progress> {
    let mut plain = Plain(io, None);
    match poll_drive(handshake, &mut plain) {
        Poll::Ready(result) => result.map(|done| match done {
            Progress::Open => Progress::Open,
            Progress::Reconnect => Progress::Reconnect,
        }),
        Poll::Pending => Ok(Progress::NotReady(plain.1.expect("a deferred operation"))),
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
                1 => Err(straumr_host::deferred()),
                2 => Ok(bytes.len()),
                _ => panic!("repeated a completed write"),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self.next_attempt() {
                3 => Err(straumr_host::deferred()),
                4 => Ok(()),
                _ => panic!("flush out of turn"),
            }
        }
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.next_attempt() {
                5 => Err(straumr_host::deferred()),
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
            Ok(Progress::NotReady(e)) if straumr_host::is_deferred(&e)
        ));
        assert_eq!(stream.attempt, attempt);
    }
    assert!(matches!(
        drive(&mut stream, &mut handshake).unwrap(),
        Progress::Open
    ));
}

#[test]
fn other_errors_and_write_timeouts_still_end_the_handshake() {
    for error in [
        io::ErrorKind::Other.into(),
        io::Error::other(straumr_host::deferred()),
        io::ErrorKind::TimedOut.into(),
    ] {
        let mut error = Some(error);
        assert!(matches!(
            Plain((), None).call::<()>(Way::Write, |_| Err(error.take().unwrap())),
            Poll::Ready(Err(Error::Io(_)))
        ));
    }
}

/// The system says so once, and then only that the input has ended.
#[cfg(unix)]
#[test]
fn a_read_of_a_dead_connection_is_no_timeout() {
    struct Dead(i32);
    impl Write for Dead {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Read for Dead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(self.0))
        }
    }
    let code = if cfg!(target_os = "linux") { 110 } else { 60 };
    let proxy = crate::Proxy::parse("http://p").unwrap();
    let target = crate::Target::parse("https://o.x/").unwrap();
    let mut handshake = Handshake::new(&proxy, &target).unwrap();
    let ended = drive(&mut Dead(code), &mut handshake);
    let Err(Error::Io(error)) = ended else {
        panic!("{ended:?}")
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.raw_os_error(), Some(code));
    assert!(matches!(handshake.step(), Step::Failed));
}
