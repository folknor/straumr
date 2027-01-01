//! Blocking and polling drivers for the sans-IO handshake.
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use crate::handshake::{Handshake, Step};
use crate::tuning::handshake::HANDSHAKE_READ_SIZE;
use std::{
    io::{self, Read, Write},
    task::{Poll, ready},
};
use straumr_base::Transfer;
use straumr_host::stream::{AfterRead, AfterWrite, after_read, after_write};

/// Why [`drive`] has stopped before the handshake was over, with the error of the stream. The next
/// call goes on in every case. Closed on purpose, as [`Progress`] is.
pub enum Suspended {
    /// A read has found no input in its time.
    Input(straumr_base::IoCause),
    /// A write or a flush has found no room in its time.
    Room(straumr_base::IoCause),
    /// The stream put the call off. Go on in a later turn, see [`straumr_host::stream::deferred`].
    Deferred(straumr_base::IoCause),
    /// The stream ended a read for a reason of its own, see [`straumr_host::stream::recalled`].
    Recalled(straumr_base::IoCause),
    /// The stream told of lost output in place of waiting, see [`straumr_host::stream::news_of_loss`].
    NewsOfLoss(straumr_base::IoCause),
}

impl Suspended {
    #[must_use]
    pub fn into_error(self) -> io::Error {
        match self {
            Self::Input(e)
            | Self::Room(e)
            | Self::Deferred(e)
            | Self::Recalled(e)
            | Self::NewsOfLoss(e) => e.into_io(),
        }
    }
}

/// The error can quote what somebody else wrote.
impl std::fmt::Debug for Suspended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Input(_) => "Input(..)",
            Self::Room(_) => "Room(..)",
            Self::Deferred(_) => "Deferred(..)",
            Self::Recalled(_) => "Recalled(..)",
            Self::NewsOfLoss(_) => "NewsOfLoss(..)",
        })
    }
}

/// Where a driver stopped. Only [`Open`](Self::Open) is a tunnel. Closed on
/// purpose, as [`Step`] is: whoever drives has to deal with every one.
#[must_use = "there is no tunnel yet unless this is `Open`"]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Progress<W = Suspended> {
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
    fn before_login(
        &mut self,
        handshake: &mut Handshake,
        needs_credentials: bool,
    ) -> Poll<std::result::Result<(), E>>;
    /// After what the proxy said was heard, and after each step of a login.
    fn heard(&mut self, handshake: &Handshake) -> std::result::Result<(), E>;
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
    fn read_buffer() -> [u8; HANDSHAKE_READ_SIZE] {
        [0; HANDSHAKE_READ_SIZE]
    }
    let mut buffer = None;
    loop {
        match handshake.step()? {
            Step::Failed => {
                return Poll::Ready(Err(Error::Misuse(crate::error::Misuse::OutOfOrder).into()));
            }
            Step::Open => return Poll::Ready(Ok(Progress::Open)),
            Step::Reconnect => return Poll::Ready(Ok(Progress::Reconnect)),
            Step::Send { bytes, disclosure } => {
                match ready!(line.write(bytes, disclosure == crate::auth::Disclosure::Password)) {
                    Ok(0) => {
                        return Poll::Ready(Err(Error::Io(io::ErrorKind::WriteZero.into()).into()));
                    }
                    Ok(n) => handshake.sent(n)?,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Step::Flush => match ready!(line.flush()) {
                Ok(()) => handshake.flushed()?,
                Err(e) => return Poll::Ready(Err(e)),
            },
            Step::Receive(max) => {
                let buf = buffer.get_or_insert_with(read_buffer);
                let max = max.min(buf.len());
                match ready!(line.read(&mut buf[..max])) {
                    Ok(0) => return Poll::Ready(Err(handshake.eof().into())),
                    Ok(n) => {
                        let result = handshake.received(&buf[..n]);
                        let heard = line.heard(handshake);
                        result?;
                        heard?;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Step::Login { needs_credentials } => {
                ready!(line.before_login(handshake, needs_credentials))?;
                let result = handshake.log_in();
                let heard = line.heard(handshake);
                result?;
                heard?;
            }
        }
    }
}

struct Plain<S>(S, Option<Suspended>);
/// Both repeat an interrupted call without a count. It can be a wait that a signal has cut short, which
/// nobody can tell from here, and the stream keeps the time. See [`drive`].
impl<S> Plain<S> {
    fn receive(&mut self, mut op: impl FnMut(&mut S) -> io::Result<usize>) -> Poll<Result<usize>> {
        loop {
            let error = match op(&mut self.0) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(error) => straumr_base::IoCause::from(error),
            };
            self.1 = Some(match after_read(&error) {
                AfterRead::Interrupted => continue,
                AfterRead::NotReady => Suspended::Input(error),
                AfterRead::Deferred => Suspended::Deferred(error),
                AfterRead::Recalled => Suspended::Recalled(error),
                AfterRead::NewsOfLoss => Suspended::NewsOfLoss(error),
                AfterRead::Final => return Poll::Ready(Err(Error::Io(error))),
            });
            return Poll::Pending;
        }
    }
    fn send<T>(&mut self, mut op: impl FnMut(&mut S) -> io::Result<T>) -> Poll<Result<T>> {
        loop {
            let error = match op(&mut self.0) {
                Ok(value) => return Poll::Ready(Ok(value)),
                Err(error) => straumr_base::IoCause::from(error),
            };
            self.1 = Some(match after_write(&error) {
                AfterWrite::Interrupted => continue,
                AfterWrite::NoRoom => Suspended::Room(error),
                AfterWrite::Deferred => Suspended::Deferred(error),
                AfterWrite::Final => return Poll::Ready(Err(Error::Io(error))),
            });
            return Poll::Pending;
        }
    }
}
impl<S: Read + Write> Line<Error> for Plain<&mut S> {
    fn write(&mut self, bytes: &[u8], _: bool) -> Poll<Result<usize>> {
        self.send(|io| Transfer::Write.count(bytes.len(), io.write(bytes)))
    }
    fn flush(&mut self) -> Poll<Result<()>> {
        self.send(Write::flush)
    }
    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize>> {
        self.receive(|io| Transfer::Read.count(buf.len(), io.read(buf)))
    }
    fn before_login(&mut self, _: &mut Handshake, _: bool) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn heard(&mut self, _: &Handshake) -> Result<()> {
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
/// waits to write while it is read from. A stream can also defer any of these operations or recall
/// a read. [`Suspended`] says which it was. Every other error except an interruption ends the handshake. On Unix that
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

#[cfg(test)]
mod tests {
    use super::*;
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
                    1 => Err(straumr_host::stream::deferred()),
                    2 => Ok(bytes.len()),
                    _ => panic!("repeated a completed write"),
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                match self.next_attempt() {
                    3 => Err(straumr_host::stream::deferred()),
                    4 => Ok(()),
                    _ => panic!("flush out of turn"),
                }
            }
        }

        impl Read for Stream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.next_attempt() {
                    5 => Err(straumr_host::stream::deferred()),
                    6.. => self.reply.read(buf),
                    _ => panic!("read out of turn"),
                }
            }
        }

        let proxy = crate::proxy::Proxy::parse("http://p").unwrap();
        let target = crate::target::Target::parse("https://o.x/").unwrap();
        let mut handshake = Handshake::new(&proxy, &target).unwrap();
        let mut stream = Stream {
            attempt: 0,
            reply: b"HTTP/1.1 200 OK\r\n\r\n",
        };
        for attempt in [1, 3, 5] {
            assert!(matches!(
                drive(&mut stream, &mut handshake),
                Ok(Progress::NotReady(Suspended::Deferred(_)))
            ));
            assert_eq!(stream.attempt, attempt);
        }
        assert!(matches!(
            drive(&mut stream, &mut handshake).unwrap(),
            Progress::Open
        ));
    }

    /// The stream is the caller's, and it is at fault and not the proxy.
    #[test]
    fn a_count_that_cannot_be_ends_the_handshake() {
        struct Stream(Transfer);
        impl Stream {
            fn says(&self, transfer: Transfer, room: usize) -> usize {
                room + usize::from(self.0 == transfer)
            }
        }
        impl Write for Stream {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(self.says(Transfer::Write, bytes.len()))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Read for Stream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(self.says(Transfer::Read, buf.len()))
            }
        }
        let proxy = crate::proxy::Proxy::parse("http://p").unwrap();
        let target = crate::target::Target::parse("https://o.x/").unwrap();
        for transfer in [Transfer::Write, Transfer::Read] {
            let mut handshake = Handshake::new(&proxy, &target).unwrap();
            let ended = drive(&mut Stream(transfer), &mut handshake);
            let Err(Error::Io(error)) = ended else {
                panic!("{ended:?}")
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let count = error.get_ref().unwrap();
            let count = count.downcast_ref::<straumr_base::BadCount>().unwrap();
            assert_eq!(
                (count.transfer, count.reported),
                (transfer, count.offered + 1)
            );
            assert!(matches!(handshake.step().unwrap(), Step::Failed));
        }
    }

    #[test]
    fn other_errors_and_write_timeouts_still_end_the_handshake() {
        for error in [
            io::ErrorKind::Other.into(),
            io::Error::other(straumr_host::stream::deferred()),
            io::ErrorKind::TimedOut.into(),
        ] {
            let mut error = Some(error);
            assert!(matches!(
                Plain((), None).send::<()>(|_| Err(error.take().unwrap())),
                Poll::Ready(Err(Error::Io(_)))
            ));
        }
    }

    #[test]
    fn a_read_says_why_it_has_stopped() {
        let stops = |error: io::Error| {
            let mut error = Some(error);
            let mut plain = Plain((), None);
            assert!(plain.receive(|_| Err(error.take().unwrap())).is_pending());
            plain.1.unwrap()
        };
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            assert!(matches!(stops(kind.into()), Suspended::Input(e) if e.kind() == kind));
        }
        assert!(matches!(
            stops(straumr_host::stream::recalled()),
            Suspended::Recalled(_)
        ));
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
        let proxy = crate::proxy::Proxy::parse("http://p").unwrap();
        let target = crate::target::Target::parse("https://o.x/").unwrap();
        let mut handshake = Handshake::new(&proxy, &target).unwrap();
        let ended = drive(&mut Dead(code), &mut handshake);
        let Err(Error::Io(error)) = ended else {
            panic!("{ended:?}")
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.raw_os_error(), Some(code));
        assert!(matches!(handshake.step().unwrap(), Step::Failed));
    }
}
