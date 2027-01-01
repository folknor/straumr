use super::*;

/// The answer has a second from the failure, and no more than the opening has.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn failed_opening_write_waits_a_second_for_the_answer() {
    use straumr_host::stream::LAST_ANSWER_TIME as SECOND;
    use tokio::io::{AsyncWriteExt, duplex, join, split};
    use tokio::time::{Duration, Instant};

    #[derive(PartialEq)]
    enum End {
        Refused,
        Broken,
        TimedOut,
    }
    let handshake = sample_options();
    let minute = Duration::from_secs(60);
    let halves = REFUSAL.split_at(20);
    let cases: [(&[&[u8]], Duration, End, Duration); 5] = [
        (&[REFUSAL], minute, End::Refused, Duration::ZERO),
        (&[halves.0, halves.1], minute, End::Refused, SECOND * 2 / 5),
        // What is no final answer gives it no more time.
        (&[INTERIM; 9], minute, End::Broken, SECOND),
        (&[INTERIM, SWITCH], minute, End::Broken, SECOND * 2 / 5),
        (&[INTERIM; 9], SECOND / 2, End::TimedOut, SECOND / 2),
    ];
    for (reply, limit, end, took) in cases {
        let (client, mut server) = duplex(4096);
        let (reader, _writer) = split(client);
        let (writer, peer) = duplex(1);
        drop(peer);
        let deadline = within(limit);
        let stream = join(reader, writer);
        let opening = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        let start = Instant::now();
        let answer = async {
            for part in reply {
                server.write_all(part).await.unwrap();
                straumr_test_support::paused::pass(SECOND * 2 / 5).await;
            }
            std::future::pending::<()>().await;
        };
        let error = tokio::select! {
            // By its own wakes, and not by those of the answer.
            opened = straumr_test_support::when_woken(opening) => opened.unwrap_err(),
            () = answer => unreachable!(),
        };
        assert_eq!(start.elapsed(), took);
        match end {
            End::Refused => assert_refused(error),
            End::Broken => {
                assert!(
                    matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe)
                );
            }
            End::TimedOut => assert!(error.is_timeout()),
        }
    }
}

/// TLS can find out in a read that it has lost its output.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn a_loss_beside_a_read_is_a_failed_write() {
    use std::io::ErrorKind;
    let handshake = sample_options();
    let second = straumr_host::stream::LAST_ANSWER_TIME;
    let (reset, aborted) = (ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted);
    for (reply, wait, says, told) in [
        (REFUSAL, std::time::Duration::ZERO, reset, reset),
        // Nothing can be sent on it.
        (SWITCH, std::time::Duration::ZERO, reset, reset),
        (INTERIM, second, reset, reset),
        (b"", second, reset, reset),
        // What the stream calls a timeout is its end, and not that of the time for the opening.
        (b"", second, ErrorKind::TimedOut, aborted),
        (b"", second, ErrorKind::WouldBlock, aborted),
    ] {
        let start = tokio::time::Instant::now();
        let line = Line::open(reply).with_read_loss(says);
        let opened = straumr_ws::tokio::connect_with(
            line.clone(),
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
        );
        let error = opened.await.unwrap_err();
        line.check_failed_opening();
        assert_eq!(start.elapsed(), wait);
        if reply == REFUSAL {
            assert_refused(error);
        } else {
            assert!(!error.is_timeout());
            assert!(matches!(error, Error::Io(e) if e.kind() == told));
        }
    }
}

/// The end of the input that comes with the loss is the end of the wait. The stream has nothing more
/// to say, and need not repeat that.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn an_opening_that_has_ended_both_ways_waits_for_nothing() {
    use std::io::ErrorKind;
    let handshake = sample_options();
    // Untimed deliberately does plain reads. This peer has the reply
    // and EOF ready from the start, so even a last read cannot wait.
    struct Immediate(Blocking);
    impl std::io::Read for Immediate {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(bytes)
        }
    }
    impl std::io::Write for Immediate {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }
    impl straumr_host::stream::BoundedIo for Immediate {
        fn bounded(&self) -> bool {
            true
        }
    }
    for reply in [b"", INTERIM] {
        let start = tokio::time::Instant::now();
        let peer = || Line::reply(reply).with_read_loss(ErrorKind::BrokenPipe);
        let destination = || straumr_ws::Destination::new("a.example", "/").unwrap();
        let line = peer();
        let opened = straumr_ws::tokio::connect_with(line.clone(), destination(), &handshake).await;
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        line.check_failed_opening();
        let line = peer();
        let sync = blocking::connect_until(
            Immediate(Blocking(line.clone())),
            destination(),
            &handshake,
            &cutoff(straumr_base::time::Timeout::Off),
        );
        line.check_failed_opening();
        for failure in [opened.err(), sync.err()] {
            assert!(
                matches!(&failure, Some(Error::Io(e)) if e.kind() == ErrorKind::BrokenPipe),
                "{failure:?}"
            );
        }
    }
}

/// The time of the opening can run out while the driver is at work, and then nobody has looked at
/// it before the search for an answer is over.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_opening_that_is_out_of_time_says_so_behind_a_failed_write() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// The write takes so long and fails, and the read takes so long and gives the end.
    struct Slow(
        std::sync::Arc<straumr_test_support::HandClock>,
        [Duration; 2],
    );
    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0.advance(self.1[1]);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Slow {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.advance(self.1[0]);
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let handshake = sample_options();
    let limit = Duration::from_millis(700);
    let half = limit / 2;
    for (took, late) in [
        ([half, Duration::ZERO], false),
        ([limit, Duration::ZERO], true),
        ([limit * 2, Duration::ZERO], true),
        ([Duration::ZERO, half], false),
        ([half, half], true),
        ([half, limit], true),
    ] {
        let clock = straumr_test_support::HandClock::new();
        let deadline = straumr_ws::Cutoff::after(clock.handle(), limit);
        let stream = Slow(clock, took);
        let opening = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        let error = opening.await.map(drop).unwrap_err();
        assert_eq!(error.is_timeout(), late, "{error:?}");
        if !late {
            assert!(matches!(error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe));
        }
    }
}

/// A read that was put off or interrupted has not said that there is no answer. One that says
/// nothing else does not keep the failure back for longer.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn failed_opening_write_searches_past_reads_that_say_nothing() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Whether each read in turn is interrupted, and not put off, and how many there are.
    /// The time is over once many have been made.
    struct Broken(
        &'static [bool],
        usize,
        std::sync::Arc<straumr_test_support::HandClock>,
    );
    impl AsyncRead for Broken {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.1 == 0 {
                buf.put_slice(REFUSAL);
                return Poll::Ready(Ok(()));
            }
            self.1 -= 1;
            if usize::MAX - self.1 == 1000 {
                self.2.advance(straumr_host::stream::LAST_ANSWER_TIME);
            }
            if self.0[self.1 % self.0.len()] {
                Poll::Ready(Err(ErrorKind::Interrupted.into()))
            } else {
                straumr_host::stream::come_again(cx)
            }
        }
    }
    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, "write")))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }

    let handshake = sample_options();
    for how in [&[false][..], &[true], &[false, true]] {
        for (times, found) in [(3, true), (usize::MAX, false)] {
            let clock = straumr_test_support::HandClock::new();
            let never = straumr_ws::Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
            let stream = Broken(how, times, clock);
            let opening = straumr_ws::tokio::connect_until(
                stream,
                straumr_ws::Destination::new("a.test", "/").unwrap(),
                &handshake,
                &never,
            );
            let error = opening.await.unwrap_err();
            if found {
                assert_refused(error);
            } else {
                assert!(
                    matches!(error, Error::Io(e) if e.to_string() == "write"),
                    "{how:?}"
                );
            }
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn failed_opening_write_finds_a_reply_before_the_reactor_does() {
    use tokio::io::{duplex, join, split};

    let handshake = sample_options();
    let (writer, peer) = duplex(1);
    drop(peer);
    let (client, _server) = answered_unheard();
    let (reader, _writer) = split(client);
    let stream = join(reader, writer);
    let error = straumr_ws::tokio::connect_with(
        stream,
        straumr_ws::Destination::new("a.example", "/").unwrap(),
        &handshake,
    )
    .await
    .unwrap_err();
    assert_refused(error);
}

#[cfg(all(feature = "dial", feature = "tokio"))]
#[tokio::test]
async fn failed_opening_write_finds_a_reply_through_the_dialler() {
    use futures_lite::{AsyncRead, AsyncWrite};
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use straumr_dial::{Connect, Connector, HttpProtocol, Target, Transport};
    use straumr_ws::{DialError, Dialer};

    struct Broken {
        socket: tokio::net::TcpStream,
        _server: std::net::TcpStream,
    }
    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut buf = tokio::io::ReadBuf::new(buf);
            let socket = Pin::new(&mut self.get_mut().socket);
            ready!(tokio::io::AsyncRead::poll_read(socket, cx, &mut buf))?;
            Poll::Ready(Ok(buf.filled().len()))
        }
    }
    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Answered;
    impl Connector for Answered {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async {
                let (socket, _server) = answered_unheard();
                let broken = Broken { socket, _server };
                Ok(Transport::origin(broken, HttpProtocol::Http1))
            })
        }
    }
    let dialer = Dialer::new().with_connector(std::sync::Arc::new(Answered));
    let error = straumr_ws::tokio::dial("ws://a.example/", &ClientHandshake::template(), &dialer)
        .await
        .unwrap_err();
    assert!(
        matches!(&error.reason, DialError::Refused(reply) if reply.status() == 503),
        "{error:?}"
    );
}

#[cfg(feature = "dial")]
#[test]
fn failed_opening_write_preserves_the_diallers_tls_peer() {
    use std::io::{self, ErrorKind};
    use straumr_dial::{Connect, Connector, HttpProtocol, Target, TlsPeer, Transport};
    use straumr_tls::tls::{AlertDescription, Error as TlsError};
    use straumr_ws::{DialError, Dialer};

    /// The request does not get out, and behind that lies the reason.
    struct Rejecting;
    impl Read for Rejecting {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            let alert = TlsError::AlertReceived(AlertDescription::CertificateRequired);
            Err(io::Error::new(ErrorKind::InvalidData, alert))
        }
    }
    impl Write for Rejecting {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(ErrorKind::ConnectionReset.into())
        }
    }
    struct Alert;
    impl Connector for Alert {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async {
                let stream = futures_lite::io::AssertAsync::new(Rejecting);
                Ok(Transport::origin_tls(stream, HttpProtocol::Http1, None))
            })
        }
    }
    let dialer = Dialer::new().with_connector(std::sync::Arc::new(Alert));
    let error =
        blocking::dial("wss://a.example/", &ClientHandshake::template(), &dialer).unwrap_err();
    assert!(matches!(error.reason, DialError::Tls(_)), "{error:?}");
    assert!(matches!(
        error.reason.tls(),
        Some((
            TlsPeer::Origin,
            TlsError::AlertReceived(AlertDescription::CertificateRequired)
        ))
    ));
}
