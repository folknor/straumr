use super::*;

#[test]
fn the_tokio_stream_never_invites_retry_after_a_transport_timeout() {
    use ::tokio::io::{AsyncRead as _, AsyncWrite as _};
    use io::ErrorKind;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for kind in [
        ErrorKind::TimedOut,
        ErrorKind::WouldBlock,
        ErrorKind::Interrupted,
    ] {
        let mut stream = Stream {
            connected: Connected {
                io: Box::new(Says(Some(kind))),
                tls_peer: None,
                handshake: None,
            },
        };
        let mut io = Pin::new(&mut stream);
        for result in [
            io.as_mut().poll_read(&mut cx, &mut ReadBuf::new(&mut [0])),
            io.as_mut().poll_write(&mut cx, b"x").map_ok(drop),
            io.as_mut().poll_flush(&mut cx),
            io.as_mut().poll_shutdown(&mut cx),
        ] {
            if kind == ErrorKind::Interrupted {
                assert!(result.is_pending());
            } else {
                assert!(
                    matches!(result, Poll::Ready(Err(e)) if e.kind() == ErrorKind::ConnectionAborted)
                );
            }
        }
    }
}

/// Both pumps see the same interrupted flush after disconnection. Only a
/// completed handshake excuses a flush that still has no answer.
#[::tokio::test(crate = "::tokio", start_paused = true)]
async fn close_after_disconnect_checks_the_buffered_stream() {
    use io::ErrorKind::{Interrupted, NotConnected, PermissionDenied};

    #[derive(Default)]
    struct Disconnected {
        closed: bool,
        interrupted: bool,
        /// It does not say that it was put off, and only wakes its task.
        silent: bool,
        failed: bool,
    }
    impl AsyncRead for Disconnected {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }
    }
    impl AsyncWrite for Disconnected {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(!self.closed);
            self.closed = true;
            Poll::Ready(Err(NotConnected.into()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.closed {
                return Poll::Ready(Ok(()));
            }
            if !self.interrupted {
                self.interrupted = true;
                if self.silent {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                return Poll::Ready(Err(Interrupted.into()));
            }
            if self.failed {
                return Poll::Ready(Err(PermissionDenied.into()));
            }
            Poll::Pending
        }
    }

    let close = &[0x88, 0x80, 0, 0, 0, 0][..];
    let violation = &[0x81, 0][..];
    for (input, failed, silent) in [
        (close, false, false),
        (close, true, false),
        (close, true, true),
        (violation, false, false),
    ] {
        let io = || Disconnected {
            failed,
            silent,
            ..Disconnected::default()
        };
        let connected = || Connected {
            io: Box::new(io()),
            tls_peer: None,
            handshake: None,
        };
        let stream = Stream {
            connected: connected(),
        };
        let mut polled =
            WebSocket::from_upgraded(stream, input, crate::engine::Connection::server()).unwrap();
        let clock = straumr_host::SystemClock::shared().clone();
        let mut stream = straumr_host::stream::Blocking::new(
            super::super::blocking::Dialled(connected()),
            straumr_host::BlockingClock::new(clock).unwrap(),
        );
        stream.set_write_timeout(Timeout::After(Duration::ZERO));
        let mut ws = crate::blocking::WebSocket::from_upgraded(
            stream,
            input,
            crate::engine::Connection::server(),
        );
        let start = ::tokio::time::Instant::now();
        if input == violation {
            for result in [ws.read(), polled.recv().await.unwrap()] {
                assert!(matches!(
                    result,
                    Err(crate::driver::Error::Protocol(
                        crate::engine::WsError::UnmaskedFrame
                    ))
                ));
            }
            // A zero write timeout on the blocking stream lets the caller
            // resume. The pollable stream waits until the close deadline.
            assert!(ws.shutdown().unwrap_err().is_timeout());
            assert_eq!(
                start.elapsed(),
                crate::engine::Keepalive::DEFAULT_CLOSE_TIMEOUT
            );
            continue;
        }
        let polled = polled.finish().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        for result in [polled, ws.shutdown()] {
            if failed {
                assert!(
                    matches!(result, Err(crate::driver::Error::Io(e)) if e.kind() == PermissionDenied)
                );
            } else {
                result.unwrap();
            }
        }
    }
}
