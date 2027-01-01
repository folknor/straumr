//! What the socket under the TLS with a proxy says of the proxy.
use super::{attempt::RouteAttempt, verdict::Reach};
use crate::network::NetworkStream;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Opening,
    Established,
}
pub(super) fn failure(source: io::Error, stage: Stage) -> crate::error::RouteError {
    use straumr_dial::TlsFault;
    // After opening, an end of the transport interrupts the proxy protocol.
    if matches!(stage, Stage::Established) && TlsFault::of(&source) == TlsFault::Transport {
        crate::error::HandshakeError::Io(source.into()).into()
    } else {
        crate::error::RouteError::ProxyTls(source.into())
    }
}

/// The socket to a proxy under TLS. It notes the first byte the proxy
/// sends, handshake included, since only a proxy that never answered lets
/// the next route be tried.
///
/// During the handshake it also tells the connector what the handshake is
/// waiting on. TLS marks the immediate transport errors.
pub(crate) struct Heard {
    pub(super) socket: NetworkStream,
    /// Set until the handshake ends.
    pub(super) handshake: Option<Arc<RouteAttempt>>,
}
impl Heard {
    /// A handshake is polled once more after its time is up, to see whether the
    /// proxy has answered, but sends nothing more. The timer that ended it is
    /// polled next, so nobody has to be woken.
    fn is_late(&self) -> bool {
        self.handshake.as_ref().is_some_and(|a| a.is_late())
    }
    fn observe<T>(&self, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let Some(attempt) = &self.handshake else {
            return poll;
        };
        match poll {
            Poll::Pending => {
                attempt.network();
                Poll::Pending
            }
            // Never `Interrupted`, which a `NetworkStream` keeps to itself.
            Poll::Ready(result) => {
                attempt.local();
                Poll::Ready(result)
            }
        }
    }
}
impl AsyncRead for Heard {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let read = Pin::new(&mut this.socket).poll_read(cx, buf);
        // First, since the attempt asks the clock, which can be the application's. Whoever
        // judges the attempt meanwhile must not take the proxy to be silent.
        if matches!(read, Poll::Ready(Ok(n)) if n > 0)
            && let Some(progress) = &this.handshake
        {
            progress.advance(Reach::TlsAnswered);
        }
        this.observe(read)
    }
}
impl AsyncWrite for Heard {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.is_late() {
            return Poll::Pending;
        }
        let written = Pin::new(&mut this.socket).poll_write(cx, buf);
        this.observe(written)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A stream can still hold what it took.
        if this.is_late() {
            return Poll::Pending;
        }
        match Pin::new(&mut this.socket).poll_flush(cx) {
            // The driver flushes on every poll, with nothing written too. That
            // does not end the wait for the proxy's answer.
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            flushed => this.observe(flushed),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = Pin::new(&mut this.socket).poll_close(cx);
        this.observe(closed)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::verdict::{Evidence, WaitPhase, cases::*},
        *,
    };
    use crate::RouteError as Error;
    use straumr_dial::TlsPolicy;

    /// A bare connection reset is insufficient evidence.
    #[test]
    fn transport_faults_need_evidence() {
        use io::ErrorKind::*;
        use straumr_dial::TlsFault::{self, *};
        let truncated = io::Error::new(UnexpectedEof, straumr_tls::tls::Error::Truncated);
        let bad = io::Error::new(
            InvalidData,
            straumr_tls::tls::Error::Limit(straumr_tls::tls::TlsLimit::QuietBytes),
        );
        for (error, expected) in [
            (opening_error(ConnectionReset), Transport),
            (opening_error(WriteZero), Transport),
            (truncated, Transport),
            (io::Error::from(ConnectionReset), Handshake),
            (io::Error::other("failed to spawn a thread"), Handshake),
            (bad, Handshake),
        ] {
            assert_eq!(TlsFault::of(&error), expected, "{error:?}");
        }
    }

    #[test]
    fn a_tls12_goodbye_breaks_the_exchange_after_the_proxy_answered() {
        use std::io::{Read, Write};
        use straumr_test_host::{Expecting, Peer};
        use straumr_test_tls::{ServerCertificate, localhost_client};
        use straumr_tls::{
            TlsStream,
            tls::{Connection, ProtocolVersion, ServerConfig, ServerPolicy},
        };
        let cert = ServerCertificate::localhost();
        let client = localhost_client(cert.trust());
        let server = ServerConfig::builder(
            ServerPolicy::public().versions(&[ProtocolVersion::TLSv1_2]),
            cert.identity(),
        )
        .build()
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = Expecting::new(listener, 1.try_into().unwrap(), move |socket| {
            TlsStream::new(socket, Connection::server(&server))
                .map_err(straumr_tls::StreamError::into_io)?
                .close()
        });
        let mut stream = TlsStream::new(
            Peer::loopback(peer.address()),
            Connection::client(&client).unwrap(),
        )
        .unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        peer.finish().unwrap();
        let error = failure(stream.write(b"x").unwrap_err(), Stage::Established);
        assert!(matches!(
            error,
            Error::Handshake(crate::error::HandshakeError::Io(_))
        ));
        let standing = at(Reach::Answered, WaitPhase::Network);
        assert!(!standing.leaves_next(&error));
        assert_eq!(standing.evidence(&error), Evidence::Nothing);
    }

    fn opening_error(kind: io::ErrorKind) -> io::Error {
        struct Late(io::ErrorKind);
        impl AsyncRead for Late {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Late {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                let error = io::Error::from(self.0);
                Poll::Ready(Err(error))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        futures_lite::future::block_on(async {
            let policy = TlsPolicy::with_trust(
                straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
            );
            let session = policy
                .client(policy.target("proxy.example", &[]).unwrap())
                .await
                .unwrap();
            session.open(Late(kind)).await.unwrap_err()
        })
    }
    #[test]
    fn a_write_that_times_out_in_the_handshake_is_the_transports() {
        let source = opening_error(io::ErrorKind::TimedOut);
        let error = Error::ProxyTls(source.into());
        let standing = at(Reach::Dialing, WaitPhase::Network);
        assert_eq!(standing.evidence(&error), Evidence::Failed);
        assert!(standing.leaves_next(&error));
    }

    /// Another attempt can be judged by whoever the clock belongs to, while it is asked.
    #[test]
    fn the_first_byte_counts_before_the_clock_is_asked() {
        use crate::{
            RouteStep, TimeLimit,
            connector::{Mode, RoutePlan},
        };
        use std::{sync::Mutex, time::Duration};
        let mark = Arc::new(std::sync::OnceLock::<std::sync::Weak<RouteAttempt>>::new());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (looks, reached) = (Arc::clone(&mark), Arc::clone(&seen));
        let clock = straumr_test_support::HandClock::asked(move |_| {
            if let Some(a) = looks.get().and_then(std::sync::Weak::upgrade) {
                reached.lock().unwrap().push(a.reached());
            }
        });
        let end = straumr_base::time::Cutoff::after(clock.handle(), Duration::from_secs(1));
        let attempt = Arc::new(RouteAttempt::new(
            RoutePlan {
                end,
                limit: TimeLimit::Connector,
                mode: Mode::Tunnel,
            },
            RouteStep::ProxyTls,
        ));
        mark.set(Arc::downgrade(&attempt)).unwrap();
        attempt.start(RouteStep::ProxyTls).unwrap();
        attempt.network();
        seen.lock().unwrap().clear();
        let mut heard = Heard {
            socket: NetworkStream::new(futures_lite::io::Cursor::new(vec![1])),
            handshake: Some(attempt),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let read = Pin::new(&mut heard).poll_read(&mut cx, &mut [0; 4]);
        assert!(matches!(read, Poll::Ready(Ok(1))));
        assert_eq!(*seen.lock().unwrap(), [Reach::TlsAnswered]);
    }
}
