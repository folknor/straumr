//! What the socket under the TLS with a proxy says of the proxy.
use super::{attempt::Attempt, verdict::Reach};
use crate::NetworkStream;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// An error the proxy socket returned during the TLS handshake.
struct Wire(io::Error);
impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        straumr_http::SafeDebug(&self.0).fmt(f)
    }
}
impl fmt::Display for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection under TLS failed")
    }
}
impl std::error::Error for Wire
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Where a failed proxy handshake failed. The transport is named only on
/// evidence: an error `Heard` marked as the socket's, or the TLS driver's
/// `Truncated`, which it makes from nothing but a socket read of zero bytes.
/// A handshake that fails returns the socket's error as it was, mark and all.
#[derive(Clone, Copy)]
pub(super) enum Stage {
    Opening,
    Established,
}
fn fault(e: &io::Error, stage: Stage) -> crate::ProxyTlsFault {
    use crate::ProxyTlsFault::*;
    use straumr_tls::{StreamFailure, tls::Error};
    match StreamFailure::of(e) {
        StreamFailure::Tls(Error::Truncated) => Transport,
        StreamFailure::Tls(tls) if tls.certificate().is_some() => Certificate,
        StreamFailure::Transport(_)
            if matches!(stage, Stage::Established)
                || e.get_ref()
                    .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Wire>) =>
        {
            Transport
        }
        _ => Handshake,
    }
}

pub(super) fn failure(source: io::Error, stage: Stage) -> crate::RouteError {
    let fault = fault(&source, stage);
    // After opening, an end of the transport interrupts the proxy protocol.
    if matches!(stage, Stage::Established) && fault == crate::ProxyTlsFault::Transport {
        crate::HandshakeError::Io(source).into()
    } else {
        crate::RouteError::ProxyTls { source, fault }
    }
}

/// The socket to a proxy under TLS. It notes the first byte the proxy
/// sends, handshake included, since only a proxy that never answered lets
/// the next route be tried.
///
/// During the handshake it also tells the connector what the handshake is
/// waiting on, and marks every failure the socket itself returns as
/// [`Wire`], so that a TLS error can be traced to the transport rather than
/// guessed from its kind. The driver does work of its own that can fail
/// before any byte arrives (a worker thread, the engine), and only the
/// transport's failures may fall through to the next route.
pub(crate) struct Heard {
    pub(super) socket: NetworkStream,
    /// Set until the handshake ends.
    pub(super) handshake: Option<Arc<Attempt>>,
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
                Poll::Ready(result.map_err(|e| io::Error::new(e.kind(), Wire(e))))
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
        let written = match Pin::new(&mut this.socket).poll_write(cx, buf) {
            // A transport that takes nothing has failed. Said here, the
            // error carries the mark the driver's own WriteZero would not.
            Poll::Ready(Ok(0)) if !buf.is_empty() && this.handshake.is_some() => {
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            written => written,
        };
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
        super::verdict::{Evidence, Phase, cases::*},
        *,
    };
    use crate::{RouteError as Error, TlsPolicy};

    /// The evidence `fault` reads: the socket's own errors under `Heard`'s
    /// mark, and the driver's `Truncated`; a TLS error without either, even
    /// of a transport kind, is the handshake's.
    #[test]
    fn transport_faults_need_evidence() {
        use crate::ProxyTlsFault::*;
        use io::ErrorKind::*;
        let wire = |kind: io::ErrorKind| io::Error::new(kind, Wire(kind.into()));
        let truncated = io::Error::new(UnexpectedEof, straumr_tls::tls::Error::Truncated);
        let bad = io::Error::new(
            InvalidData,
            straumr_tls::tls::Error::Limit(straumr_tls::tls::TlsLimit::QuietBytes),
        );
        for (error, expected) in [
            (wire(ConnectionReset), Transport),
            (wire(WriteZero), Transport),
            (truncated, Transport),
            (io::Error::from(ConnectionReset), Handshake),
            (io::Error::other("failed to spawn a thread"), Handshake),
            (bad, Handshake),
        ] {
            assert_eq!(fault(&error, Stage::Opening), expected, "{error:?}");
        }
    }

    /// A timeout of the socket ends TLS for good, and is still the socket's.
    #[test]
    fn a_write_that_times_out_in_the_handshake_is_the_transports() {
        struct Late;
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
                let error = io::Error::from(io::ErrorKind::TimedOut);
                Poll::Ready(Err(io::Error::new(error.kind(), Wire(error))))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let error = futures_lite::future::block_on(async {
            let policy = TlsPolicy::with_trust(
                straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
            );
            let session = policy.client("proxy.example", &[]).await.unwrap();
            session.open(Late).await.unwrap_err()
        });
        let source = error;
        let error = Error::ProxyTls {
            fault: fault(&source, Stage::Opening),
            source,
        };
        let standing = at(Reach::Dialing, Phase::Network);
        assert_eq!(standing.evidence(&error), Evidence::Failed);
        assert!(standing.leaves_next(&error));
    }

    /// Another attempt can be judged by whoever the clock belongs to, while it is asked.
    #[test]
    fn the_first_byte_counts_before_the_clock_is_asked() {
        use crate::{RouteStep, TimeLimit, connector::attempt::Plan, forward::Mode};
        use std::{sync::Mutex, time::Duration};
        let mark = Arc::new(std::sync::OnceLock::<std::sync::Weak<Attempt>>::new());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (looks, reached) = (Arc::clone(&mark), Arc::clone(&seen));
        let clock = straumr_test_support::HandClock::asked(move |_| {
            if let Some(a) = looks.get().and_then(std::sync::Weak::upgrade) {
                reached.lock().unwrap().push(a.reached());
            }
        });
        let end = straumr_time::Cutoff::after(clock.handle(), Duration::from_secs(1));
        let attempt = Arc::new(Attempt::new(
            Plan {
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
