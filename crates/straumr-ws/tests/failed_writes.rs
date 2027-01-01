//! What the opening handshake of a client reports if its request could not be written and the
//! stream still has something to say. A caller brings the TLS, so none of this needs the
//! feature `tls` or `dial`.

use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use straumr_base::SaidByPeer;
use straumr_test_host::Peer;
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::{AlertDescription, Connection, Error as TlsError, SignerFailure, VerifierUnavailable},
};
use straumr_ws::{ClientHandshake, Error, blocking};

use straumr_test_tls::{Loopback, unverified_loopback};

const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
/// Those of a connection that is gone.
const GONE: [ErrorKind; 3] = [
    ErrorKind::BrokenPipe,
    ErrorKind::ConnectionReset,
    ErrorKind::ConnectionAborted,
];

/// `io::Error` is not `Clone`.
type Fault<'a> = &'a dyn Fn() -> io::Error;

/// Fails to write, or to flush what it took, and then reads this.
#[derive(Clone)]
struct Broken<'a> {
    fault: Fault<'a>,
    flush: bool,
    input: Result<&'static [u8], Fault<'a>>,
    reads: Arc<AtomicUsize>,
}

impl straumr_host::stream::BoundedIo for Broken<'_> {
    fn bounded(&self) -> bool {
        false
    }
}
impl Read for Broken<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        match &mut self.input {
            Ok(input) => input.read(buf),
            Err(fault) => Err(fault()),
        }
    }
}

impl Write for Broken<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.flush {
            Ok(buf.len())
        } else {
            Err((self.fault)())
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Err((self.fault)())
    }
}

#[cfg(feature = "tokio")]
mod polled {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    impl AsyncRead for Broken<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut chunk = vec![0; buf.remaining()];
            let n = self.get_mut().read(&mut chunk)?;
            buf.put_slice(&chunk[..n]);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Broken<'_> {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.get_mut().write(buf))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.get_mut().flush())
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    pub(super) fn connect(stream: Broken<'_>, handshake: &straumr_ws::ClientOptions) -> Error {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(straumr_ws::tokio::connect_with(
                stream,
                straumr_ws::Destination::new("a.example", "/").unwrap(),
                handshake,
            ))
            .unwrap_err()
    }

    /// What becomes of the transport under a real TLS session.
    const WHOLE: usize = 0;
    const BROKEN: usize = 1;
    const FOUND_BROKEN: usize = 2;
    struct Cut(tokio::io::DuplexStream, Arc<AtomicUsize>);
    impl Cut {
        fn check(&self) -> io::Result<()> {
            if self.1.load(Ordering::Relaxed) == WHOLE {
                return Ok(());
            }
            self.1.store(FOUND_BROKEN, Ordering::Relaxed);
            Err(ErrorKind::BrokenPipe.into())
        }
    }
    impl AsyncRead for Cut {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Cut {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.check()?;
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.check())
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// In TLS 1.3 a client is done before the server has judged its certificate, so it
    /// hears of the refusal only behind its handshake.
    #[tokio::test]
    async fn the_alert_behind_a_broken_pipe_is_told_over_tls() {
        use straumr_pki::RootCertStore;
        use straumr_tls::tls::ClientAuth;

        let Loopback { server, client } = unverified_loopback();
        // Every client needs a certificate, and this one has none.
        let mut roots = RootCertStore::new();
        let own = server.identity().identity().chain().leaf().to_vec();
        roots.add_der(own).unwrap();
        let strict = server
            .to_builder()
            .client_auth(
                ClientAuth::new(roots, straumr_tls::tls::ClientAuthMode::Required).unwrap(),
            )
            .build()
            .unwrap();
        let (near, far) = tokio::io::duplex(1 << 16);
        let cut = Arc::new(AtomicUsize::new(WHOLE));
        let near = Cut(near, Arc::clone(&cut));
        let near = TlsStream::new_async(near, Connection::client(&client).unwrap());
        let far = TlsStream::new_async(far, Connection::server(&strict));
        // The alert is there before anything breaks.
        let (near, far) = straumr_test_wait::join_woken!(near, far);
        assert_eq!(
            TlsError::of(&far.unwrap_err()),
            Some(&TlsError::CertificateRequired)
        );
        cut.store(BROKEN, Ordering::Relaxed);
        let handshake = ClientHandshake::template();
        let near = near.unwrap();
        let error = straumr_ws::tokio::connect_with(
            near,
            straumr_ws::Destination::new("localhost", "/").unwrap(),
            &handshake,
        )
        .await;
        let error = io_error(error.unwrap_err());
        assert_eq!(cut.load(Ordering::Relaxed), FOUND_BROKEN);
        assert_eq!(
            TlsError::of(&error).and_then(TlsError::peer_alert),
            Some(AlertDescription::CertificateRequired),
            "{error:?}"
        );
    }
}

/// What the driver reports that is polled, and how often it read. A blocking one is looked at
/// here as well: over a stream that keeps to no time it reads nothing.
fn connect(fault: Fault<'_>, input: Result<&'static [u8], Fault<'_>>) -> Vec<(Error, usize)> {
    let handshake =
        ClientHandshake::template().with_entropy(straumr_base::entropy::entropy_source(|bytes| {
            if bytes.len() == 16 {
                bytes.copy_from_slice(b"the sample nonce");
            } else {
                bytes.fill(7);
            }
            Ok(())
        }));
    #[cfg_attr(not(feature = "tokio"), expect(unused_mut))]
    let mut told = Vec::new();
    for flush in [false, true] {
        let stream = || Broken {
            fault,
            flush,
            input,
            reads: Arc::default(),
        };
        let blocked = stream();
        let reads = Arc::clone(&blocked.reads);
        let expected = fault();
        let error = blocking::connect_until(
            blocked,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &straumr_base::time::Cutoff::from_engine(
                std::sync::Arc::clone(straumr_host::SystemClock::shared()),
                straumr_ws::Deadline::Never,
            ),
        )
        .unwrap_err();
        let error = io_error(error);
        assert_eq!(error.kind(), expected.kind());
        assert_eq!(error.to_string(), expected.to_string());
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        #[cfg(feature = "tokio")]
        {
            let polled = stream();
            let reads = Arc::clone(&polled.reads);
            let error = polled::connect(polled, &handshake);
            told.push((error, reads.load(Ordering::Relaxed)));
        }
    }
    told
}

fn io_error(error: Error) -> Arc<io::Error> {
    match error {
        Error::Io(error) => error.source,
        other => panic!("{other:?}"),
    }
}

fn is_refused(error: &Error) -> bool {
    matches!(error, Error::Refused(reply) if reply.status() == 503)
}

fn alert() -> TlsError {
    TlsError::AlertReceived(AlertDescription::CertificateRequired)
}

/// As a `TlsStream` returns it.
fn invalid(error: TlsError) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, error)
}

/// A server that turns the first hello away with `handshake_failure`.
fn refused_offer() -> TlsError {
    let mut session = Connection::client(&unverified_loopback().client).unwrap();
    session.feed(&[21, 3, 3, 0, 2, 2, 40]).unwrap_err()
}

/// The alert of a session under this one.
fn alert_below() -> io::Error {
    struct Below;
    impl Read for Below {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(invalid(alert()))
        }
    }
    impl Write for Below {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let session = Connection::client(&unverified_loopback().client).unwrap();
    TlsStream::new(Below, session).unwrap_err().into_io()
}

#[test]
fn what_the_peer_said_is_told_and_not_the_broken_pipe() {
    assert!(matches!(refused_offer(), TlsError::OfferRefused(_)));
    for kind in GONE {
        let write = || io::Error::new(kind, "write");
        for said in [alert(), refused_offer()] {
            for (error, _) in connect(&write, Err(&|| invalid(said.clone()))) {
                assert_eq!(TlsError::of(&io_error(error)), Some(&said));
            }
        }
        for (error, _) in connect(&write, Ok(REFUSAL)) {
            assert!(is_refused(&error), "{error:?}");
        }
    }
}

/// None of these is the word of the peer of this very connection.
#[test]
fn any_other_end_leaves_the_failure_of_the_write() {
    let signer = |cause: Box<dyn std::error::Error + Send + Sync>| {
        invalid(TlsError::SignerFailed(SignerFailure::new(cause)))
    };
    let verifier = |cause: Box<dyn std::error::Error + Send + Sync>| {
        invalid(TlsError::VerifierUnavailable(VerifierUnavailable::new(
            cause,
        )))
    };
    assert_eq!(TlsError::of(&alert_below()), None);
    let ends: [(&str, Fault<'_>); 12] = [
        ("a bad record", &|| invalid(TlsError::BadRecordMac)),
        ("a cut", &|| invalid(TlsError::Truncated)),
        ("a signer's alert", &|| signer(alert().into())),
        ("a signer's stream", &|| signer(invalid(alert()).into())),
        ("a signer's mark", &|| {
            signer(SaidByPeer::by::<TlsError>().into())
        }),
        ("a verifier's alert", &|| verifier(alert().into())),
        ("a verifier's stream", &|| verifier(invalid(alert()).into())),
        ("a verifier's mark", &|| {
            verifier(SaidByPeer::by::<TlsError>().into())
        }),
        ("a session below", &alert_below),
        // It has the source of the error within.
        ("another stream", &|| io::Error::other(invalid(alert()))),
        ("bad data", &|| ErrorKind::InvalidData.into()),
        ("a text", &|| {
            io::Error::new(ErrorKind::InvalidData, "an alert")
        }),
    ];
    for kind in GONE {
        let write = || io::Error::new(kind, "write");
        let keeps = |name: &str, input| {
            for (error, reads) in connect(&write, input) {
                assert_ne!(reads, 0, "{name}");
                let error = io_error(error);
                assert_eq!(error.kind(), kind, "{name}");
                assert_eq!(error.to_string(), "write", "{name}");
            }
        };
        for (name, end) in &ends {
            keeps(name, Err(*end));
        }
        keeps("a 101", Ok(SWITCH));
        keeps("an end", Ok(b""));
    }
}

/// Whatever the write said, the answer is looked for.
#[test]
fn the_kind_of_a_failed_write_does_not_matter() {
    let kinds = GONE
        .into_iter()
        .chain([ErrorKind::InvalidData, ErrorKind::Other]);
    for kind in kinds {
        let write = || io::Error::new(kind, TlsError::BadRecordMac);
        for (error, _) in connect(&write, Ok(REFUSAL)) {
            assert!(is_refused(&error), "{error:?}");
        }
        for (error, reads) in connect(&write, Ok(b"")) {
            assert_eq!(reads, 1);
            let error = io_error(error);
            assert_eq!(TlsError::of(&error), Some(&TlsError::BadRecordMac));
        }
    }
}

/// Such a session repeats its failure to whoever reads, so there is no answer to find.
#[test]
fn a_failure_of_tls_has_the_kind_of_no_broken_connection() {
    /// The far end breaks it, and this is what the near one says from then on.
    type Break = fn(&mut TlsStream<blocking::TimedSocket>);
    /// A record that nobody has sealed.
    const FORGED: [u8; 37] = {
        let mut record = [7; 37];
        [record[0], record[1], record[2], record[3], record[4]] = [23, 3, 3, 0, 32];
        record
    };
    let cases: [(Break, TlsError); 3] = [
        (
            |far| far.get_mut().write_all(&FORGED).unwrap(),
            TlsError::BadRecordMac,
        ),
        (
            |far| far.get_ref().shutdown(Shutdown::Write).unwrap(),
            TlsError::Truncated,
        ),
        // It is told what this end thinks of a forged record.
        (
            |far| drop(far.read(&mut [0]).unwrap_err()),
            TlsError::AlertReceived(AlertDescription::BadRecordMac),
        ),
    ];
    let Loopback { server, client } = unverified_loopback();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for (broken, expected) in cases {
        let near = Peer::connect(listener.local_addr().unwrap(), patience()).into_timed();
        let far = Peer::accept(&listener, patience()).into_timed();
        let session = Connection::server(&server);
        let far = thread::spawn(move || TlsStream::new(far, session).unwrap());
        let mut near = TlsStream::new(near, Connection::client(&client).unwrap()).unwrap();
        let mut far = straumr_test_wait::joined("the far", patience(), far);
        if expected.peer_alert().is_some() {
            near.get_mut().write_all(&FORGED).unwrap();
        }
        broken(&mut far);
        let read = near.read(&mut [0]).unwrap_err();
        assert_eq!(TlsError::of(&read), Some(&expected));
        let handshake = ClientHandshake::template();
        let error = blocking::connect_until(
            near,
            straumr_ws::Destination::new("localhost", "/").unwrap(),
            &handshake,
            &straumr_base::time::Cutoff::from_engine(
                std::sync::Arc::clone(straumr_host::SystemClock::shared()),
                straumr_ws::Deadline::Never,
            ),
        )
        .unwrap_err();
        let error = io_error(error);
        assert_eq!(TlsError::of(&error), Some(&expected));
        assert!(!GONE.contains(&error.kind()), "{error:?}");
    }
}
