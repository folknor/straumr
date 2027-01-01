use super::*;
use crate::opening::client::ClientHandshake;

#[test]
fn a_missing_tls_worker_says_nothing_about_reaching_the_server() {
    use straumr_dial::straumr_tls::model::TlsWorkerFailure;
    for peer in [TlsPeer::Origin, TlsPeer::Proxy] {
        let tls = TlsError::Worker(TlsWorkerFailure::Lost);
        let cause = ConnectError::from_tls(peer, tls.clone().into_io());
        let detail = cause.to_string();
        let error = DialError::from(cause);
        assert!(matches!(error, DialError::Connect(_)));
        assert_eq!(error.tls(), Some((peer, &tls)));
        assert_eq!(
            straumr_base::WithCauses(&error).to_string(),
            format!("the connection failed on this host: {detail}: {tls}")
        );
    }
}

#[test]
fn connector_rejection_is_specific_to_dial() {
    assert!(matches!(
        connector_origin(&WsUrl::parse("ws://xn--a/").unwrap()),
        Err(crate::opening::UrlError::Connector)
    ));
}

#[test]
fn connector_receives_normalized_http_components() {
    for (ws, http) in [
        ("ws://A.example/x?y", "http://a.example/x?y"),
        ("wss://a.example:8443", "https://a.example:8443/"),
        ("ws://a.example:443/", "http://a.example:443/"),
        ("wss://[::ffff:1.2.3.4]/", "https://[::ffff:102:304]/"),
        ("ws://127.0.0.1:9222/d", "http://127.0.0.1:9222/d"),
        (
            "WS://A.example:80//other.example/?",
            "http://a.example//other.example/?",
        ),
        (
            "wss://a.example:443/x/%2e%2e/y?x=1?2",
            "https://a.example/y?x=1?2",
        ),
        ("wss://[::1]:80?next=//b", "https://[::1]:80/?next=//b"),
    ] {
        let mapped = connector_origin(&WsUrl::parse(ws).unwrap()).unwrap();
        assert_eq!(mapped.url().as_str(), http);
    }
}

#[test]
fn test_connector_mapping_preserves_routing_and_wire_target() {
    for (input, wire) in [
        ("WS://Example.COM:80?x=%2f", "/?x=%2f"),
        ("wss://example.com:443/a/%2e%2e/b", "/a/%2e%2e/b"),
        ("ws://example.com./a/../b", "/a/../b"),
        ("ws://[2001:db8::1]:9123/%FF?q=+%20", "/%FF?q=+%20"),
        ("ws://127.0.0.1:8888//x", "//x"),
    ] {
        let ws = WsUrl::parse(input).unwrap();
        let origin = connector_origin(&ws).unwrap();
        assert_eq!(origin.url().port_or_known_default(), Some(ws.port()));
        assert!(origin.dial_host().eq_ignore_ascii_case(ws.host()));
        let mut request = Vec::new();
        ClientHandshake::with_nonce([0; 16])
            .write_request(ws.over(ws.transport()).unwrap(), &mut request)
            .unwrap();
        assert!(request.starts_with(format!("GET {wire} HTTP/1.1\r\n").as_bytes()));
    }
}

#[test]
fn dial_template_draws_nonce_then_mask_batch_from_one_source() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::tuning::OS_BATCH;
    let expected = [16, OS_BATCH, 16, OS_BATCH];
    let draws = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&draws);
    let dialer = Dialer::new().with_entropy(straumr_base::entropy::entropy_source(move |bytes| {
        let index = observed.fetch_add(1, Ordering::Relaxed);
        assert_eq!(bytes.len(), expected[index]);
        bytes.fill(u8::try_from(index).unwrap());
        Ok(())
    }));
    let template = ClientHandshake::template();
    let prepare = || {
        dialer.prepare(
            "ws://example.test/",
            &template,
            Driver::Blocking,
            straumr_host::SystemClock::shared().clone(),
        )
    };
    let first = prepare().unwrap();
    let second = prepare().unwrap();
    for (opening, nonce) in [(first, [0; 16]), (second, [2; 16])] {
        let expected = ClientHandshake::with_nonce(nonce);
        let request = std::str::from_utf8(opening.client.request()).unwrap();
        assert!(request.contains(&format!("\r\nsec-websocket-key: {}\r\n", expected.key())));
    }
    assert_eq!(draws.load(Ordering::Relaxed), expected.len());
}

#[test]
fn test_dial_types_are_send_and_sync() {
    fn both<T: Send + Sync>() {}
    #[cfg(feature = "tokio")]
    fn send<T: Send>(_: &T) {}
    both::<Dialer>();
    #[cfg(feature = "tokio")]
    send(&Dialer::new().open("", &ClientHandshake::template()));
}

#[test]
fn a_dialled_stream_that_calls_its_end_a_timeout_is_not_out_of_time() {
    use io::ErrorKind::{BrokenPipe, TimedOut, WouldBlock};

    let mut cx = Context::from_waker(std::task::Waker::noop());
    for kind in [TimedOut, WouldBlock, BrokenPipe] {
        use crate::driver::port::{Input, PolledPort, Port};
        use crate::driver::{Output, OutputOp, ReadFeedback};
        let mut io: Box<dyn Duplex> = Box::new(Says(Some(kind)));
        let mut port = PolledPort {
            stream: &mut &mut io,
            cx: &mut cx,
        };
        let Ok(ReadFeedback::Failed(read)) = port.read((), Input::Watch, &mut [0]).read else {
            panic!()
        };
        let Ok(Output::Failed(write)) = port.output((), OutputOp::Write, b"a") else {
            panic!()
        };
        let Ok(Output::Failed(flush)) = port.output((), OutputOp::Flush, &[]) else {
            panic!()
        };
        for error in [read, write, flush] {
            let first = straumr_host::stream::ended_by(&error);
            assert_eq!(first.is_some(), kind != BrokenPipe);
            assert_eq!(first.unwrap_or(&error).kind(), kind);
            assert!(!crate::driver::Error::from(error.into_io()).is_timeout());
        }
    }
}

pub(super) struct Says(pub(super) Option<io::ErrorKind>);
impl Says {
    fn poll<T>(&self) -> Poll<io::Result<T>> {
        self.0
            .map_or(Poll::Pending, |kind| Poll::Ready(Err(kind.into())))
    }
}
impl AsyncRead for Says {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll()
    }
}
impl AsyncWrite for Says {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.poll()
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
}

#[test]
fn dialer_debug_hides_override() {
    let dialer = Dialer::new()
        .with_address(([192, 0, 2, 7], 29741).into())
        .with_connector(Arc::new(Direct::default()));
    let direct = dialer
        .clone()
        .with_direct_tls(TlsPolicy::default())
        .unwrap();
    assert!(format!("{direct:?}").contains("custom_connector: false"));
    let text = format!("{dialer:?} {dialer:#?}");
    assert!(text.contains("custom_connector: true") && text.contains("attempt_delay"));
    assert!(!text.contains("192.0.2.7") && !text.contains("29741"));
}

#[test]
fn upgrade_io_names_the_failed_operation() {
    let error = UpgradeIo::from_stream(None, std::io::Error::other("peer"));
    let failure = DialError::Io(crate::transport::IoOperation::Read, error);
    assert_eq!(failure.to_string(), "reading the WebSocket stream failed");
}

/// The connector is asked once more when the deadline is over, and what it says then counts.
#[test]
fn a_refused_login_is_told_also_when_the_time_is_over() {
    use straumr_dial::{Connect, ConnectReason, LoginRefusal};
    struct Refusing(Arc<straumr_test_support::HandClock>);
    impl Connector for Refusing {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async move {
                self.0.advance(Dialer::DEFAULT_TIMEOUT);
                Err(ConnectError::new(ConnectReason::AuthenticationRejected))
            })
        }
    }
    let clock = straumr_test_support::HandClock::new();
    let dialer = Dialer::new()
        .with_clock(clock.handle())
        .with_connector(Arc::new(Refusing(clock)));
    let options = crate::opening::client::ClientHandshake::template();
    let failure = crate::blocking::dial("ws://a.test/", &options, &dialer).err();
    let reason = failure.unwrap().reason;
    assert_eq!(reason.login_refusal(), Some(LoginRefusal::Rejected));
    assert_eq!(DialError::UpgradeTimeout.login_refusal(), None);
}

#[test]
fn upgrade_io_keeps_foreign_payloads_contained() {
    use straumr_test_wait::hostile::Payload;
    for depth in 0..4 {
        let error = UpgradeIo::from_stream(None, io::Error::other(Payload::depth(depth)));
        let source = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert!(source.get_ref().unwrap().is::<Payload>());
        drop(error);
    }
}
#[test]
fn settings_dialer() {
    let d = Dialer::new();
    let defaults = DialOptions::default();
    assert_eq!(d.timeout, Timeout::After(Dialer::DEFAULT_TIMEOUT));
    assert_eq!(d.options.keepalive, defaults.keepalive);
    assert_eq!(d.options.attempt_delay, defaults.attempt_delay);
}
