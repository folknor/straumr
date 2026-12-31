use super::*;
use crate::ClientHandshake;

#[test]
fn connector_rejection_is_specific_to_dial() {
    assert!(matches!(
        connector_origin(&WsUrl::parse("ws://xn--a/").unwrap()),
        Err(crate::UrlError::Connector)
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
            .write_request(ws.authority(), ws.target(), &mut request)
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
    let prepare = || dialer.prepare("ws://example.test/", &template, Driver::Blocking);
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

#[cfg(feature = "tokio")]
#[test]
fn a_dial_wake_keeps_other_io_and_panics_out_of_the_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Task(AtomicUsize);
    impl std::task::Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
            straumr_host::say_loss(|| io::ErrorKind::BrokenPipe.into());
            panic!("executor failed");
        }
    }

    let task = Arc::new(Task(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&task));
    let relay = Relay::default();
    let mut work = std::pin::pin!(poll_fn(|cx| {
        cx.waker().wake_by_ref();
        Poll::<()>::Pending
    }));
    for count in 1..=2 {
        let (result, loss) = straumr_host::read_until_loss(|| {
            relay.poll(&Context::from_waker(&waker), work.as_mut())
        });
        assert!(result.is_pending());
        assert!(loss.is_none());
        assert_eq!(task.0.load(Ordering::Relaxed), count);
    }
}

/// A stream that fails with this in whatever is asked of it.
struct Fails(io::ErrorKind);
impl Fails {
    fn fail<T>(&self) -> Poll<io::Result<T>> {
        Poll::Ready(Err(io::Error::new(self.0, "gone")))
    }
}
impl AsyncRead for Fails {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.fail()
    }
}
impl AsyncWrite for Fails {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.fail()
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.fail()
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.fail()
    }
}

#[test]
fn a_dialled_stream_that_calls_its_end_a_timeout_is_not_out_of_time() {
    use io::ErrorKind::{BrokenPipe, TimedOut, WouldBlock};

    let mut cx = Context::from_waker(std::task::Waker::noop());
    for kind in [TimedOut, WouldBlock, BrokenPipe] {
        use crate::driver::{
            Output, OutputOp, ReadFeedback,
            port::{Input, Polled, Port},
        };
        let mut io: Box<dyn Duplex> = Box::new(Fails(kind));
        let mut port = Polled {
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
            let first = straumr_host::ended_by(&error);
            assert_eq!(first.is_some(), kind != BrokenPipe);
            assert_eq!(first.unwrap_or(&error).kind(), kind);
            assert!(!crate::Error::from(error).is_timeout());
        }
    }
}
