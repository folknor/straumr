use super::*;
use std::collections::HashMap;

/// Keeps what it was asked for and hands out an HTTP/2 stream.
#[derive(Default)]
struct Wrong(Arc<Mutex<HashMap<String, straumr_http::RouteRequirement>>>);
impl Connector for Wrong {
    fn connect(&self, target: Target) -> Connect<'_> {
        let asked = target.origin.url().to_string();
        self.0.lock().unwrap().insert(asked, target.requirement);
        Box::pin(async move {
            let mut transport = straumr_http::Tcp.connect(target).await?;
            transport.route = straumr_http::TransportRoute::Origin(Protocol::Http2);
            Ok::<Transport, _>(transport)
        })
    }
}

#[test]
fn test_connector_contract() {
    let addr = silent();
    let wrong = Wrong::default();
    let asked = std::sync::Arc::<_>::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));
    fails(&format!("ws://{addr}/a?b"), &request(), &dialer, |e| {
        let protocol = straumr_http::ErrorKind::Invalid;
        assert!(
            matches!(e, DialError::Connector(e) if e.kind() == protocol),
            "{e:?}"
        );
    });
    let asked = asked.lock().unwrap();
    assert_eq!(
        asked.get(&format!("http://{addr}/a?b")),
        Some(&straumr_http::RouteRequirement::Tunnel)
    );
}

#[test]
fn test_invalid_requests_dial_nothing() {
    let wrong = Wrong::default();
    let asked = std::sync::Arc::<_>::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));

    let plain = ClientHandshake::try_new().unwrap();
    for name in [
        "Proxy-Authorization",
        "Keep-Alive",
        "TE",
        "Trailer",
        "Proxy-Connection",
        "Expect",
    ] {
        assert!(plain.clone().with_header(name, b"x").is_err(), "{name}");
    }
    assert!(plain.clone().with_header("host", b"b.example").is_err());
    assert!(plain.clone().with_header("x", b"a\r\nb: c").is_err());
    assert!(plain.clone().with_protocols(&["a b"]).is_err());
    for (url, request) in [
        ("http://a.example/", plain.clone()),
        ("ws://u:p@a.example/", plain.clone()),
        ("ws://xn--a/", plain.clone()),
        ("ws://%61.example/", plain.clone()),
        ("ws://0x7f.1/", plain.clone()),
        ("ws://127.0.0.1./", plain.clone()),
        ("ws://a.example\\@b.example/", plain.clone()),
    ] {
        fails(url, &request, &dialer, |e| {
            assert!(matches!(e, DialError::Url(_)), "{url} {e:?}");
        });
    }
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn nonce_and_mask_failures_precede_connect() {
    use straumr_ws::WsError;
    use straumr_ws::straumr_crypto::rng::{RngError, entropy_source};
    let wrong = Wrong::default();
    let asked = Arc::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));
    for fail_at in [16, 1024] {
        let dialer = dialer.clone().with_entropy(entropy_source(move |bytes| {
            if bytes.len() == fail_at {
                return Err(RngError::Unavailable);
            }
            bytes.fill(1);
            Ok(())
        }));
        fails(
            "ws://a.example/",
            &ClientHandshake::template(),
            &dialer,
            |e| {
                assert!(
                    matches!(
                        e,
                        DialError::ConnectionSetup(WsError::RandomUnavailable(
                            RngError::Unavailable
                        ))
                    ),
                    "{e:?}"
                );
            },
        );
    }
    assert!(asked.lock().unwrap().is_empty());
}
