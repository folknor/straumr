use super::*;

#[test]
fn driver_override_redirect() {
    let (url, peer) = server(|mut s| {
        let received = head(&mut s);
        assert!(!received.contains("secret"));
        assert!(!received.contains("cookie"));
        assert!(received.starts_with("get / "));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let (from, t) = server(move |mut s| {
        let received = head(&mut s);
        assert!(received.contains("host: site.invalid\r\n"));
        assert!(received.contains("user-agent: secret"));
        write!(
            s,
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let mut cfg = Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
        user_agent: Some({
            let mut agent = http::HeaderValue::from_static("secret");
            agent.set_sensitive(true);
            agent
        }),
        ..setup()
    };
    cfg.addresses
        .insert("site.invalid", from[7..from.len() - 1].parse().unwrap())
        .unwrap();
    let r = Request::get("http://site.invalid/")
        .bearer("secret")
        .header("X-Tenant", "secret")
        .header("cookie", "session=x")
        .build()
        .unwrap();
    assert_eq!(
        BlockingClient::try_new(cfg)
            .unwrap()
            .send(r)
            .unwrap()
            .text()
            .unwrap(),
        "ok"
    );
    straumr_test_wait::joined("the peer", patience(), t);
    straumr_test_wait::joined("the peer", patience(), peer);
}

#[test]
fn driver_manual_redirect_and_cross_origin_secrets() {
    let cap = std::num::NonZeroUsize::new(5).unwrap();
    for (policy, location, refusal) in [
        (Redirect::Manual, "http://other.invalid/", None),
        (
            Redirect::Follow(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOriginBody),
        ),
        (
            Redirect::SameOrigin(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOrigin),
        ),
        (
            Redirect::Follow(cap),
            "/next",
            Some(RedirectRefusal::UnreplayableBody),
        ),
        (Redirect::Follow(cap), "", None),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            let mut buf = [0; 6];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"secret");
            let location = if location.is_empty() {
                String::new()
            } else {
                format!("Location: {location}\r\n")
            };
            write!(
                s,
                "HTTP/1.1 307 Redirect\r\n{location}Content-Length: 4\r\n\r\nstay"
            )
            .unwrap();
        });
        let c = BlockingClient::try_new(Config {
            redirects: policy,
            ..setup()
        })
        .unwrap();
        let body = if refusal == Some(RedirectRefusal::UnreplayableBody) {
            Body::stream(futures_lite::io::Cursor::new(b"secret"), Some(6))
        } else {
            Body::bytes("secret")
        };
        let r = c
            .send(
                Request::builder(Method::POST, &url)
                    .body(body)
                    .build()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(r.status, 307);
        assert_eq!(r.redirect_refused, refusal);
        assert_eq!(r.text().unwrap(), "stay");
        straumr_test_wait::joined("the peer", patience(), t);
    }
}

#[test]
fn driver_duplicate_locations_are_refused_only_for_followed_statuses() {
    for (status, policy, refused) in [
        (
            300,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            304,
            Redirect::SameOrigin(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            302,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            true,
        ),
        (302, Redirect::Manual, false),
    ] {
        let (url, peer) = server(move |mut stream| {
            head(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status} Status\r\nLocation: /first\r\nLocation: /second\r\n\r\n"
            )
            .unwrap();
        });
        let client = BlockingClient::try_new(Config {
            redirects: policy,
            total_timeout: straumr_base::time::Timeout::After(Duration::from_secs(1)),
            ..setup()
        })
        .unwrap();
        let result = client.send(Request::get(&url).build().unwrap());
        straumr_test_wait::joined("the peer", patience(), peer);
        let response = result.unwrap();
        assert_eq!(response.status, status);
        assert_eq!(
            response.redirect_refused,
            refused.then_some(RedirectRefusal::InvalidLocation)
        );
    }
}

/// The caller gets the response, with its body, and nothing is sent on.
#[test]
fn driver_a_redirect_that_cannot_be_followed_is_the_response() {
    let one = Redirect::Follow(std::num::NonZeroUsize::MIN);
    for location in [
        "http://other.invalid/",
        "http://u:p@localhost/",
        "ftp://localhost/",
        "/%zz",
    ] {
        let (url, t) = server(move |mut s| {
            assert!(head(&mut s).starts_with("post "));
            write!(
                s,
                "HTTP/1.1 303 See Other\r\nLocation: {location}\r\nContent-Length: 4\r\n\r\nstay"
            )
            .unwrap();
        });
        let c = BlockingClient::try_new(Config {
            redirects: one,
            scheme_policy: straumr_http::SchemePolicy::HttpsOrLoopback,
            ..setup()
        })
        .unwrap();
        let response = c
            .send(Request::builder(Method::POST, &url).build().unwrap())
            .unwrap();
        assert_eq!(response.status, 303);
        let reason = if location == "/%zz" {
            RedirectRefusal::InvalidLocation
        } else {
            let invalid = match location {
                "http://other.invalid/" => AdmissionRule::SchemePolicy,
                "http://u:p@localhost/" => AdmissionRule::UrlCredentials,
                _ => AdmissionRule::Scheme,
            };
            RedirectRefusal::Inadmissible(AdmissionFailure::Request(invalid))
        };
        assert_eq!(response.redirect_refused, Some(reason), "{location}");
        assert_eq!(response.text().unwrap(), "stay");
        straumr_test_wait::joined("the peer", patience(), t);
    }
    // Somebody appends what a download gives. No redirect gets that far.
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 4\r\n\r\npage")
            .unwrap();
    });
    let pinned = resume::download(&url, resume::ByteOffset(3), "\"one\"")
        .build()
        .unwrap();
    let error = BlockingClient::try_new(setup())
        .unwrap()
        .send(pinned)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Resume);
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(!error.unprocessed());
    straumr_test_wait::joined("the peer", patience(), t);
}

/// The POST was acted on. That the lookup after it sent nothing must not make
/// anybody send it again.
#[test]
fn driver_a_failure_behind_a_redirect_is_about_the_whole_call() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            let address = host.parse::<std::net::IpAddr>();
            Box::pin(async move {
                let ip = address.map_err(|_| {
                    socket::LookupError::Missing(io::Error::from(io::ErrorKind::NotFound).into())
                })?;
                Ok(vec![(ip, port).into()])
            })
        }
    }
    let c = BlockingClient::try_new(Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
        dial: straumr_dial::DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Missing))),
            ..Default::default()
        },
        ..setup()
    })
    .unwrap();
    let error = c
        .send(Request::builder(Method::POST, &url).build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(error.redirected() && !error.unprocessed());
    assert_eq!(error.connection_reused(), None);
    straumr_test_wait::joined("the peer", patience(), t);

    // The same failure of a first request.
    let error = c
        .send(Request::get("http://other.invalid/").build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert!(error.unprocessed() && !error.redirected());
}
