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
        .unwrap()
        .bearer("secret")
        .unwrap()
        .header("X-Tenant", "secret")
        .unwrap()
        .header("cookie", "session=x")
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
    straumr_test_support::joined("the peer", patience(), t);
    straumr_test_support::joined("the peer", patience(), peer);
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
            .send(Request::new(Method::POST, &url).unwrap().body(body))
            .unwrap();
        assert_eq!(r.status, 307);
        assert_eq!(r.redirect_refused, refusal);
        assert_eq!(r.text().unwrap(), "stay");
        straumr_test_support::joined("the peer", patience(), t);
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
        let result = client.send(Request::get(&url).unwrap());
        straumr_test_support::joined("the peer", patience(), peer);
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
        let response = c.send(Request::new(Method::POST, &url).unwrap()).unwrap();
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
        straumr_test_support::joined("the peer", patience(), t);
    }
    // Somebody appends what a download gives. No redirect gets that far.
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 4\r\n\r\npage")
            .unwrap();
    });
    let pinned = resume::download(&url, resume::ByteOffset(3), "\"one\"").unwrap();
    let error = BlockingClient::try_new(setup())
        .unwrap()
        .send(pinned)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Resume);
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(!error.unprocessed());
    straumr_test_support::joined("the peer", patience(), t);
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
                    socket::LookupError::Missing(io::Error::from(io::ErrorKind::NotFound))
                })?;
                Ok(vec![(ip, port).into()])
            })
        }
    }
    let c = BlockingClient::try_new(Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
        dial: straumr_dial::DialOptions {
            resolver: Some(Arc::new(Missing)),
            ..Default::default()
        },
        ..setup()
    })
    .unwrap();
    let error = c
        .send(Request::new(Method::POST, &url).unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(error.redirected() && !error.unprocessed());
    assert_eq!(error.connection_reused(), None);
    straumr_test_support::joined("the peer", patience(), t);

    // The same failure of a first request.
    let error = c
        .send(Request::get("http://other.invalid/").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert!(error.unprocessed() && !error.redirected());
}

/// The error of a request that was refused is no evidence about another one
/// that it ends up in.
#[test]
#[cfg(feature = "h2")]
fn driver_an_error_of_another_request_brings_no_evidence() {
    #[derive(Clone, Copy, PartialEq)]
    enum At {
        Connector,
        Write,
        Response,
    }
    struct Foreign(ConnectError, At);
    impl ForwardProxy for Foreign {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            Box::new(Foreign(self.0.clone(), self.1))
        }
    }
    impl ForwardRequest for Foreign {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Foreign {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            if self.1 == At::Write {
                Err(self.0.clone())
            } else {
                Ok(())
            }
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            Err(self.0.clone())
        }
    }
    impl Connector for Foreign {
        fn connect(&self, target: Target) -> Connect<'_> {
            let (error, at) = (self.0.clone(), self.1);
            Box::pin(async move {
                if at == At::Connector {
                    return Err(error);
                }
                let mut transport = Tcp.connect(target).await?;
                transport = Transport::forward(
                    transport.into_parts().io,
                    Box::new(Foreign(error, at)),
                    Hop::Plain,
                );
                Ok(transport)
            })
        }
    }
    let refused = h2_result(frame(3, 0, 1, &7u32.to_be_bytes())).unwrap_err();
    let unbuilt = Request::get("https://[").err().unwrap();
    assert!(refused.unprocessed() && unbuilt.unprocessed());
    for (refused, (at, dispatch, unprocessed)) in [&refused, &unbuilt].into_iter().flat_map(|e| {
        [
            (At::Connector, Dispatch::NotSent, true),
            (At::Write, Dispatch::NotSent, true),
            (At::Response, Dispatch::Sent, false),
        ]
        .map(|case| (e, case))
    }) {
        let (url, t) = if at == At::Connector {
            ("http://a.invalid/".into(), None)
        } else {
            let (url, t) = server(move |mut s| {
                if at == At::Response {
                    head(&mut s);
                    s.write_all(b"HTTP/1.1 204 Empty\r\n\r\n").unwrap();
                }
                drop(io::copy(&mut s, &mut io::sink()));
            });
            (url, Some(t))
        };
        let c = BlockingClient::try_new(Config {
            connector: Arc::new(Foreign(
                ConnectError::new(ConnectReason::Proxy).with_source(refused.clone()),
                at,
            )),
            ..setup()
        })
        .unwrap();
        let error = c
            .send(Request::new(Method::POST, &url).unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Proxy);
        assert_eq!(
            std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<Error>()
                .unwrap()
                .kind(),
            refused.kind()
        );
        assert_eq!(error.stream(), None);
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.dispatch(), Some(dispatch));
        assert_eq!(error.unprocessed(), unprocessed);
        if let Some(t) = t {
            straumr_test_support::joined("the peer", patience(), t);
        }
    }
    // From where the answer is copied to.
    struct Sink(Error);
    impl Write for Sink {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.clone().into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // One that was answered is no better: it is still about another request.
    let answered = h2_result(frame(1, 4, 1, b"\x88")).unwrap_err();
    assert_eq!(answered.kind(), ErrorKind::Truncated);
    assert!(!answered.unprocessed());
    for foreign in [&refused, &unbuilt, &answered] {
        let (url, t) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .unwrap();
        });
        let post = Request::new(Method::POST, &url).unwrap();
        let mut response = BlockingClient::try_new(setup())
            .unwrap()
            .send(post)
            .unwrap();
        let error: Error = io::copy(&mut response, &mut Sink(foreign.clone()))
            .unwrap_err()
            .into();
        assert_eq!((error.kind(), error.dispatch()), (ErrorKind::Io, None));
        assert!(error.origin().is_none() && error.stream().is_none());
        assert!(!error.unprocessed());
        straumr_test_support::joined("the peer", patience(), t);
    }
    // As the reader of a body, once some of the request is out.
    let (url, t) = server(|mut s| drop(io::copy(&mut s, &mut io::sink())));
    let failing = futures_lite::stream::iter([
        Ok(Bytes::from_static(b"some")),
        Err(io::Error::other(refused)),
    ]);
    let request = Request::new(Method::POST, &url)
        .unwrap()
        .body(Body::chunks(failing, None));
    let error = BlockingClient::try_new(setup())
        .unwrap()
        .send(request)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    assert_eq!(error.dispatch(), Some(Dispatch::MaybeSent));
    assert!(!error.unprocessed());
    straumr_test_support::joined("the peer", patience(), t);
}

/// The dial that a redirect led to is shared, and what came before it is not.
#[cfg(feature = "tokio")]
#[test]
#[cfg(feature = "h2")]
fn tokio_a_shared_dial_failure_says_of_each_request_what_is_its_own() {
    use straumr_test_support::{join_woken, when_woken};
    #[derive(Default)]
    struct Gate {
        dials: AtomicUsize,
        dialing: tokio::sync::Notify,
        open: tokio::sync::Notify,
    }
    struct Shared(Arc<Gate>);
    impl Connector for Shared {
        fn connect(&self, target: Target) -> Connect<'_> {
            let gate = Arc::clone(&self.0);
            Box::pin(async move {
                if target.origin.url().host_str() != Some("other.invalid") {
                    return Tcp.connect(target).await;
                }
                gate.dials.fetch_add(1, Ordering::SeqCst);
                gate.dialing.notify_one();
                gate.open.notified().await;
                Err(ConnectError::new(ConnectReason::Other))
            })
        }
    }
    let (url, peer) = h2_peer(|s| {
        // 303 with a Location.
        let mut block = b"\x08\x03303\x6e\x15".to_vec();
        block.extend_from_slice(b"http://other.invalid/");
        s.write_all(&frame(1, 5, 1, &block)).unwrap();
        until_closed(s);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let gate = Arc::new(Gate::default());
            let c = Client::try_tokio(Config {
                protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
                connector: Arc::new(Shared(Arc::clone(&gate))),
                redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
                ..setup()
            })
            .unwrap();
            // Each by its own wakes from the start, or the one would hear of the failure as the
            // other is woken.
            let mut post = when_woken(c.send(Request::new(Method::POST, &url).unwrap()));
            tokio::select! {
                _ = &mut post => panic!("no dial for the redirect"),
                () = gate.dialing.notified() => {}
            }
            let waiter = c.send(Request::get("http://other.invalid/").unwrap());
            let mut waiter = when_woken(waiter);
            assert!(futures_lite::future::poll_once(&mut waiter).await.is_none());
            gate.open.notify_one();
            let (post, waiter) = join_woken!(post, waiter);
            let (post, waiter) = (post.err().unwrap(), waiter.err().unwrap());
            assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
            assert_eq!(
                (post.kind(), waiter.kind()),
                (ErrorKind::Connect, ErrorKind::Connect)
            );
            assert_eq!(post.dispatch(), Some(Dispatch::Sent));
            assert!(post.redirected() && !post.unprocessed());
            assert_eq!(waiter.dispatch(), Some(Dispatch::NotSent));
            assert!(waiter.unprocessed() && !waiter.redirected());
        });
    straumr_test_support::joined("the peer", patience(), peer);
}

#[test]
fn driver_redirect_proxy_setup_failure_reports_prior_dispatch() {
    struct Route(ConnectError);
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect<'_> {
            let error = self.0.clone();
            Box::pin(async move {
                if target.origin.url().host_str() == Some("other.invalid") {
                    return Err(error);
                }
                Tcp.connect(target).await
            })
        }
    }

    for reason in [
        ConnectReason::Proxy,
        ConnectReason::Tls(TlsFailure::new(TlsPeer::Proxy, &io::Error::other("setup"))),
        ConnectReason::Refused(StatusCode::BAD_GATEWAY),
        ConnectReason::Socks,
        ConnectReason::AuthenticationRequired,
        ConnectReason::AuthenticationRejected,
        ConnectReason::Random,
    ] {
        let failure = ConnectError::new(reason);
        let kind = ErrorKind::from(failure.kind());
        let staged = matches!(
            kind,
            ErrorKind::ProxyAuthenticationRequired
                | ErrorKind::ProxyAuthenticationRejected
                | ErrorKind::Local(_)
        );
        let failure = if staged {
            failure.with_source(io::Error::other("setup"))
        } else {
            failure
        };
        let (url, peer) = server(|mut stream| {
            head(&mut stream);
            stream.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let client = BlockingClient::try_new(Config {
            connector: Arc::new(Route(failure)),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::new(Method::GET, &url).unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
        assert_eq!(
            error.origin(),
            Some(&Url::parse("http://other.invalid").unwrap().origin())
        );
        if staged {
            assert!(std::error::Error::source(&error).unwrap().is::<io::Error>());
        }
        straumr_test_support::joined("the peer", patience(), peer);
    }
}

#[test]
fn driver_redirect_forward_failure_depends_on_bytes_written() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    #[derive(Clone, Copy)]
    enum Fail {
        Authorization,
        FirstWrite,
        AfterOneByte,
        DuringWrite,
    }
    impl ForwardProxy for Fail {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            Box::new(*self)
        }
    }
    impl ForwardRequest for Fail {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            if matches!(*self, Self::Authorization) {
                return Err(ConnectError::new(ConnectReason::Random));
            }
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Fail {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            if matches!(self, Self::DuringWrite) {
                return Ok(());
            }
            if matches!(self, Self::AfterOneByte) {
                *self = Self::FirstWrite;
                return Ok(());
            }
            Err(ConnectError::new(ConnectReason::AuthenticationRejected))
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            unreachable!()
        }
    }
    struct OneByte(Fail);
    impl futures_lite::AsyncRead for OneByte {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl futures_lite::AsyncWrite for OneByte {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if matches!(self.0, Fail::DuringWrite) {
                return Poll::Ready(Err(io::Error::other("flush failed")));
            }
            Poll::Ready(Ok(data.len().min(1)))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Connector for Fail {
        fn connect(&self, target: Target) -> Connect<'_> {
            if target.origin.url().host_str() != Some("other.invalid") {
                return Tcp.connect(target);
            }
            let mut transport = Transport::origin(OneByte(*self), HttpProtocol::Http1);
            transport = Transport::forward(transport.into_parts().io, Box::new(*self), Hop::Plain);
            Box::pin(async move { Ok(transport) })
        }
    }
    for fail in [
        Fail::Authorization,
        Fail::FirstWrite,
        Fail::AfterOneByte,
        Fail::DuringWrite,
    ] {
        let (url, peer) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let client = BlockingClient::try_new(Config {
            connector: Arc::new(fail),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        })
        .unwrap();
        let error = client.send(Request::get(&url).unwrap()).err().unwrap();
        assert_eq!(
            error.kind(),
            match fail {
                Fail::Authorization => ErrorKind::Local(LocalKind::Random),
                Fail::FirstWrite => ErrorKind::ProxyAuthenticationRejected,
                Fail::AfterOneByte | Fail::DuringWrite => ErrorKind::Transport,
            }
        );
        if matches!(fail, Fail::AfterOneByte) {
            let cause = std::error::Error::source(&error)
                .and_then(|e| e.downcast_ref::<Error>())
                .unwrap();
            assert_eq!(cause.kind(), ErrorKind::ProxyAuthenticationRejected);
        }
        assert_eq!(error.connect_stage(), None);
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        straumr_test_support::joined("the peer", patience(), peer);
    }
}
