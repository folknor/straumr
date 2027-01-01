use super::*;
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
    #[derive(Clone)]
    struct Foreign(ConnectError, At);
    impl ForwardProxy for Foreign {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            Box::new(Foreign(self.0.clone(), self.1))
        }
    }
    impl ForwardRequest for Foreign {
        fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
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
            &mut self,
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
    let unbuilt = Request::get("https://[").build().err().unwrap();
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
            connector: straumr_base::Shared::new(Arc::new(Foreign(
                ConnectError::new(ConnectReason::Proxy).with_source(refused.clone()),
                at,
            ))),
            ..setup()
        })
        .unwrap();
        let error = c
            .send(Request::builder(Method::POST, &url).build().unwrap())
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
            straumr_test_wait::joined("the peer", patience(), t);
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
        let post = Request::builder(Method::POST, &url).build().unwrap();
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
        straumr_test_wait::joined("the peer", patience(), t);
    }
    // As the reader of a body, once some of the request is out.
    let (url, t) = server(|mut s| drop(io::copy(&mut s, &mut io::sink())));
    let failing = futures_lite::stream::iter([
        Ok(Bytes::from_static(b"some")),
        Err(io::Error::other(refused)),
    ]);
    let request = Request::builder(Method::POST, &url)
        .body(Body::chunks(failing, None))
        .build()
        .unwrap();
    let error = BlockingClient::try_new(setup())
        .unwrap()
        .send(request)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    assert_eq!(error.dispatch(), Some(Dispatch::MaybeSent));
    assert!(!error.unprocessed());
    straumr_test_wait::joined("the peer", patience(), t);
}

/// The dial that a redirect led to is shared, and what came before it is not.
#[cfg(feature = "tokio")]
#[test]
#[cfg(feature = "h2")]
fn tokio_a_shared_dial_failure_says_of_each_request_what_is_its_own() {
    use straumr_test_wait::{join_woken, when_woken};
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
                connector: straumr_base::Shared::new(Arc::new(Shared(Arc::clone(&gate)))),
                redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
                ..setup()
            })
            .unwrap();
            // Each by its own wakes from the start, or the one would hear of the failure as the
            // other is woken.
            let mut post =
                when_woken(c.send(Request::builder(Method::POST, &url).build().unwrap()));
            tokio::select! {
                _ = &mut post => panic!("no dial for the redirect"),
                () = gate.dialing.notified() => {}
            }
            let waiter = c.send(Request::get("http://other.invalid/").build().unwrap());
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
    straumr_test_wait::joined("the peer", patience(), peer);
}
