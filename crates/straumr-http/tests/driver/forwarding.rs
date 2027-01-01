use super::*;
#[test]
fn forwarding_checks_credentials_only_while_writing_the_head() {
    #[derive(Clone)]
    struct Route(Arc<std::sync::atomic::AtomicBool>);
    impl ForwardProxy for Route {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            Box::new(Route(Arc::<_>::clone(&self.0)))
        }
    }
    impl ForwardRequest for Route {
        fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
            })
        }
    }
    impl ForwardExchange for Route {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            if self.0.load(Ordering::SeqCst) {
                Err(ConnectError::new(ConnectReason::AuthenticationRejected))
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
            Ok(())
        }
    }
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect<'_> {
            let login = Route(std::sync::Arc::<_>::clone(&self.0));
            Box::pin(async move {
                let mut stream = Tcp.connect(target).await?;
                stream = Transport::forward(stream.into_parts().io, Box::new(login), Hop::Plain);
                Ok(stream)
            })
        }
    }
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(Route(std::sync::Arc::<_>::clone(&revoked)))),
        ..setup()
    })
    .unwrap();
    let (url, t) = server(move |mut s| {
        assert!(head(&mut s).starts_with("put http://"));
        revoked.store(true, Ordering::SeqCst);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let mut data = [0; 3];
        s.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"abc");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let req = Request::builder(Method::PUT, &url)
        .body(Body::bytes("abc"))
        .expect_continue()
        .build()
        .unwrap();
    let r = c.send(req).unwrap();
    assert!(r.upload_complete());
    assert_eq!(r.text().unwrap(), "ok");
    straumr_test_wait::joined("the peer", patience(), t);
}

#[test]
fn driver_redirect_proxy_setup_failure_reports_prior_dispatch() {
    #[derive(Clone)]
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
            connector: straumr_base::Shared::new(Arc::new(Route(failure))),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::builder(Method::GET, &url).build().unwrap())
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
        straumr_test_wait::joined("the peer", patience(), peer);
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
        fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            if matches!(*self, Self::Authorization) {
                return Err(ConnectError::new(ConnectReason::Random));
            }
            Ok(PreparedForward {
                header: None,
                exchange: straumr_base::panics::Contained::new(Box::new(*self)),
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
            &mut self,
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
            connector: straumr_base::Shared::new(Arc::new(fail)),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::get(&url).build().unwrap())
            .err()
            .unwrap();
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
        straumr_test_wait::joined("the peer", patience(), peer);
    }
}
