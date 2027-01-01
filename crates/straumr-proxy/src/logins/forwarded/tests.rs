use super::*;
use crate::{Proxy, credentials::Login};
use futures_lite::future::block_on;

async fn admitted(logins: &Logins, proxy: &Proxy) -> Admitted {
    if let Login::Http(HttpLogin::Header(header)) = proxy.login() {
        return Admitted::header(header.clone(), Arc::default());
    }
    let key = Key::configured(proxy).unwrap();
    logins.free(&key).await.unwrap();
    let backoff = straumr_base::time::Timeout::After(crate::tuning::login::LOGIN_BACKOFF);
    let route = crate::logins::test_route();
    let admitted = logins.admit_forward(route, key, backoff, Arc::default());
    admitted.await.unwrap()
}
fn system() -> Logins {
    Logins::new(straumr_base::Shared::new(Arc::new(
        straumr_host::SystemClock,
    )))
}

fn first(request: &mut Forwarded) -> Result<Option<http::HeaderValue>> {
    let head = Unsent::forwarded(&http::Method::GET, "http://o/");
    request.before_write(Some(head), &straumr_base::entropy::OsRng)
}
fn rest(request: &mut Forwarded) -> Result<Option<http::HeaderValue>> {
    request.before_write(None, &straumr_base::entropy::OsRng)
}

/// Two answers with one nonce, which the proxy calls stale on the first. The other has not
/// begun, or has.
#[test]
fn a_nonce_that_was_replaced_does_not_go_out() {
    use straumr_dial::Dispatch;
    use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED};
    let logins = system();
    let proxy = Proxy::parse("http://u:p@p").unwrap();
    let request = || {
        block_on(admitted(&logins, &proxy))
            .authorize(
                &http::Method::GET,
                "http://o/",
                &straumr_base::entropy::OsRng,
            )
            .unwrap()
    };
    let asks = |request: Forwarded, nonce: &str| {
        let offer = format!("Digest realm=r, nonce={nonce}, qop=auth, stale=true");
        let offer = [offer.as_bytes()];
        drop(request.response(PROXY_AUTHENTICATION_REQUIRED, &offer, Dispatch::Sent));
    };
    asks(request().1, "n");
    drop(request().1.response(OK, &[], Dispatch::Sent));
    let [stale, (_, mut waits), (_, mut begun)] = [(); 3].map(|()| request());
    assert!(first(&mut waits).unwrap().is_none());
    asks(stale.1, "m");
    let header = first(&mut waits).unwrap().unwrap();
    assert!(
        header
            .to_str()
            .unwrap()
            .contains("nonce=\"m\", nc=00000001")
    );
    assert!(rest(&mut begun).unwrap().is_none(), "it is no secret");
    // Making it again was no renewal. That one was spent by the first.
    asks(begun, "m");
    assert_eq!(logins.refusal_count(), 0);
    drop(waits.response(OK, &[], Dispatch::Sent));
}

/// A login that Basic cannot carry goes without one until the proxy asks. If that is known
/// before the first byte, the request has the password after all, and counts as one that
/// has. Here the handshakes have no turns. The tests of the network have them.
#[test]
fn a_head_without_a_login_gets_one_before_it_goes_out() {
    use crate::{Handshake, Limits, Step, Target};
    let logins = system();
    let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
    let (header, mut forward) = block_on(admitted(&logins, &proxy))
        .authorize(
            &http::Method::GET,
            "http://o/",
            &straumr_base::entropy::OsRng,
        )
        .unwrap();
    assert!(header.is_none());
    let [mut anonymous, mut waits, mut begun] = [(); 3].map(|()| {
        Handshake::selected(
            &proxy,
            &Target::parse("http://o/").unwrap(),
            Limits::default(),
            crate::auth::RouteLogin::select(&proxy, None),
            straumr_base::entropy::SharedEntropy::default(),
            Arc::clone(&forward.nonces),
        )
        .unwrap()
    });
    begun.sent(1).unwrap();
    let Step::Send { bytes: head, .. } = anonymous.step().unwrap() else {
        panic!("it has a request")
    };
    let n = head.len();
    anonymous.sent(n).unwrap();
    anonymous.flushed().unwrap();
    assert!(first(&mut forward).unwrap().is_none());
    let asks =
        b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\n\r\n";
    for byte in asks.chunks(1) {
        anonymous.received(byte).unwrap();
    }

    assert!(rest(&mut forward).unwrap().is_none());
    assert!(forward.writing.lock().upgrade().is_none());
    let header = first(&mut forward).unwrap().unwrap();
    assert!(header.as_bytes().starts_with(b"Digest "));
    assert!(forward.writing.lock().upgrade().is_some());
    assert!(first(&mut forward).unwrap().is_none());
    // A tunnel is better off with a challenge of its own until somebody has proven this one.
    assert!(matches!(
        waits.step().unwrap(),
        crate::Step::Send {
            disclosure: crate::Disclosure::Public | crate::Disclosure::Private,
            ..
        }
    ));
    drop(forward.response(
        straumr_http_core::status::OK,
        &[],
        straumr_dial::Dispatch::Sent,
    ));
    for (tunnel, digest) in [(&mut waits, true), (&mut begun, false)] {
        let mut io = std::io::Cursor::new(Vec::new());
        assert!(matches!(crate::drive(&mut io, tunnel), Err(Error::Closed)));
        let sent = String::from_utf8(io.into_inner()).unwrap();
        assert_eq!(sent.contains("Proxy-Authorization: Digest "), digest);
    }
}

#[test]
fn a_header_refusal_never_blocks_a_password() {
    use crate::model::{ForwardDispatch, ForwardLogin};
    use straumr_dial::Dispatch;
    use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED};
    let logins = system();
    let proxy = Proxy::parse("u:p@p")
        .unwrap()
        .with_header("Proxy-Authorization", "Bearer chosen")
        .unwrap();
    let request = || {
        let (header, request) = block_on(admitted(&logins, &proxy))
            .authorize(
                &http::Method::GET,
                "http://o/",
                &straumr_base::entropy::OsRng,
            )
            .unwrap();
        assert_eq!(header.unwrap(), "Bearer chosen");
        request
    };
    assert!(matches!(
        request().response(PROXY_AUTHENTICATION_REQUIRED, &[b"Basic"], Dispatch::Sent),
        Assessment::Challenged {
            dispatch: ForwardDispatch::Sent(ForwardLogin::Refused),
            error: Error::HeaderRejected
        }
    ));
    assert!(matches!(
        request().response(PROXY_AUTHENTICATION_REQUIRED, &[], Dispatch::MaybeSent),
        Assessment::Challenged {
            dispatch: ForwardDispatch::MaybeSent,
            error: Error::AuthenticationRequired
        }
    ));
    assert!(matches!(
        request().response(OK, &[], Dispatch::Sent),
        Assessment::Passed
    ));
    assert_eq!(logins.refusal_count(), 0);
}

#[test]
fn malformed_challenge_cannot_select_basic_on_a_forward_request() {
    let logins = system();
    let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
    block_on(async {
        let anonymous = async || {
            let (header, login) = admitted(&logins, &proxy)
                .await
                .authorize(
                    &http::Method::GET,
                    "http://o/",
                    &straumr_base::entropy::OsRng,
                )
                .unwrap();
            assert!(header.is_none());
            login
        };
        assert!(matches!(
            anonymous()
                .await
                .response(
                    straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                    &[b"Basic, NTLM !"],
                    straumr_dial::Dispatch::Sent
                )
                .result(),
            Err(Error::AuthenticationRequired)
        ));
        assert!(matches!(
            anonymous()
                .await
                .response(
                    straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                    &[b"NTLM !", b"Basic"],
                    straumr_dial::Dispatch::Sent
                )
                .result(),
            Err(Error::Invalid(crate::HandshakeInput::BasicCredentials))
        ));
    });
}

#[test]
fn a_forwarded_challenge_checks_the_digest_username_without_spending_a_count() {
    use straumr_dial::Dispatch;
    use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED;

    for hashed in [false, true] {
        let logins = system();
        let proxy = Proxy::parse("http://%FF:p@p").unwrap();
        let prepare = || {
            block_on(admitted(&logins, &proxy)).authorize(
                &http::Method::GET,
                "http://o/",
                &straumr_base::entropy::OsRng,
            )
        };
        let (header, login) = prepare().unwrap();
        assert!(header.unwrap().as_bytes().starts_with(b"Basic "));
        let offer = format!("Digest realm=r, nonce=n, qop=auth, userhash={hashed}");
        let result = login
            .response(
                PROXY_AUTHENTICATION_REQUIRED,
                &[offer.as_bytes()],
                Dispatch::Sent,
            )
            .result();
        if hashed {
            assert!(matches!(result, Err(Error::AuthenticationRequired)));
            let header = prepare().unwrap().0.unwrap();
            let value = header.to_str().unwrap();
            assert!(value.contains("userhash=true"));
            assert!(value.contains("nc=00000001"));
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid(crate::HandshakeInput::DigestCredentials))
            ));
        }
    }
}

#[test]
fn a_concurrent_digest_challenge_reaches_heads_that_have_not_begun() {
    use crate::{Handshake, Limits, Target};
    use straumr_dial::Dispatch;
    use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED};
    let logins = system();
    let proxy = Proxy::parse("http://u:p@p").unwrap();
    let another = || {
        block_on(admitted(&logins, &proxy))
            .authorize(
                &http::Method::GET,
                "http://o/",
                &straumr_base::entropy::OsRng,
            )
            .unwrap()
            .1
    };
    // A proven login admits two requests at once.
    another()
        .response(OK, &[], Dispatch::Sent)
        .result()
        .unwrap();
    let challenger = another();
    let [mut forward, mut half] = [(); 2].map(|()| {
        let forward = block_on(futures_lite::future::poll_once(admitted(&logins, &proxy)))
            .expect("a proven login no longer waits for its turn");
        let (header, forward) = forward
            .authorize(
                &http::Method::GET,
                "http://o/",
                &straumr_base::entropy::OsRng,
            )
            .unwrap();
        assert!(header.unwrap().as_bytes().starts_with(b"Basic "));
        forward
    });
    let nonces = Arc::clone(&forward.nonces);
    assert!(first(&mut forward).unwrap().is_none());
    let [mut connect, mut begun] = [(); 2].map(|()| {
        Handshake::selected(
            &proxy,
            &Target::parse("http://o/").unwrap(),
            Limits::default(),
            crate::auth::RouteLogin::select(&proxy, None),
            straumr_base::entropy::SharedEntropy::default(),
            Arc::clone(&nonces),
        )
        .unwrap()
    });
    begun.sent(1).unwrap();

    // While they wait for their sockets, another reply teaches the login Digest.
    assert!(matches!(
        challenger
            .response(
                PROXY_AUTHENTICATION_REQUIRED,
                &[b"Digest realm=r, nonce=n, qop=auth"],
                Dispatch::Sent,
            )
            .result(),
        Err(Error::AuthenticationRequired)
    ));
    let header = first(&mut forward).unwrap().unwrap();
    let header = header.to_str().unwrap();
    assert!(header.contains("uri=\"http://o/\"") && header.contains("nc=00000001"));
    // It takes one count, however often it is asked.
    for _ in 0..3 {
        assert!(first(&mut forward).unwrap().is_none());
    }
    assert!(rest(&mut forward).unwrap().is_none());
    let next = block_on(admitted(&logins, &proxy)).authorize(
        &http::Method::GET,
        "http://o/",
        &straumr_base::entropy::OsRng,
    );
    let next = next.unwrap().0.unwrap();
    assert!(next.to_str().unwrap().contains("nc=00000002"));
    // The reply is held against the Digest answer. To Basic it would be a refusal.
    assert!(matches!(
        forward.response(
            PROXY_AUTHENTICATION_REQUIRED,
            &[
                b"Basic realm=r",
                b"Digest realm=r, nonce=m, qop=auth, stale=true"
            ],
            Dispatch::Sent,
        ),
        Assessment::Challenged {
            dispatch: crate::model::ForwardDispatch::Sent(crate::model::ForwardLogin::Inconclusive),
            error: Error::AuthenticationRequired
        }
    ));
    assert!(matches!(
        rest(&mut half),
        Err(Error::AuthenticationRequired)
    ));
    // A tunnel takes its password back to be asked itself, unless a part of it is out. The
    // cursor has no reply.
    let mut io = std::io::Cursor::new(Vec::new());
    assert!(matches!(
        crate::drive(&mut io, &mut connect),
        Err(Error::Closed)
    ));
    let sent = String::from_utf8(io.into_inner()).unwrap();
    assert_eq!(sent.matches("CONNECT ").count(), 1, "{sent}");
    assert!(!sent.contains("Proxy-Authorization"), "{sent}");
    let mut io = std::io::Cursor::new(Vec::new());
    assert!(matches!(
        crate::drive(&mut io, &mut begun),
        Err(Error::AuthenticationRequired)
    ));
    assert!(io.into_inner().is_empty());
}
