//! Absolute-form eligibility and the login held across a forwarded request.
#[cfg(feature = "http-connector")]
pub(crate) mod adapter;
#[cfg(feature = "http-connector")]
use crate::{
    HandshakeError as Error,
    auth::{Attempt, Change, Disclosure, FollowUp, Nonces, Prepared, Unsent},
    logins::Permit,
};
use crate::{HandshakeResult as Result, Proxy, ProxyConnector};
#[cfg(feature = "http-connector")]
use futures_lite::{AsyncRead, AsyncWrite};
#[cfg(feature = "http-connector")]
use std::{
    io,
    pin::Pin,
    sync::{Arc, Weak, atomic::AtomicBool},
    task::{Context, Poll},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Tunnel,
    Forward,
}

impl Mode {
    #[cfg(feature = "http-connector")]
    pub fn for_request(
        enabled: bool,
        request: &straumr_dial::Target,
        target: &crate::Target,
    ) -> Self {
        if enabled
            && request.requirement != straumr_dial::RouteRequirement::Tunnel
            && matches!(
                target.scheme(),
                crate::TargetScheme::Web(straumr_http_core::WebScheme::Http)
            )
            && request.address.is_none()
            && request.preferred_protocol == straumr_dial::HttpProtocol::Http1
        {
            Self::Forward
        } else {
            Self::Tunnel
        }
    }

    pub fn allows_forwarding(self, proxy: &Proxy) -> bool {
        self == Self::Forward && proxy.connect_headers.is_empty()
    }
}

/// A proxy that is there for the requests of a connection.
///
/// It has no turn with the login. Nobody knows when the next request comes, or whether, and
/// others would wait for that.
#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
#[derive(Clone)]
pub(crate) enum Forward {
    Anonymous,
    Header(http::HeaderValue),
    Password(crate::logins::Key),
}
impl Forward {
    /// Wait before dialing, but take the turn only once a request is ready.
    pub async fn prepare(&self, routes: &ProxyConnector) -> Result<()> {
        if let Self::Password(key) = self {
            routes.login_is_free(key).await?;
        }
        Ok(())
    }
}
/// The turn to use a login, for a request that is there.
#[cfg(feature = "http-connector")]
pub(crate) struct Admitted {
    login: crate::auth::HttpLogin<crate::auth::Selected>,
    nonces: Arc<Nonces>,
    permit: Option<Permit>,
    /// That of [`Watched`].
    taken: Arc<Writing>,
}
/// The same once the login for the request is chosen.
#[cfg(feature = "http-connector")]
pub(crate) struct Forwarded {
    permit: Option<Permit>,
    nonces: Arc<Nonces>,
    used: Attempt,
    /// That of [`Watched`].
    taken: Arc<Writing>,
}

#[cfg(feature = "http-connector")]
pub(crate) type Writing = crate::locks::WritingLock<Weak<AtomicBool>>;

/// The stream that forwarded requests are written to, one after the other. It sees for itself
/// whether the last one can have left, whoever writes it and however that ends.
#[cfg(feature = "http-connector")]
pub(crate) struct Watched<T> {
    io: T,
    /// Some of what was written of the last request was taken, or may have been.
    taken: Arc<Writing>,
}
#[cfg(feature = "http-connector")]
impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}
#[cfg(feature = "http-connector")]
impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        // Never hold the registration lock over a foreign write.
        let active = this.taken.lock().upgrade();
        let mut write = || Pin::new(&mut this.io).poll_write(cx, buf);
        match active {
            Some(flag) => crate::logins::sending(&flag, write),
            None => write(),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_close(cx)
    }
}

#[cfg(feature = "http-connector")]
impl<T> Watched<T> {
    /// The stream for the requests. What it takes counts as sent. The second is for
    /// [`Forward::admit`].
    pub fn new(io: T) -> (Self, Arc<Writing>) {
        let taken = Arc::<Writing>::default();
        let of = Arc::clone(&taken);
        (Self { io, taken: of }, taken)
    }
}
#[cfg(feature = "http-connector")]
impl Forward {
    /// Waits for the turn. The task of the connection polls this, so nobody else has to.
    pub async fn admit(
        self,
        route: crate::model::ProxyRoute,
        routes: ProxyConnector,
        taken: Arc<Writing>,
    ) -> Result<Admitted> {
        use crate::auth::HttpLogin;
        let (login, permit) = match self {
            Self::Anonymous => (HttpLogin::Anonymous, None),
            Self::Header(header) => (HttpLogin::Header(header), None),
            Self::Password(key) => {
                let permit = routes.admit(route, &key, None).await?;
                (HttpLogin::Password(key.into_credentials()), Some(permit))
            }
        };
        let nonces = permit.as_ref().map(Permit::nonces).unwrap_or_default();
        Ok(Admitted {
            login,
            nonces,
            permit,
            taken,
        })
    }
}

#[cfg(feature = "http-connector")]
impl Admitted {
    /// Chosen now and not with the route: another request can have learned since
    /// that the proxy wants Digest, or with which nonce. A failure gives up the turn,
    /// which others may be waiting for.
    pub fn authorize(
        mut self,
        method: &http::Method,
        uri: &str,
        entropy: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<(Option<http::HeaderValue>, Forwarded)> {
        let Prepared {
            login: used,
            authorization: header,
        } = Attempt::initial(
            self.login,
            &self.nonces,
            Unsent::forwarded(method, uri),
            entropy,
        )?;
        if used.disclosure() == Disclosure::Password {
            watch(&mut self.permit, &self.taken)?;
        }
        Ok((
            header,
            Forwarded {
                permit: self.permit,
                nonces: self.nonces,
                used,
                taken: self.taken,
            },
        ))
    }
}

#[cfg(feature = "http-connector")]
impl<'a> Unsent<'a> {
    /// What the proxy asks such a request for, only the next one can answer.
    pub fn forwarded(method: &'a http::Method, uri: &'a str) -> Self {
        Self {
            method: method.as_str(),
            uri,
            follow_up: FollowUp::None,
        }
    }
}

/// The password is in the request from here on. What went out of the requests before had
/// other turns.
#[cfg(feature = "http-connector")]
fn watch(permit: &mut Option<Permit>, taken: &Writing) -> Result<()> {
    permit
        .as_mut()
        .ok_or(Error::Internal(crate::Invariant::LoginPlan))?
        .watch(taken)
}

#[cfg(feature = "http-connector")]
pub(crate) enum Assessment {
    Passed,
    Challenged {
        dispatch: crate::model::ForwardDispatch,
        error: Error,
    },
}
#[cfg(all(test, feature = "http-connector"))]
impl Assessment {
    fn result(self) -> Result<()> {
        match self {
            Self::Passed => Ok(()),
            Self::Challenged { error, .. } => Err(error),
        }
    }
}

#[cfg(feature = "http-connector")]
impl Forwarded {
    /// The header that the head has to have instead, if nothing of it is out. HTTP owns the
    /// head and its byte counts, so it is HTTP that replaces it.
    pub fn before_write(
        &mut self,
        unsent: Option<Unsent<'_>>,
        entropy: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        let before = self.used.disclosure();
        let header = match self.used.recheck(&self.nonces, unsent, entropy)? {
            Change::Keep => None,
            Change::Replace(header) => Some(header),
            // Nothing could follow it.
            Change::Remove => return Err(Error::Internal(crate::Invariant::LoginPlan)),
        };
        // A head that went without a login until now can have one.
        if before != Disclosure::Password && self.used.disclosure() == Disclosure::Password {
            watch(&mut self.permit, &self.taken)?;
        }
        // Last, as the source of random numbers can take its time.
        if let Some(permit) = &self.permit {
            permit.check()?;
        }
        Ok(header)
    }

    /// The turn ends with it.
    pub fn response(
        self,
        status: straumr_http_core::Status,
        fields: &[&[u8]],
        asked: straumr_dial::Dispatch,
    ) -> Assessment {
        use straumr_dial::Dispatch;
        use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED as REQUIRED;
        // A proxy that did not wait for the whole request says nothing about the
        // login in it.
        let whole = asked == Dispatch::Sent;
        use crate::model::{ForwardDispatch as Progress, ForwardLogin as Login};
        let challenged = |login, error| Assessment::Challenged {
            dispatch: match asked {
                Dispatch::NotSent => Progress::NotSent,
                Dispatch::MaybeSent => Progress::MaybeSent,
                Dispatch::Sent => Progress::Sent(login),
            },
            error,
        };
        use crate::auth::{Challenges, Judgement};
        let Self {
            mut permit,
            nonces,
            used,
            taken: _,
        } = self;
        if whole && let Some(permit) = &mut permit {
            permit.answered();
        }
        if status != REQUIRED {
            if whole && let Some(permit) = &mut permit {
                permit.record(used.response(status, &nonces));
            }
            return Assessment::Passed;
        }
        let offers = Challenges::new(fields.iter().copied());
        let sent = if whole { used } else { used.interrupted() };
        let unnamed = sent.disclosure() == Disclosure::Public;
        let judgement = match sent.judge(&offers, &nonces) {
            Ok(j) => j,
            Err(error) => return challenged(Login::Inconclusive, error),
        };
        if let Some(permit) = &mut permit {
            permit.record(judgement.verdict());
        }
        let login = match judgement {
            Judgement::Exhausted => Login::Exhausted,
            Judgement::Refused(_) => Login::Refused,
            _ if unnamed => Login::Anonymous,
            _ => Login::Inconclusive,
        };
        let error = judgement
            .answer()
            .and_then(|plan| plan.check_forward(&nonces))
            .err()
            .unwrap_or(Error::AuthenticationRequired);
        challenged(login, error)
    }
}

#[cfg(all(test, feature = "http-connector"))]
mod tests {
    use super::*;
    use futures_lite::future::block_on;

    async fn admitted(routes: &ProxyConnector, proxy: &Proxy) -> Admitted {
        let crate::auth::Decision::Forward(forward) =
            crate::auth::Decision::select(Mode::Forward, proxy, None)
        else {
            panic!("expected forwarding")
        };
        forward.prepare(routes).await.unwrap();
        forward
            .admit(crate::logins::test_route(), routes.clone(), Arc::default())
            .await
            .unwrap()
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
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let request = || {
            block_on(admitted(&routes, &proxy))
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
        assert_eq!(routes.refusal_count(), 0);
        drop(waits.response(OK, &[], Dispatch::Sent));
    }

    /// A login that Basic cannot carry goes without one until the proxy asks. If that is known
    /// before the first byte, the request has the password after all, and counts as one that
    /// has. Here the handshakes have no turns. The tests of the network have them.
    #[test]
    fn a_head_without_a_login_gets_one_before_it_goes_out() {
        use crate::{Handshake, Limits, Step, Target};
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
        let (header, mut forward) = block_on(admitted(&routes, &proxy))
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
                Arc::new(straumr_base::entropy::OsRng),
                Arc::clone(&forward.nonces),
            )
            .unwrap()
        });
        begun.sent(1).unwrap();
        let Step::Send(head) = anonymous.step() else {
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
        assert!(forward.taken.lock().upgrade().is_none());
        let header = first(&mut forward).unwrap().unwrap();
        assert!(header.as_bytes().starts_with(b"Digest "));
        assert!(forward.taken.lock().upgrade().is_some());
        assert!(first(&mut forward).unwrap().is_none());
        // A tunnel is better off with a challenge of its own until somebody has proven this one.
        waits.before_write().unwrap();
        assert!(!waits.sends_credentials());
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
    fn forwarding_excludes_socks_and_connect_only_headers() {
        use crate::auth::Decision;
        let plain = Proxy::parse("http://p").unwrap();
        let custom = plain.clone().with_header("X-Proxy", "value").unwrap();
        let auth = plain
            .clone()
            .with_header("Proxy-Authorization", "Other abc")
            .unwrap();
        for proxy in [custom, Proxy::parse("socks5h://p").unwrap()] {
            assert!(matches!(
                Decision::select(Mode::Forward, &proxy, None),
                Decision::Tunnel(_)
            ));
        }
        for proxy in [plain, auth, Proxy::parse("https://p").unwrap()] {
            assert!(matches!(
                Decision::select(Mode::Forward, &proxy, None),
                Decision::Forward(_)
            ));
            assert!(matches!(
                Decision::select(Mode::Tunnel, &proxy, None),
                Decision::Tunnel(_)
            ));
        }
    }

    #[test]
    fn a_header_refusal_never_blocks_a_password() {
        use crate::model::{ForwardDispatch, ForwardLogin};
        use straumr_dial::Dispatch;
        use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED};
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("u:p@p")
            .unwrap()
            .with_header("Proxy-Authorization", "Bearer chosen")
            .unwrap();
        let request = || {
            let (header, request) = block_on(admitted(&routes, &proxy))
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
        assert_eq!(routes.refusal_count(), 0);
    }

    #[test]
    fn malformed_challenge_cannot_select_basic_on_a_forward_request() {
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
        block_on(async {
            let anonymous = async || {
                let (header, login) = admitted(&routes, &proxy)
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
            let routes = ProxyConnector::new(crate::Resolver::direct());
            let proxy = Proxy::parse("http://%FF:p@p").unwrap();
            let prepare = || {
                block_on(admitted(&routes, &proxy)).authorize(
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
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let another = || {
            block_on(admitted(&routes, &proxy))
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
            let forward = block_on(futures_lite::future::poll_once(admitted(&routes, &proxy)))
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
                Arc::new(straumr_base::entropy::OsRng),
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
        let next = block_on(admitted(&routes, &proxy)).authorize(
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
                dispatch: crate::model::ForwardDispatch::Sent(
                    crate::model::ForwardLogin::Inconclusive
                ),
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
}
