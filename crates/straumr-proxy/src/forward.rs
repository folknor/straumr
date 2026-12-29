//! Absolute-form eligibility and the login held across a forwarded request.
#[cfg(feature = "http-connector")]
pub(crate) mod adapter;
#[cfg(feature = "http-connector")]
use crate::{
    Error,
    auth::{Attempt, Nonces, Prepared, Seen},
    logins::Permit,
};
use crate::{Proxy, ProxyConnector, Result};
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
        request: &straumr_http::Target,
        target: &crate::Target,
    ) -> Self {
        if enabled
            && request.requirement == straumr_http::RouteRequirement::Any
            && matches!(
                target.scheme(),
                crate::TargetScheme::Web(straumr_http_core::WebScheme::Http)
            )
            && request.address.is_none()
            && request.preferred_protocol == straumr_http::Protocol::Http1
        {
            Self::Forward
        } else {
            Self::Tunnel
        }
    }

    /// Whether this proxy is asked for a tunnel. `has_provider`: a login provider logs in.
    pub fn tunnels(self, proxy: &Proxy, has_provider: impl FnOnce() -> bool) -> bool {
        self != Self::Forward
            || proxy.scheme().is_socks()
            || !proxy.connect_headers.is_empty()
            || has_provider()
    }

    pub async fn prepare(
        self,
        routes: &ProxyConnector,
        proxy: &Proxy,
        provider: Option<&crate::auth::Selected>,
    ) -> Result<Option<Forward>> {
        if self.tunnels(proxy, || provider.is_some()) {
            return Ok(None);
        }
        // The proxy is not dialled for a login that it has refused, nor long before the
        // password may be tried again. The turn itself is for the request, which may never
        // come: see `Forward`.
        routes.login_is_free(proxy).await?;
        Ok(Some(Forward {
            proxy: proxy.clone(),
        }))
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
pub(crate) struct Forward {
    proxy: Proxy,
}
/// The turn to use a login, for a request that is there.
#[cfg(feature = "http-connector")]
pub(crate) struct Admitted {
    proxy: Proxy,
    nonces: Arc<Nonces>,
    permit: Option<Permit>,
    /// That of [`Watched`].
    taken: Arc<Writing>,
}
/// The same once the login for the request is chosen.
#[cfg(feature = "http-connector")]
pub(crate) struct Forwarded {
    turn: Admitted,
    used: Attempt,
    seen: Seen,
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
        route: straumr_diagnostics::ProxyRoute,
        routes: ProxyConnector,
        taken: Arc<Writing>,
    ) -> Result<Admitted> {
        let permit = routes.admit(route, &self.proxy, None).await?;
        let nonces = permit.as_ref().map(Permit::nonces).unwrap_or_default();
        Ok(Admitted {
            proxy: self.proxy,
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
        entropy: &dyn straumr_crypto::rng::EntropySource,
    ) -> Result<(Option<http::HeaderValue>, Forwarded)> {
        let Prepared {
            login: used,
            authorization: header,
            seen,
        } = Attempt::initial(
            &self.proxy,
            None,
            &self.nonces,
            method.as_str(),
            uri,
            entropy,
        )?;
        if used.sends_credentials()
            && let Some(permit) = &mut self.permit
        {
            // What went out of the requests before had other turns.
            permit.watch(&self.taken)?;
        }
        Ok((
            header,
            Forwarded {
                turn: self,
                used,
                seen,
            },
        ))
    }
}

#[cfg(feature = "http-connector")]
pub(crate) struct Assessment {
    pub dispatch: straumr_diagnostics::ForwardDispatch,
    pub result: Result<()>,
}

#[cfg(feature = "http-connector")]
impl Forwarded {
    pub fn before_write(&mut self) -> Result<()> {
        if let Some(permit) = &self.turn.permit {
            // HTTP already owns the serialized head. ForwardExchange can
            // veto a write but cannot replace even a wholly unsent head.
            // Rewriting at the stream would invalidate HTTP's byte counts
            // and its evidence of how much of the head reached the proxy.
            self.used.recheck(&self.turn.nonces, false).map(drop)?;
            permit.check()?;
        }
        Ok(())
    }

    /// The turn ends with it.
    pub fn response(
        self,
        status: straumr_http_core::Status,
        fields: &[&[u8]],
        asked: straumr_http::Dispatch,
    ) -> Assessment {
        use straumr_http::Dispatch;
        use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED as REQUIRED;
        // A proxy that did not wait for the whole request says nothing about the
        // login in it.
        let whole = asked == Dispatch::Sent;
        use straumr_diagnostics::{ForwardDispatch as Progress, ForwardLogin as Login};
        let assessed = |login, result| Assessment {
            dispatch: match asked {
                Dispatch::NotSent => Progress::NotSent,
                Dispatch::MaybeSent => Progress::MaybeSent,
                Dispatch::Sent => Progress::Sent(login),
            },
            result,
        };
        use crate::auth::{Challenges, LoginVerdict};
        let Self {
            mut turn,
            used,
            seen,
        } = self;
        if whole && let Some(permit) = &mut turn.permit {
            permit.answered();
        }
        if status != REQUIRED {
            if whole && let Some(permit) = &mut turn.permit {
                let (verdict, _) = LoginVerdict::judge(
                    status,
                    used.sent(),
                    &Challenges::default(),
                    &turn.nonces,
                    &seen,
                );
                permit.record(verdict);
            }
            return assessed(Login::Anonymous, Ok(()));
        }
        if !whole && turn.permit.is_none() {
            return assessed(Login::Anonymous, Err(Error::AuthenticationRequired));
        }
        let offers = Challenges::new(fields.iter().copied());
        // A partial request proves no disclosure. An interrupted Digest request
        // can still contribute a fresh challenge against the current observation.
        let seen = if !whole && matches!(used, Attempt::Digest(_)) {
            turn.nonces.look()
        } else {
            seen
        };
        let anonymous = Attempt::Anonymous(None);
        let sent = if whole { used } else { anonymous };
        let custom = matches!(sent, Attempt::Custom);
        let unnamed = matches!(sent, Attempt::Anonymous(_));
        let (verdict, plan) = sent.judge(&turn.proxy, &offers, &turn.nonces, &seen);
        if let Some(permit) = &mut turn.permit {
            permit.record(verdict);
        }
        let login = match verdict {
            LoginVerdict::Exhausted => Login::Exhausted,
            LoginVerdict::Refused => Login::Refused,
            _ if custom => Login::Refused,
            _ if unnamed => Login::Anonymous,
            _ => Login::Inconclusive,
        };
        let error = plan
            .and_then(|plan| plan.check_forward(&turn.proxy, &turn.nonces))
            .err()
            .unwrap_or(Error::AuthenticationRequired);
        assessed(login, Err(error))
    }
}

#[cfg(all(test, feature = "http-connector"))]
mod tests {
    use super::*;
    use futures_lite::future::block_on;

    async fn admitted(routes: &ProxyConnector, proxy: &Proxy) -> Admitted {
        let forward = Mode::Forward.prepare(routes, proxy, None).await;
        let forward = forward.unwrap().unwrap();
        forward
            .admit(crate::logins::test_route(), routes.clone(), Arc::default())
            .await
            .unwrap()
    }

    #[test]
    fn forwarding_excludes_socks_and_connect_only_headers() {
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let plain = Proxy::parse("http://p").unwrap();
        let custom = plain.clone().with_header("X-Proxy", "value").unwrap();
        let auth = plain
            .clone()
            .with_header("Proxy-Authorization", "Other abc")
            .unwrap();
        block_on(async {
            assert!(Mode::Forward.tunnels(&plain, || true));
            assert!(Mode::Tunnel.tunnels(&plain, || false));
            for proxy in [custom, Proxy::parse("socks5h://p").unwrap()] {
                assert!(
                    Mode::Forward
                        .prepare(&routes, &proxy, None)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            for proxy in [plain, auth, Proxy::parse("https://p").unwrap()] {
                assert!(
                    Mode::Forward
                        .prepare(&routes, &proxy, None)
                        .await
                        .unwrap()
                        .is_some()
                );
                assert!(
                    Mode::Tunnel
                        .prepare(&routes, &proxy, None)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
        });
    }

    #[test]
    fn malformed_challenge_cannot_select_basic_on_a_forward_request() {
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
        block_on(async {
            let anonymous = async || {
                let (header, login) = admitted(&routes, &proxy)
                    .await
                    .authorize(&http::Method::GET, "http://o/", &straumr_crypto::rng::OsRng)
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
                        straumr_http::Dispatch::Sent
                    )
                    .result,
                Err(Error::AuthenticationRequired)
            ));
            assert!(matches!(
                anonymous()
                    .await
                    .response(
                        straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                        &[b"NTLM !", b"Basic"],
                        straumr_http::Dispatch::Sent
                    )
                    .result,
                Err(Error::Invalid(crate::InvalidInput::BasicCredentials))
            ));
        });
    }

    #[test]
    fn a_forwarded_challenge_checks_the_digest_username_without_spending_a_count() {
        use straumr_http::Dispatch;
        use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED;

        for hashed in [false, true] {
            let routes = ProxyConnector::new(crate::Resolver::direct());
            let proxy = Proxy::parse("http://%FF:p@p").unwrap();
            let prepare = || {
                block_on(admitted(&routes, &proxy)).authorize(
                    &http::Method::GET,
                    "http://o/",
                    &straumr_crypto::rng::OsRng,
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
                .result;
            if hashed {
                assert!(matches!(result, Err(Error::AuthenticationRequired)));
                let header = prepare().unwrap().0.unwrap();
                let value = header.to_str().unwrap();
                assert!(value.contains("userhash=true"));
                assert!(value.contains("nc=00000001"));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Invalid(crate::InvalidInput::DigestCredentials))
                ));
            }
        }
    }

    #[test]
    fn a_concurrent_digest_challenge_stops_prepared_basic_heads() {
        use crate::{Handshake, Limits, Target};
        use straumr_http::Dispatch;
        use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED};
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let another = || {
            block_on(admitted(&routes, &proxy))
                .authorize(&http::Method::GET, "http://o/", &straumr_crypto::rng::OsRng)
                .unwrap()
                .1
        };
        // A proven login admits two requests at once.
        another().response(OK, &[], Dispatch::Sent).result.unwrap();
        let challenger = another();
        let forward = block_on(futures_lite::future::poll_once(admitted(&routes, &proxy)))
            .expect("a proven login no longer waits for its turn");
        let nonces = Arc::clone(&forward.nonces);
        let (header, mut forward) = forward
            .authorize(&http::Method::GET, "http://o/", &straumr_crypto::rng::OsRng)
            .unwrap();
        assert!(header.unwrap().as_bytes().starts_with(b"Basic "));
        let [mut connect, mut begun] = [(); 2].map(|()| {
            Handshake::selected(
                &proxy,
                &Target::parse("http://o/").unwrap(),
                Limits::default(),
                None,
                Arc::new(straumr_crypto::rng::OsRng),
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
                .result,
            Err(Error::AuthenticationRequired)
        ));
        assert!(matches!(
            forward.used.recheck(&nonces, true),
            Ok(Some(crate::auth::Plan::Digest(_)))
        ));
        assert!(matches!(
            forward.before_write(),
            Err(Error::AuthenticationRequired)
        ));
        // A tunnel can answer that at once, unless a part of the password is out. The
        // cursor has no reply.
        let mut io = std::io::Cursor::new(Vec::new());
        assert!(matches!(
            crate::drive(&mut io, &mut connect),
            Err(Error::Closed)
        ));
        let sent = String::from_utf8(io.into_inner()).unwrap();
        assert_eq!(sent.matches("CONNECT ").count(), 1, "{sent}");
        assert!(sent.contains("Proxy-Authorization: Digest ") && !sent.contains("Basic"));
        let mut io = std::io::Cursor::new(Vec::new());
        assert!(matches!(
            crate::drive(&mut io, &mut begun),
            Err(Error::AuthenticationRequired)
        ));
        assert!(io.into_inner().is_empty());
    }
}
