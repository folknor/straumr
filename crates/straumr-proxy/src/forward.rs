//! Absolute-form eligibility and the login held across a forwarded request.
#[cfg(feature = "http-connector")]
use crate::{
    Error,
    auth::{Answer, Nonces, Seen},
    logins::Permit,
};
use crate::{Proxy, ProxyConnector, Result};
#[cfg(feature = "http-connector")]
use futures_lite::{AsyncRead, AsyncWrite};
#[cfg(feature = "http-connector")]
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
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

/// The login that a request was given, whether or not any of it goes out.
#[cfg(feature = "http-connector")]
enum Used {
    /// There is none, or it waits for the proxy to ask.
    Nothing(Seen),
    Header(Seen),
    Digest(Answer),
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
    taken: Arc<AtomicBool>,
}
/// The same once the login for the request is chosen.
#[cfg(feature = "http-connector")]
pub(crate) struct Forwarded {
    turn: Admitted,
    used: Used,
}

/// The stream that forwarded requests are written to, one after the other. It sees for itself
/// whether the last one can have left, whoever writes it and however that ends.
#[cfg(feature = "http-connector")]
pub(crate) struct Watched<T> {
    io: T,
    /// Some of what was written of the last request was taken, or may have been.
    taken: Arc<AtomicBool>,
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
        // It stays set if the write unwinds or fails: a layer can take the bytes and
        // then fail to pass them on.
        let before = this.taken.swap(true, SeqCst);
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        if matches!(written, Poll::Pending | Poll::Ready(Ok(0))) {
            this.taken.store(before, SeqCst);
        }
        written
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
    pub fn new(io: T) -> (Self, Arc<AtomicBool>) {
        let taken = Arc::<AtomicBool>::default();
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
        taken: Arc<AtomicBool>,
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
        let seen = self.nonces.look();
        let known = || self.proxy.credentials.as_ref().zip(self.nonces.unasked());
        let (used, header) = if let Some(header) = &self.proxy.authorization {
            (Used::Header(seen), Some(header.clone()))
        } else if let Some((login, answer)) = known() {
            let header = answer.authorization(login, method.as_str(), uri, entropy)?;
            (Used::Digest(answer), Some(header))
        } else {
            match self.proxy.preemptive_basic() {
                Some(header) => (Used::Header(seen), Some(header)),
                None => (Used::Nothing(seen), None),
            }
        };
        if !matches!(used, Used::Nothing(_))
            && let Some(permit) = &mut self.permit
        {
            // What went out of the requests before had other turns.
            self.taken.store(false, SeqCst);
            permit.watch(Arc::clone(&self.taken));
        }
        Ok((header, Forwarded { turn: self, used }))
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
            // A custom header has no permit. Here Header can only be Basic.
            if matches!(self.used, Used::Header(_)) {
                self.turn.nonces.allow_basic()?;
            }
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
        use crate::auth::{Challenges, LoginVerdict, Sent};
        let Self { turn, used } = self;
        let Admitted {
            proxy,
            nonces,
            permit,
            ..
        } = turn;
        let Some(mut permit) = permit else {
            let sent = whole && !matches!(used, Used::Nothing(_));
            // Application-supplied authorization has no cached login.
            return match (status, sent) {
                (REQUIRED, true) => assessed(Login::Refused, Err(Error::REFUSED)),
                (REQUIRED, false) => assessed(Login::Anonymous, Err(Error::AuthenticationRequired)),
                _ => assessed(Login::Anonymous, Ok(())),
            };
        };
        // With only a part of the request out, whether it had the password is not
        // known. Then the next attempt has to wait, as after silence.
        if whole {
            permit.answered();
        }
        let offers = if status == REQUIRED {
            Challenges::new(fields.iter().copied())
        } else {
            Challenges::default()
        };
        // An answer is judged by its own evidence. Cut off, it proves nothing, and
        // what was known by now is what the challenge may add to.
        let (sent, seen) = match &used {
            Used::Digest(answer) if whole => (Sent::Digest(answer), nonces.look()),
            Used::Digest(_) => (Sent::Anonymous, nonces.look()),
            Used::Header(seen) if whole => (Sent::Credentials, seen.clone()),
            Used::Header(seen) | Used::Nothing(seen) => (Sent::Anonymous, seen.clone()),
        };
        // The next request answers, with what is known by then.
        let (verdict, next) = LoginVerdict::judge(status, sent, &offers, &nonces, &seen);
        permit.record(verdict);
        match (status, verdict) {
            (REQUIRED, LoginVerdict::Refused | LoginVerdict::Exhausted) => assessed(
                if matches!(verdict, LoginVerdict::Exhausted) {
                    Login::Exhausted
                } else {
                    Login::Refused
                },
                Err(Error::REFUSED),
            ),
            (REQUIRED, _)
                if next.is_none() && offers.basic() && matches!(used, Used::Nothing(_)) =>
            {
                let unusable = proxy.basic_authorization().err();
                assessed(
                    Login::Anonymous,
                    Err(unusable.unwrap_or(Error::AuthenticationRequired)),
                )
            }
            (REQUIRED, _) => assessed(
                if matches!(used, Used::Nothing(_)) {
                    Login::Anonymous
                } else {
                    Login::Inconclusive
                },
                Err(Error::AuthenticationRequired),
            ),
            _ => assessed(Login::Anonymous, Ok(())),
        }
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
    fn a_concurrent_digest_challenge_stops_prepared_basic_heads() {
        use crate::{Handshake, Limits, Target, auth::Challenges};
        let routes = ProxyConnector::new(crate::Resolver::direct());
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let forward = block_on(admitted(&routes, &proxy));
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
        let challenge = Challenges::new([&b"Digest realm=r, nonce=n, qop=auth"[..]]);
        crate::auth::LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            crate::auth::Sent::Anonymous,
            &challenge,
            &nonces,
            &nonces.look(),
        );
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
