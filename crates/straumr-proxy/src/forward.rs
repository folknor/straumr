//! Absolute-form eligibility and the login held across a forwarded request.
#[cfg(feature = "http-connector")]
use crate::Error;
use crate::{
    Proxy, ProxyConnector, Result,
    auth::{Answer, Nonces, Seen},
    logins::Permit,
};
use std::sync::{Arc, Mutex};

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
            && request.protocol == straumr_http::Protocol::Http1
        {
            Self::Forward
        } else {
            Self::Tunnel
        }
    }

    pub async fn prepare(
        self,
        routes: &ProxyConnector,
        proxy: &Proxy,
        provider: Option<&crate::auth::Selected>,
    ) -> Result<Option<Forward>> {
        if self != Self::Forward
            || proxy.scheme.is_socks()
            || provider.is_some()
            || !proxy.connect_headers.is_empty()
        {
            return Ok(None);
        }
        let permit = routes.admit(proxy).await?;
        let nonces = permit.as_ref().map(Permit::nonces).unwrap_or_default();
        Ok(Some(Forward {
            proxy: proxy.clone(),
            used: Mutex::new(Used::Nothing(nonces.look())),
            nonces,
            permit,
        }))
    }
}

/// The login on a request.
#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
enum Used {
    Nothing(Seen),
    Header(Seen),
    Digest(Answer),
}

#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
pub(crate) struct Forward {
    proxy: Proxy,
    nonces: Arc<Nonces>,
    used: Mutex<Used>,
    permit: Option<Permit>,
}

#[cfg(feature = "http-connector")]
impl Forward {
    /// Chosen now and not with the route: another request can have learned since
    /// that the proxy wants Digest, or with which nonce.
    pub fn authorization(
        &self,
        method: &http::Method,
        uri: &str,
        entropy: &dyn straumr_tls::tls::EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        let seen = self.nonces.look();
        let known = || self.proxy.credentials.as_ref().zip(self.nonces.unasked());
        let (used, header) = if let Some(header) = &self.proxy.authorization {
            (Used::Header(seen), Some(header.clone()))
        } else if let Some((login, answer)) = known() {
            let header = answer.authorization(login, method.as_str(), uri, entropy)?;
            (Used::Digest(answer), Some(header))
        } else {
            // What Basic cannot carry waits for the challenge.
            match self.proxy.basic_authorization().ok().flatten() {
                Some(header) => (Used::Header(seen), Some(header)),
                None => (Used::Nothing(seen), None),
            }
        };
        *crate::util::lock(&self.used) = used;
        Ok(header)
    }

    pub fn before_write(&mut self) -> Result<()> {
        if let Some(permit) = &mut self.permit {
            let used = crate::util::lock(&self.used);
            // A custom header has no permit. Here Header can only be Basic.
            if matches!(*used, Used::Header(_)) {
                self.nonces.allow_basic()?;
            }
            permit.forwarding(!matches!(*used, Used::Nothing(_)))?;
        }
        Ok(())
    }

    pub fn response(
        &mut self,
        status: straumr_http_core::Status,
        fields: &[&[u8]],
        asked: straumr_http::Dispatch,
    ) -> Result<()> {
        use straumr_http::Dispatch;
        const REFUSED: Error = Error::AuthenticationRejected { remembered: false };
        // A proxy that did not wait for the whole request says nothing about the
        // login in it.
        let whole = asked == Dispatch::Sent;
        use crate::auth::{Challenges, LoginVerdict, Sent};
        let used = crate::util::lock(&self.used);
        let Some(mut permit) = self.permit.take() else {
            let sent = whole && !matches!(*used, Used::Nothing(_));
            // Application-supplied authorization has no cached login.
            return match (status.as_u16(), sent) {
                (407, true) => Err(REFUSED),
                (407, false) => Err(Error::AuthenticationRequired),
                _ => Ok(()),
            };
        };
        // With only a part of the request out, whether it had the password is not
        // known. Then the next attempt has to wait, as after silence.
        match asked {
            Dispatch::NotSent => permit.not_sent(),
            Dispatch::MaybeSent => {}
            Dispatch::Sent => permit.answered(),
        }
        let offers = if status == 407 {
            Challenges::new(fields.iter().copied())
        } else {
            Challenges::default()
        };
        // An answer is judged by its own evidence. Cut off, it proves nothing, and
        // what was known by now is what the challenge may add to.
        let (sent, seen) = match &*used {
            Used::Digest(answer) if whole => (Sent::Digest(answer), self.nonces.look()),
            Used::Digest(_) => (Sent::Anonymous, self.nonces.look()),
            Used::Header(seen) if whole => (Sent::Credentials, seen.clone()),
            Used::Header(seen) | Used::Nothing(seen) => (Sent::Anonymous, seen.clone()),
        };
        // The next request answers, with what is known by then.
        let (verdict, next) = LoginVerdict::judge(status, sent, &offers, &self.nonces, &seen);
        permit.record(verdict);
        match (status.as_u16(), verdict) {
            (407, LoginVerdict::Refused | LoginVerdict::Exhausted) => Err(REFUSED),
            (407, _) if next.is_none() && offers.basic() && matches!(*used, Used::Nothing(_)) => {
                let unusable = self.proxy.basic_authorization().err();
                Err(unusable.unwrap_or(Error::AuthenticationRequired))
            }
            (407, _) => Err(Error::AuthenticationRequired),
            _ => Ok(()),
        }
    }
}

#[cfg(all(test, feature = "http-connector"))]
mod tests {
    use super::*;
    use futures_lite::future::block_on;

    #[test]
    fn forwarding_excludes_socks_and_connect_only_headers() {
        let routes = ProxyConnector::default();
        let plain = Proxy::parse("http://p").unwrap();
        let custom = plain.clone().with_header("X-Proxy", "value").unwrap();
        let auth = plain
            .clone()
            .with_header("Proxy-Authorization", "Other abc")
            .unwrap();
        block_on(async {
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
        let routes = ProxyConnector::default();
        let proxy = Proxy::parse("http://a%3Ab:p@p").unwrap();
        block_on(async {
            let mut login = Mode::Forward
                .prepare(&routes, &proxy, None)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                login.response(
                    straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                    &[b"Basic, NTLM !"],
                    straumr_http::Dispatch::Sent
                ),
                Err(Error::AuthenticationRequired)
            ));
            let mut login = Mode::Forward
                .prepare(&routes, &proxy, None)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                login.response(
                    straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                    &[b"NTLM !", b"Basic"],
                    straumr_http::Dispatch::Sent
                ),
                Err(Error::Invalid(crate::InvalidInput::BasicCredentials))
            ));
        });
    }

    #[test]
    fn a_concurrent_digest_challenge_stops_prepared_basic_heads() {
        use crate::{Handshake, Limits, Target, auth::Challenges};
        let routes = ProxyConnector::default();
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        let mut forward =
            futures_lite::future::block_on(Mode::Forward.prepare(&routes, &proxy, None))
                .unwrap()
                .unwrap();
        let header = forward
            .authorization(&http::Method::GET, "http://o/", &straumr_tls::rng::OsRng)
            .unwrap()
            .unwrap();
        assert!(header.as_bytes().starts_with(b"Basic "));
        let [mut connect, mut begun] = [(); 2].map(|()| {
            Handshake::selected(
                &proxy,
                &Target::parse("http://o/").unwrap(),
                Limits::default(),
                None,
                Arc::new(straumr_tls::rng::OsRng),
                Arc::clone(&forward.nonces),
            )
            .unwrap()
        });
        begun.sent(1);

        // While they wait for their sockets, another reply teaches the login Digest.
        let challenge = Challenges::new([&b"Digest realm=r, nonce=n, qop=auth"[..]]);
        crate::auth::LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            crate::auth::Sent::Anonymous,
            &challenge,
            &forward.nonces,
            &forward.nonces.look(),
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
