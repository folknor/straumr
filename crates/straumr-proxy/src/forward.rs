//! Absolute-form eligibility and the login held across a forwarded request.
use crate::{Error, Proxy, ProxyConnector, Result, auth::Session, logins::Permit};
use std::sync::Arc;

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
        provider: Option<&dyn crate::LoginProvider>,
    ) -> Result<Option<Forward>> {
        if self != Self::Forward
            || proxy.scheme.is_socks()
            || provider.is_some()
            || !proxy.connect_headers.is_empty()
        {
            return Ok(None);
        }
        let permit = routes.admit(proxy).await?;
        let authorization = if let Some(header) = &proxy.authorization {
            Authorization::Header(header.clone())
        } else if let Some((session, login)) = permit
            .as_ref()
            .and_then(Permit::session)
            .zip(proxy.credentials.as_ref())
        {
            // Once the proxy has asked for Digest, never send Basic instead.
            Authorization::Digest(session, login.clone())
        } else {
            match proxy.basic_authorization() {
                Ok(Some(header)) => Authorization::Header(header),
                Ok(None) => Authorization::Absent(None),
                Err(e) => Authorization::Absent(Some(e)),
            }
        };
        Ok(Some(Forward {
            authorization,
            permit,
        }))
    }
}

#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
enum Authorization {
    Absent(Option<Error>),
    Header(http::HeaderValue),
    Digest(Arc<Session>, crate::Credentials),
}

#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
pub(crate) struct Forward {
    authorization: Authorization,
    permit: Option<Permit>,
}

#[cfg(feature = "http-connector")]
impl Forward {
    pub fn authorization(
        &self,
        method: &http::Method,
        uri: &str,
        entropy: &dyn straumr_tls::tls::EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        match &self.authorization {
            Authorization::Digest(session, login) => session
                .authorization(login, method.as_str(), uri, entropy)
                .map(Some),
            Authorization::Header(value) => Ok(Some(value.clone())),
            Authorization::Absent(_) => Ok(None),
        }
    }

    pub fn before_write(&mut self) -> Result<()> {
        if let Some(permit) = &mut self.permit {
            permit.forwarding(!matches!(self.authorization, Authorization::Absent(_)))?;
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
        let Some(mut permit) = self.permit.take() else {
            let sent = whole && !matches!(self.authorization, Authorization::Absent(_));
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
        let sent = match &self.authorization {
            _ if !whole => Sent::Anonymous,
            Authorization::Digest(session, _) => Sent::Digest(session),
            Authorization::Absent(_) => Sent::Anonymous,
            Authorization::Header(_) => Sent::Credentials,
        };
        let verdict = LoginVerdict::judge(status, sent, &offers);
        match &verdict {
            LoginVerdict::Retry(session) if !whole => permit.offer(Arc::clone(session)),
            verdict => permit.record(verdict),
        }
        match (status.as_u16(), verdict) {
            (407, LoginVerdict::Refused) => Err(REFUSED),
            (407, LoginVerdict::Unknown)
                if offers.basic()
                    && let Authorization::Absent(error) = &mut self.authorization =>
            {
                Err(error.take().unwrap_or(Error::AuthenticationRequired))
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
}
