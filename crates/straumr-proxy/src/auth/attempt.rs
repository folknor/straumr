//! A CONNECT request can receive a challenge only after its entire head
//! has gone out. Its selected scheme therefore also identifies what was sent.
use super::{Challenges, Exchange, LoginProvider, LoginScheme, LoginVerdict, Sent, Session};
use crate::{Error, Proxy, Result};
use std::sync::Arc;
use straumr_tls::tls::EntropySource;

pub(crate) enum Attempt {
    Anonymous(Option<Arc<dyn LoginProvider>>),
    Custom,
    Basic,
    Digest(Arc<Session>),
    Exchange(LoginScheme, Box<dyn Exchange>),
}

impl Attempt {
    pub fn initial(
        proxy: &Proxy,
        provider: Option<Arc<dyn LoginProvider>>,
        cached: Option<Arc<Session>>,
        authority: &str,
        entropy: &dyn EntropySource,
    ) -> Result<(Self, Option<http::HeaderValue>)> {
        if proxy.has_custom_authorization() {
            return Ok((Self::Custom, proxy.authorization.clone()));
        }
        if provider.is_some() {
            return Ok((Self::Anonymous(provider), None));
        }
        if let Some(session) = cached {
            let value = Self::digest(proxy, &session, authority, entropy)?;
            return Ok((Self::Digest(session), Some(value)));
        }
        Ok(match proxy.preemptive_basic() {
            Some(value) => (Self::Basic, Some(value)),
            None => (Self::Anonymous(None), None),
        })
    }

    fn sent(&self) -> Sent<'_> {
        match self {
            Self::Anonymous(_) | Self::Custom => Sent::Anonymous,
            Self::Digest(session) => Sent::Digest(session),
            Self::Basic | Self::Exchange(..) => Sent::Credentials,
        }
    }

    pub fn carries_secret(&self) -> bool {
        !matches!(self, Self::Anonymous(_))
    }

    pub fn connection_bound(&self) -> bool {
        matches!(self, Self::Exchange(..))
    }

    pub fn session(&self) -> Option<Arc<Session>> {
        match self {
            Self::Digest(session) => Some(Arc::clone(session)),
            _ => None,
        }
    }

    fn digest(
        proxy: &Proxy,
        session: &Session,
        authority: &str,
        entropy: &dyn EntropySource,
    ) -> Result<http::HeaderValue> {
        let login = proxy
            .credentials
            .as_ref()
            .ok_or(Error::AuthenticationRequired)?;
        session.authorization(login, "CONNECT", authority, entropy)
    }

    pub fn success(
        &mut self,
        status: straumr_http_core::Status,
        offers: &Challenges,
    ) -> Result<LoginVerdict> {
        if let Self::Exchange(scheme, exchange) = self
            && let Some(token) = offers.token(*scheme)?
        {
            exchange.step(Some(&token))?;
        }
        Ok(LoginVerdict::judge(status, self.sent(), offers))
    }

    pub fn answer(
        &mut self,
        proxy: &Proxy,
        offers: &Challenges,
        authority: &str,
        entropy: &dyn EntropySource,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Custom => return Err(Error::AuthenticationRejected),
            Self::Exchange(scheme, exchange) => {
                // Another bare challenge means the last token was refused.
                let token = offers
                    .token(*scheme)?
                    .ok_or(Error::AuthenticationRejected)?;
                let answer = exchange
                    .step(Some(&token))?
                    .ok_or(Error::AuthenticationRejected)?;
                return Ok(scheme.header(&answer));
            }
            Self::Anonymous(Some(provider)) => {
                if let Some(scheme) = provider
                    .schemes()
                    .iter()
                    .copied()
                    .find(|&s| offers.offers(s))
                {
                    let mut exchange = provider.start(scheme, proxy)?;
                    let answer = exchange.step(None)?.ok_or(Error::AuthenticationRequired)?;
                    *self = Self::Exchange(scheme, exchange);
                    return Ok(scheme.header(&answer));
                }
            }
            Self::Anonymous(None) | Self::Basic | Self::Digest(_) => {}
        }
        if !proxy.has_credentials() {
            return Err(Error::AuthenticationRequired);
        }
        match LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            self.sent(),
            offers,
        ) {
            LoginVerdict::Retry(session) => {
                let value = Self::digest(proxy, &session, authority, entropy)?;
                *self = Self::Digest(session);
                Ok(value.as_bytes().to_vec())
            }
            LoginVerdict::Refused => Err(Error::AuthenticationRejected),
            _ if matches!(self, Self::Anonymous(_)) && offers.basic() => {
                let value = proxy
                    .basic_authorization()?
                    .ok_or(Error::AuthenticationRequired)?;
                *self = Self::Basic;
                Ok(value.as_bytes().to_vec())
            }
            _ => Err(Error::AuthenticationRequired),
        }
    }
}
