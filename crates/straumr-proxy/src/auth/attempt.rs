//! A CONNECT request can receive a challenge only after its entire head
//! has gone out. Its selected scheme therefore also identifies what was sent.
use super::{Challenges, Exchange, LoginProvider, LoginScheme, LoginVerdict, Proof, Sent, Session};
use crate::{Error, Proxy, Result};
use std::sync::Arc;
use straumr_tls::tls::EntropySource;

pub(crate) enum Attempt {
    Anonymous(Option<Arc<dyn LoginProvider>>),
    Custom,
    Basic,
    Digest(Arc<Session>),
    Exchange {
        scheme: LoginScheme,
        exchange: Box<dyn Exchange>,
        /// The login is one with the proxy's credentials.
        configured: bool,
    },
}

/// How a challenge is going to be answered. Choosing it takes nothing but the
/// challenge. Carrying it out can take a nonce count, random numbers and time.
pub(crate) enum Plan {
    Start(LoginScheme),
    Step(Option<Vec<u8>>),
    Digest(Arc<Session>),
    Basic,
}

const REFUSED: Error = Error::AuthenticationRejected { remembered: false };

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

    /// Of the proxy's credentials.
    fn sent(&self) -> Sent<'_> {
        match self {
            Self::Digest(session) => Sent::Digest(session),
            Self::Basic => Sent::Credentials,
            Self::Exchange {
                configured: true,
                exchange,
                ..
            } if exchange.proof() != Proof::None => Sent::Credentials,
            Self::Anonymous(_) | Self::Custom | Self::Exchange { .. } => Sent::Anonymous,
        }
    }

    pub fn carries_secret(&self) -> bool {
        !matches!(self, Self::Anonymous(_))
    }

    /// Whether what goes out is made of the proxy's credentials.
    pub fn sends_credentials(&self) -> bool {
        !matches!(self.sent(), Sent::Anonymous)
    }

    pub fn connection_bound(&self) -> bool {
        matches!(self, Self::Exchange { .. })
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

    /// What a 407 says about the credentials that were sent, and how to answer it.
    pub fn judge(&self, proxy: &Proxy, offers: &Challenges) -> (LoginVerdict, Result<Plan>) {
        let unknown = LoginVerdict::Unknown;
        match self {
            Self::Custom => return (unknown, Err(REFUSED)),
            Self::Exchange {
                scheme, exchange, ..
            } => {
                let token = if exchange.proof() == Proof::Complete {
                    None
                } else {
                    match offers.token(*scheme) {
                        Ok(token) => token,
                        Err(e) => return (unknown, Err(e)),
                    }
                };
                // Another bare challenge means the last token was refused.
                return match token {
                    Some(token) => (unknown, Ok(Plan::Step(Some(token)))),
                    None if self.sends_credentials() => (LoginVerdict::Refused, Err(REFUSED)),
                    None => (unknown, Err(REFUSED)),
                };
            }
            Self::Anonymous(Some(provider)) => {
                let schemes = provider.schemes().iter().copied();
                if let Some(scheme) = schemes.into_iter().find(|&s| offers.offers(s)) {
                    return (unknown, Ok(Plan::Start(scheme)));
                }
            }
            Self::Anonymous(None) | Self::Basic | Self::Digest(_) => {}
        }
        if !proxy.has_credentials() {
            return (unknown, Err(Error::AuthenticationRequired));
        }
        let verdict = LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            self.sent(),
            offers,
        );
        let plan = match &verdict {
            LoginVerdict::Retry(session) => Ok(Plan::Digest(Arc::clone(session))),
            LoginVerdict::Refused => Err(REFUSED),
            _ if matches!(self, Self::Anonymous(_)) && offers.basic() => Ok(Plan::Basic),
            _ => Err(Error::AuthenticationRequired),
        };
        (verdict, plan)
    }

    /// The header value for the next request, or `None` if there is another step to
    /// take before it: [`Plan::Step`] without a token. At most one call into the
    /// provider.
    pub fn carry_out(
        &mut self,
        plan: Plan,
        proxy: &Proxy,
        authority: &str,
        entropy: &dyn EntropySource,
    ) -> Result<Option<Vec<u8>>> {
        match (plan, &mut *self) {
            (Plan::Start(scheme), Self::Anonymous(Some(provider))) => {
                let exchange = provider.start(scheme, proxy)?;
                let configured = provider.uses_credentials(proxy);
                *self = Self::Exchange {
                    scheme,
                    exchange,
                    configured,
                };
                Ok(None)
            }
            (
                Plan::Step(token),
                Self::Exchange {
                    scheme, exchange, ..
                },
            ) => {
                let nothing = if token.is_some() {
                    REFUSED
                } else {
                    Error::AuthenticationRequired
                };
                let answer = exchange.step(token.as_deref())?.ok_or(nothing)?;
                Ok(Some(scheme.header(&answer)))
            }
            (Plan::Digest(session), _) => {
                let value = Self::digest(proxy, &session, authority, entropy)?;
                *self = Self::Digest(session);
                Ok(Some(value.as_bytes().to_vec()))
            }
            (Plan::Basic, _) => {
                let value = proxy
                    .basic_authorization()?
                    .ok_or(Error::AuthenticationRequired)?;
                *self = Self::Basic;
                Ok(Some(value.as_bytes().to_vec()))
            }
            (Plan::Start(_) | Plan::Step(_), _) => {
                Err(Error::Internal(crate::Invariant::LoginPlan))
            }
        }
    }

    /// Whether this plan is one for the proxy's credentials.
    pub fn needs_credentials(&self, plan: &Plan, proxy: &Proxy) -> bool {
        match plan {
            Plan::Digest(_) | Plan::Basic => true,
            Plan::Start(_) | Plan::Step(_) => self.is_configured(proxy),
        }
    }

    /// Whether the provider logs in with the proxy's credentials.
    pub fn is_configured(&self, proxy: &Proxy) -> bool {
        match self {
            Self::Exchange { configured, .. } => *configured,
            Self::Anonymous(Some(provider)) => provider.uses_credentials(proxy),
            _ => false,
        }
    }

    /// What a success says about the credentials, and the token that came with it.
    pub fn success(
        &self,
        status: straumr_http_core::Status,
        offers: &Challenges,
    ) -> Result<(LoginVerdict, Option<Vec<u8>>)> {
        let token = match self {
            Self::Exchange { scheme, .. } => offers.token(*scheme)?,
            _ => None,
        };
        Ok((LoginVerdict::judge(status, self.sent(), offers), token))
    }

    /// Give the provider the token that came with a success.
    pub fn finish(&mut self, token: &[u8]) -> Result<()> {
        if let Self::Exchange { exchange, .. } = self {
            exchange.step(Some(token))?;
        }
        Ok(())
    }
}
