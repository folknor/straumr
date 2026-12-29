//! A CONNECT request can receive a challenge only after its entire head
//! has gone out. Its selected scheme therefore also identifies what was sent.
use super::{
    Answer, Challenges, Exchange, LoginScheme, LoginVerdict, Next, Nonces, Proof, Seen, Selected,
    Sent,
};
use crate::{Error, Proxy, Result};
use straumr_crypto::rng::EntropySource;

pub(crate) enum Attempt {
    Anonymous(Option<Selected>),
    Custom,
    Basic,
    Digest(Answer),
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
    Digest(Next),
    Basic,
}

pub(crate) struct Prepared {
    pub login: Attempt,
    pub authorization: Option<http::HeaderValue>,
    pub seen: Seen,
}

impl Attempt {
    pub fn initial(
        proxy: &Proxy,
        provider: Option<Selected>,
        nonces: &Nonces,
        method: &str,
        uri: &str,
        entropy: &dyn EntropySource,
    ) -> Result<Prepared> {
        let seen = nonces.look();
        let (login, authorization) = if proxy.has_custom_authorization() {
            (Self::Custom, proxy.authorization.clone())
        } else if provider.is_some() {
            (Self::Anonymous(provider), None)
        } else if let Some((login, answer)) = proxy.credentials.as_ref().zip(nonces.unasked()) {
            let value = answer.authorization(login, method, uri, entropy)?;
            (Self::Digest(answer), Some(value))
        } else if let Some(value) = proxy.preemptive_basic() {
            (Self::Basic, Some(value))
        } else {
            (Self::Anonymous(None), None)
        };
        Ok(Prepared {
            login,
            authorization,
            seen,
        })
    }

    /// Of the proxy's credentials.
    pub(crate) fn sent(&self) -> Sent<'_> {
        match self {
            Self::Digest(answer) => Sent::Digest(answer),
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
        answer: &Answer,
        authority: &str,
        entropy: &dyn EntropySource,
    ) -> Result<http::HeaderValue> {
        let login = proxy
            .credentials
            .as_ref()
            .ok_or(Error::AuthenticationRequired)?;
        answer.authorization(login, "CONNECT", authority, entropy)
    }

    /// What a 407 says about the credentials that were sent, and how to answer it.
    /// `seen` is what was known when the request was made.
    pub fn judge(
        &self,
        proxy: &Proxy,
        offers: &Challenges,
        nonces: &Nonces,
        seen: &Seen,
    ) -> (LoginVerdict, Result<Plan>) {
        let unknown = LoginVerdict::Unknown;
        match self {
            Self::Custom => return (unknown, Err(Error::REFUSED)),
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
                    None if self.sends_credentials() => {
                        (LoginVerdict::Refused, Err(Error::REFUSED))
                    }
                    None => (unknown, Err(Error::REFUSED)),
                };
            }
            Self::Anonymous(Some(selected)) => {
                let schemes = selected.provider.schemes().iter().copied();
                if let Some(scheme) = schemes.into_iter().find(|&s| offers.offers(s)) {
                    return (unknown, Ok(Plan::Start(scheme)));
                }
            }
            Self::Anonymous(None) | Self::Basic | Self::Digest(_) => {}
        }
        if !proxy.has_credentials() {
            return (unknown, Err(Error::AuthenticationRequired));
        }
        let (verdict, next) = LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            self.sent(),
            offers,
            nonces,
            seen,
        );
        let plan = match (verdict, next) {
            (_, Some(next)) => Ok(Plan::Digest(next)),
            (LoginVerdict::Refused | LoginVerdict::Exhausted, None) => Err(Error::REFUSED),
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
        nonces: &Nonces,
        entropy: &dyn EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        match (plan, &mut *self) {
            (Plan::Start(scheme), Self::Anonymous(Some(selected))) => {
                let exchange = selected.provider.start(scheme, proxy)?;
                let configured = selected.configured;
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
                    Error::REFUSED
                } else {
                    Error::AuthenticationRequired
                };
                let answer = exchange.step(token.as_deref())?.ok_or(nothing)?;
                Ok(Some(scheme.header(&answer)))
            }
            (Plan::Digest(next), _) => {
                let answer = nonces.answer(next);
                let answer = answer.ok_or(Error::Internal(crate::Invariant::LoginPlan))?;
                let value = Self::digest(proxy, &answer, authority, entropy)?;
                *self = Self::Digest(answer);
                Ok(Some(value))
            }
            // Once the proxy has asked for Digest, Basic never goes out instead.
            (Plan::Basic, _) => {
                nonces.allow_basic()?;
                let value = proxy
                    .basic_authorization()?
                    .ok_or(Error::AuthenticationRequired)?;
                *self = Self::Basic;
                Ok(Some(value))
            }
            (Plan::Start(_) | Plan::Step(_), _) => {
                Err(Error::Internal(crate::Invariant::LoginPlan))
            }
        }
    }

    /// Whether this plan is one for the proxy's credentials.
    pub fn needs_credentials(&self, plan: &Plan) -> bool {
        match plan {
            Plan::Digest(_) | Plan::Basic => true,
            Plan::Start(_) | Plan::Step(_) => self.is_configured(),
        }
    }

    /// Whether the provider logs in with the proxy's credentials.
    pub fn is_configured(&self) -> bool {
        match self {
            Self::Exchange { configured, .. } => *configured,
            Self::Anonymous(Some(selected)) => selected.configured,
            _ => false,
        }
    }

    /// What a success says about the credentials, and the token that came with it.
    pub fn success(
        &self,
        status: straumr_http_core::Status,
        offers: &Challenges,
        nonces: &Nonces,
        seen: &Seen,
    ) -> Result<(LoginVerdict, Option<Vec<u8>>)> {
        let token = match self {
            Self::Exchange { scheme, .. } => offers.token(*scheme)?,
            _ => None,
        };
        let (verdict, _) = LoginVerdict::judge(status, self.sent(), offers, nonces, seen);
        Ok((verdict, token))
    }

    /// Give the provider the token that came with a success.
    pub fn finish(&mut self, token: &[u8]) -> Result<()> {
        if let Self::Exchange { exchange, .. } = self {
            exchange.step(Some(token))?;
        }
        Ok(())
    }
}
