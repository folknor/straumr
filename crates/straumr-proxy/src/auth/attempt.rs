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
    Exchange(Active),
}
pub(crate) struct Active {
    scheme: LoginScheme,
    exchange: Box<dyn Exchange>,
    identity: super::LoginIdentity,
    proof: Proof,
}
impl Active {
    pub fn configured(&self) -> bool {
        self.identity.is_configured()
    }
    pub fn disclosed(&self) -> bool {
        self.configured() && self.proof != Proof::None
    }
    pub fn finish(self, token: &[u8]) -> Result<()> {
        Ok(self.exchange.finish(token)?)
    }
}
pub(crate) enum Plan {
    Start(Selected, LoginScheme),
    Initial(Active),
    Continue(Active, Vec<u8>),
    Digest(Next),
    Basic,
}
pub(crate) enum PreparedStep {
    Started(Active),
    Send(Attempt, http::HeaderValue),
}

pub(crate) struct Prepared {
    pub login: Attempt,
    pub authorization: Option<http::HeaderValue>,
    pub seen: Seen,
}

type FinalToken = (Active, Vec<u8>);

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

    /// A concurrent challenge can supersede a prepared Basic header. Only
    /// a writer that can still replace the entire head may switch schemes.
    pub fn recheck(&self, nonces: &Nonces, replaceable: bool) -> Result<Option<Plan>> {
        if !matches!(self, Self::Basic) || !nonces.wants_digest() {
            Ok(None)
        } else if replaceable {
            Ok(Some(Plan::Digest(Next::Current)))
        } else {
            Err(Error::AuthenticationRequired)
        }
    }

    /// Of the proxy's credentials.
    pub(crate) fn sent(&self) -> Sent<'_> {
        match self {
            Self::Digest(answer) => Sent::Digest(answer),
            Self::Basic => Sent::Credentials,
            Self::Exchange(active) if active.disclosed() => Sent::Credentials,
            Self::Anonymous(_) | Self::Custom | Self::Exchange(_) => Sent::Anonymous,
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
        matches!(self, Self::Exchange(_))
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
        self,
        proxy: &Proxy,
        offers: &Challenges,
        nonces: &Nonces,
        seen: &Seen,
    ) -> (LoginVerdict, Result<Plan>) {
        let unknown = LoginVerdict::Unknown;
        match self {
            Self::Custom => return (unknown, Err(Error::REFUSED)),
            Self::Exchange(active) => {
                let token = if active.proof == Proof::Complete {
                    None
                } else {
                    match offers.token(active.scheme) {
                        Ok(token) => token,
                        Err(e) => return (unknown, Err(e)),
                    }
                };
                // Another bare challenge means the last token was refused.
                return match token {
                    Some(token) => (unknown, Ok(Plan::Continue(active, token))),
                    None if active.disclosed() => (LoginVerdict::Refused, Err(Error::REFUSED)),
                    None => (unknown, Err(Error::REFUSED)),
                };
            }
            Self::Anonymous(Some(ref selected)) => {
                let schemes = selected.provider.schemes().iter().copied();
                if let Some(scheme) = schemes.into_iter().find(|&s| offers.offers(s)) {
                    return (unknown, Ok(Plan::Start(selected.clone(), scheme)));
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
            (LoginVerdict::Exhausted, None) => {
                Err(Error::DigestRenewalExhausted { remembered: false })
            }
            (LoginVerdict::Refused, None) => Err(Error::REFUSED),
            _ if matches!(self, Self::Anonymous(_)) && offers.basic() => Ok(Plan::Basic),
            _ => Err(Error::AuthenticationRequired),
        };
        (verdict, plan)
    }

    pub fn take(&mut self) -> Self {
        std::mem::replace(self, Self::Anonymous(None))
    }
    pub fn success(
        self,
        status: straumr_http_core::Status,
        offers: &Challenges,
        nonces: &Nonces,
        seen: &Seen,
    ) -> Result<(LoginVerdict, Option<FinalToken>)> {
        let (verdict, _) = LoginVerdict::judge(status, self.sent(), offers, nonces, seen);
        let finish = match self {
            Self::Exchange(active) => offers.token(active.scheme)?.map(|token| (active, token)),
            _ => None,
        };
        Ok((verdict, finish))
    }
}
impl Plan {
    /// Forwarding leaves replay to HTTP. Check what a new request would
    /// use, without publishing a late offer or spending a nonce count.
    #[cfg(feature = "http-connector")]
    pub fn check_forward(&self, proxy: &Proxy, nonces: &Nonces) -> Result<()> {
        match self {
            Self::Basic => proxy.basic_authorization().map(drop),
            Self::Digest(_) => {
                let login = proxy
                    .credentials
                    .as_ref()
                    .ok_or(Error::AuthenticationRequired)?;
                let answer = nonces
                    .unasked()
                    .ok_or(Error::Internal(crate::Invariant::LoginPlan))?;
                answer.check_user(login)
            }
            Self::Start(..) | Self::Initial(_) | Self::Continue(..) => {
                Err(Error::Internal(crate::Invariant::LoginPlan))
            }
        }
    }

    pub fn identity(&self) -> bool {
        match self {
            Self::Start(selected, _) => selected.identity.is_configured(),
            Self::Initial(active) | Self::Continue(active, _) => active.configured(),
            Self::Digest(_) | Self::Basic => true,
        }
    }
    pub fn disclosed(&self) -> bool {
        matches!(self,Self::Continue(active,_) if active.disclosed())
    }
    pub fn carry_out(
        self,
        proxy: &Proxy,
        authority: &str,
        nonces: &Nonces,
        entropy: &dyn EntropySource,
    ) -> Result<PreparedStep> {
        let send = |mut active: Active, out: super::LoginOutput| {
            active.proof = out.proof;
            let header = active.scheme.header(&out.token);
            PreparedStep::Send(Attempt::Exchange(active), header)
        };
        Ok(match self {
            Self::Start(selected, scheme) => PreparedStep::Started(Active {
                exchange: selected.provider.start(scheme, proxy)?,
                scheme,
                identity: selected.identity,
                proof: Proof::None,
            }),
            Self::Initial(mut active) => {
                let out = active.exchange.initial()?;
                send(active, out)
            }
            Self::Continue(mut active, token) => {
                let out = active.exchange.respond(&token)?;
                send(active, out)
            }
            Self::Basic => {
                // This is an answer to a Basic-only challenge. A cached
                // Digest nonce cannot turn that into a Digest challenge.
                Attempt::Basic.recheck(nonces, false).map(drop)?;
                let value = proxy
                    .basic_authorization()?
                    .ok_or(Error::AuthenticationRequired)?;
                PreparedStep::Send(Attempt::Basic, value)
            }
            Self::Digest(next) => {
                let answer = nonces
                    .answer(next)
                    .ok_or(Error::Internal(crate::Invariant::LoginPlan))?;
                let value = Attempt::digest(proxy, &answer, authority, entropy)?;
                PreparedStep::Send(Attempt::Digest(answer), value)
            }
        })
    }
}
