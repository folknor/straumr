//! A CONNECT request can receive a challenge only after its entire head
//! has gone out. Its selected scheme therefore also identifies what was sent.
use super::{
    Answer, Challenges, Exchange, HttpLogin, Judgement, LoginScheme, LoginVerdict, Next, Nonces,
    Proof, Refusal, Seen, Selected, Sent,
};
use crate::{HandshakeError as Error, HandshakeResult as Result, Proxy};
use std::sync::Arc;
use straumr_base::entropy::EntropySource;
type Password = Arc<crate::Credentials>;

/// What the next write would disclose. Only the last case spends
/// a password turn, even when all fields must be kept private.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disclosure {
    Public,
    Private,
    Password,
}

pub(crate) enum Attempt {
    Anonymous,
    Waiting(Password),
    Provider(Selected),
    Custom,
    Basic(Password),
    Digest(Password, Answer),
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
        self.identity.disclosed(self.proof)
    }
    pub fn finish(self, token: &[u8], news: &mut super::News) -> Result<()> {
        self.exchange
            .finish(token)
            .map_err(|e| news.provider(self.identity, self.proof, e))
    }
}
pub(crate) enum Plan {
    Start(Selected, LoginScheme),
    Initial(Active),
    Continue(Active, Vec<u8>),
    Digest(Password, Next),
    Basic(Password),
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

/// The request line of a head that can still be replaced as a whole.
#[derive(Clone, Copy)]
pub(crate) struct Unsent<'a> {
    pub method: &'a str,
    pub uri: &'a str,
}

type FinalToken = (Active, Vec<u8>);

impl Attempt {
    pub fn initial(
        route: HttpLogin<Selected>,
        nonces: &Nonces,
        method: &str,
        uri: &str,
        entropy: &dyn EntropySource,
    ) -> Result<Prepared> {
        let seen = nonces.look();
        let (login, authorization) = match route {
            HttpLogin::Anonymous => (Self::Anonymous, None),
            HttpLogin::Header(header) => (Self::Custom, Some(header)),
            HttpLogin::Provider(selected) => (Self::Provider(selected), None),
            HttpLogin::Password(login) => {
                if let Some(answer) = nonces.unasked() {
                    let value = answer.authorization(&login, method, uri, entropy)?;
                    (Self::Digest(login, answer), Some(value))
                } else if let Ok(value) = login.basic() {
                    (Self::Basic(login), Some(value))
                } else {
                    (Self::Waiting(login), None)
                }
            }
        };
        Ok(Prepared {
            login,
            authorization,
            seen,
        })
    }

    /// Asked before each write, since the request can have been made before
    /// another one learned something of this login. A password goes out with the
    /// answer that a request made now would have. If that is another one, this
    /// returns its header, which has to take the place of the old one or of none.
    ///
    /// Once a part of the head is out, its credentials stay. The rest of Basic
    /// is held back from a proxy that wants Digest, as it would disclose the
    /// password. An old answer to Digest, or no login, does not, and goes on.
    pub fn recheck(
        &mut self,
        nonces: &Nonces,
        unsent: Option<Unsent<'_>>,
        entropy: &dyn EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        let Some(Unsent { method, uri }) = unsent else {
            return match self {
                Self::Basic(_) if nonces.wants_digest() => Err(Error::AuthenticationRequired),
                _ => Ok(None),
            };
        };
        let (password, answer) = match self {
            Self::Basic(c) | Self::Waiting(c) => (c, nonces.unasked()),
            Self::Digest(c, answer) => (c, nonces.refresh(answer)),
            // A provider that was chosen is not passed over.
            Self::Anonymous | Self::Provider(_) | Self::Custom | Self::Exchange(_) => {
                return Ok(None);
            }
        };
        let Some(answer) = answer else {
            return Ok(None);
        };
        let value = answer.authorization(password, method, uri, entropy)?;
        *self = Self::Digest(Arc::clone(password), answer);
        Ok(Some(value))
    }

    pub fn disclosure(&self) -> Disclosure {
        match self {
            Self::Anonymous | Self::Waiting(_) | Self::Provider(_) => Disclosure::Public,
            Self::Basic(_) | Self::Digest(..) => Disclosure::Password,
            Self::Exchange(active) if active.disclosed() => Disclosure::Password,
            Self::Exchange(_) | Self::Custom => Disclosure::Private,
        }
    }
    pub fn response(&self, status: straumr_http_core::Status, nonces: &Nonces) -> LoginVerdict {
        match self {
            Self::Exchange(active)
                if active.disclosed()
                    && status.class() == straumr_http_core::StatusClass::Success =>
            {
                LoginVerdict::Accepted
            }
            Self::Basic(_) => Sent::Basic.response(status, nonces),
            Self::Digest(_, answer) => Sent::Digest(answer).response(status, nonces),
            _ => LoginVerdict::Unknown,
        }
    }

    pub fn connection_bound(&self) -> bool {
        matches!(self, Self::Exchange(_))
    }

    /// Only a complete head gives evidence of disclosure. Keep the
    /// password available for checking offers on an interrupted request.
    #[cfg(feature = "http-connector")]
    pub fn interrupted(self, seen: &mut Seen, nonces: &Nonces) -> Self {
        match self {
            Self::Digest(c, _) => {
                *seen = nonces.look();
                Self::Waiting(c)
            }
            Self::Basic(c) | Self::Waiting(c) => Self::Waiting(c),
            _ => Self::Anonymous,
        }
    }

    /// What a 407 says about the credentials that were sent, and how to answer it.
    /// `seen` is what was known when the request was made.
    pub fn judge(self, offers: &Challenges, nonces: &Nonces, seen: &Seen) -> Result<Judgement> {
        use Judgement::{Continue, Refused, Required};
        let (password, sent) = match self {
            Self::Anonymous => return Ok(Required),
            Self::Custom => return Ok(Refused(Refusal::Header)),
            Self::Exchange(active) => {
                if active.proof != Proof::Complete
                    && let Some(token) = offers.token(active.scheme)?
                {
                    return Ok(Continue(Plan::Continue(active, token)));
                }
                return Ok(Refused(Refusal::exchange(active.disclosed())));
            }
            Self::Provider(selected) => {
                let scheme = selected
                    .provider
                    .schemes()
                    .iter()
                    .copied()
                    .find(|&s| offers.offers(s));
                if let Some(scheme) = scheme {
                    return Ok(Continue(Plan::Start(selected, scheme)));
                }
                let Some(c) = selected.fallback() else {
                    return Ok(Required);
                };
                (c, Sent::Anonymous)
            }
            Self::Waiting(c) => (c, Sent::Anonymous),
            Self::Basic(c) => (c, Sent::Basic),
            Self::Digest(c, ref answer) => (c, Sent::Digest(answer)),
        };
        Ok(sent.challenge(password, offers, nonces, seen))
    }

    pub fn take(&mut self) -> Self {
        std::mem::replace(self, Self::Anonymous)
    }
    pub fn success(
        self,
        status: straumr_http_core::Status,
        offers: &Challenges,
        nonces: &Nonces,
    ) -> Result<(LoginVerdict, Option<FinalToken>)> {
        let verdict = self.response(status, nonces);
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
    pub fn check_forward(&self, nonces: &Nonces) -> Result<()> {
        match self {
            Self::Basic(c) => c.basic().map(drop),
            Self::Digest(login, _) => {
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

    pub fn needs_credentials(&self) -> bool {
        match self {
            Self::Start(selected, _) => selected.identity().is_configured(),
            Self::Initial(active) | Self::Continue(active, _) => active.configured(),
            Self::Digest(..) | Self::Basic(_) => true,
        }
    }
    pub fn carry_out(
        self,
        proxy: &Proxy,
        authority: &str,
        nonces: &Nonces,
        entropy: &dyn EntropySource,
        news: &mut super::News,
    ) -> Result<PreparedStep> {
        let send = |mut active: Active, out: super::LoginOutput| {
            active.proof = out.proof;
            let header = active.scheme.header(&out.token);
            PreparedStep::Send(Attempt::Exchange(active), header)
        };
        Ok(match self {
            Self::Start(selected, scheme) => PreparedStep::Started(Active {
                exchange: selected
                    .provider
                    .start(scheme, proxy)
                    .map_err(|e| news.provider(selected.identity(), Proof::None, e))?,
                scheme,
                identity: selected.identity(),
                proof: Proof::None,
            }),
            Self::Initial(mut active) => {
                let out = active
                    .exchange
                    .initial()
                    .map_err(|e| news.provider(active.identity, active.proof, e))?;
                send(active, out)
            }
            Self::Continue(mut active, token) => {
                let out = active
                    .exchange
                    .respond(&token)
                    .map_err(|e| news.provider(active.identity, active.proof, e))?;
                send(active, out)
            }
            Self::Basic(c) => {
                // This is an answer to a Basic-only challenge. A cached
                // Digest nonce cannot turn that into a Digest challenge.
                let mut login = Attempt::Basic(Arc::clone(&c));
                login.recheck(nonces, None, entropy).map(drop)?;
                PreparedStep::Send(login, c.basic()?)
            }
            Self::Digest(c, next) => {
                let answer = nonces
                    .answer(next)
                    .ok_or(Error::Internal(crate::Invariant::LoginPlan))?;
                let value = answer.authorization(&c, "CONNECT", authority, entropy)?;
                PreparedStep::Send(Attempt::Digest(c, answer), value)
            }
        })
    }
}
