//! What a challenge says of the credentials that were sent, and what is to be done about it.
use super::{Active, Answer, Challenges, Nonces, Offer, Seen, Selected, Session, Stale};
use super::{LoginScheme, LoginVerdict};
use crate::credentials::Credentials;
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use std::sync::Arc;

/// How the login goes on after a challenge.
pub(crate) enum LoginAction {
    Start(Selected, LoginScheme),
    Initial(Active),
    Continue(Active, Vec<u8>),
    Digest(Arc<Credentials>, Offer),
    Basic(Arc<Credentials>),
}
impl LoginAction {
    /// Forwarding leaves replay to HTTP. Check what a new request would
    /// use, without publishing a late offer or spending a nonce count.
    #[cfg(feature = "http-connector")]
    pub fn check_forward(&self, nonces: &Nonces) -> Result<()> {
        match self {
            Self::Basic(c) => c.basic().map(drop),
            Self::Digest(login, _) => {
                let answer = nonces
                    .unasked()
                    .map_err(|_| Error::Internal(crate::error::Invariant::LoginPlan))?;
                answer.check_user(login)
            }
            Self::Start(..) | Self::Initial(_) | Self::Continue(..) => {
                Err(Error::Internal(crate::error::Invariant::LoginPlan))
            }
        }
    }

    /// It is the one of a [`LoginProvider`](crate::LoginProvider), which Digest and Basic do not
    /// come after.
    pub fn is_exchange(&self) -> bool {
        match self {
            Self::Start(..) | Self::Initial(_) | Self::Continue(..) => true,
            Self::Digest(..) | Self::Basic(_) => false,
        }
    }
    pub fn needs_credentials(&self) -> bool {
        match self {
            Self::Start(selected, _) => selected.identity().is_configured(),
            Self::Initial(active) | Self::Continue(active, _) => active.configured(),
            Self::Digest(..) | Self::Basic(_) => true,
        }
    }
}

/// Credentials on a completed request, excluding caller-provided headers.
#[derive(Clone, Copy)]
pub(crate) enum Sent<'a> {
    Anonymous(Seen),
    Basic(Seen),
    Digest(&'a Answer),
}

/// A refusal blocks the password only when it is evidence against it.
pub(crate) enum Refusal {
    Password,
    Header,
    Exchange,
}
impl Refusal {
    pub fn exchange(disclosed: bool) -> Self {
        if disclosed {
            Self::Password
        } else {
            Self::Exchange
        }
    }
    pub fn verdict(&self) -> LoginVerdict {
        match self {
            Self::Password => LoginVerdict::Refused,
            Self::Header | Self::Exchange => LoginVerdict::Unknown,
        }
    }
    pub fn error(self) -> Error {
        match self {
            Self::Password => Error::REFUSED,
            Self::Header => Error::HeaderRejected,
            Self::Exchange => Error::ExchangeRejected,
        }
    }
}

pub(crate) enum Judgement {
    Continue(LoginAction),
    Refused(Refusal),
    Exhausted,
    Required,
}
impl Judgement {
    pub fn verdict(&self) -> LoginVerdict {
        match self {
            Self::Refused(reason) => reason.verdict(),
            Self::Exhausted => LoginVerdict::Exhausted,
            Self::Continue(_) | Self::Required => LoginVerdict::Unknown,
        }
    }
    pub fn answer(self) -> Result<LoginAction> {
        match self {
            Self::Continue(plan) => Ok(plan),
            Self::Refused(reason) => Err(reason.error()),
            Self::Exhausted => Err(Error::DigestRenewalExhausted { remembered: false }),
            Self::Required => Err(Error::AuthenticationRequired),
        }
    }
}
impl Sent<'_> {
    pub fn response(self, status: straumr_http_core::Status, nonces: &Nonces) -> LoginVerdict {
        if status.class() != straumr_http_core::StatusClass::Success
            || matches!(self, Self::Anonymous(_))
        {
            return LoginVerdict::Unknown;
        }
        if let Self::Digest(answer) = self {
            nonces.succeeded(answer);
        }
        LoginVerdict::Accepted
    }
    pub fn challenge(
        self,
        password: Arc<Credentials>,
        offers: &Challenges,
        nonces: &Nonces,
    ) -> Judgement {
        use Judgement::{Continue, Exhausted, Refused, Required};
        match (Session::pick(offers), self) {
            (Some((offer, stale)), Self::Digest(answer)) => {
                match nonces.challenged(answer, offer, stale) {
                    Stale::Refused => Refused(Refusal::Password),
                    Stale::Exhausted => Exhausted,
                    Stale::Again(offer) => Continue(LoginAction::Digest(password, offer)),
                }
            }
            // A rejected Basic password must never be tried again as Digest.
            (Some(_), Self::Basic(_)) if offers.basic() => Refused(Refusal::Password),
            (Some((offer, _)), Self::Anonymous(seen) | Self::Basic(seen)) => {
                Continue(LoginAction::Digest(password, nonces.offered(offer, seen)))
            }
            (None, Self::Anonymous(_)) if offers.basic() => Continue(LoginAction::Basic(password)),
            (None, Self::Anonymous(_)) => Required,
            (None, Self::Basic(_) | Self::Digest(_)) => Refused(Refusal::Password),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_success_after_disclosure_proves_a_login() {
        use LoginVerdict::*;
        let empty = Challenges::default();
        let basic = Challenges::new([&b"Basic realm=test"[..]]);
        let digest = Challenges::new([&b"Digest realm=r, nonce=n, qop=auth"[..]]);
        let both = Challenges::new([&b"Basic, Digest realm=r, nonce=n, qop=auth"[..]]);
        let stale = Challenges::new([&b"Digest realm=r, nonce=n2, qop=auth, stale=true"[..]]);
        let nonces = Nonces::default();
        let seen = nonces.look();
        let judge = |status, sent, offers| {
            let status = straumr_http_core::Status::new(status).unwrap();
            if status == straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED {
                let judgement =
                    Sent::challenge(sent, Arc::new(Credentials::new("u", "p")), offers, &nonces);
                (
                    judgement.verdict(),
                    matches!(judgement, Judgement::Continue(LoginAction::Digest(..))),
                )
            } else {
                (sent.response(status, &nonces), false)
            }
        };
        for (status, sent, offers, expected) in [
            (200, Sent::Anonymous(seen), &empty, Unknown),
            (200, Sent::Basic(seen), &empty, Accepted),
            (299, Sent::Basic(seen), &empty, Accepted),
            (300, Sent::Basic(seen), &empty, Unknown),
            (403, Sent::Basic(seen), &empty, Unknown),
            (407, Sent::Anonymous(seen), &basic, Unknown),
            (407, Sent::Basic(seen), &basic, Refused),
            (407, Sent::Basic(seen), &both, Refused),
            (407, Sent::Basic(seen), &empty, Refused),
            (502, Sent::Basic(seen), &empty, Unknown),
        ] {
            assert_eq!(judge(status, sent, offers), (expected, false), "{status}");
        }
        assert!(!nonces.wants_digest());
        // Digest alone can replace preemptive Basic.
        assert_eq!(judge(407, Sent::Basic(seen), &digest), (Unknown, true));
        let first = nonces.unasked().unwrap();
        // One stale nonce is renewed.
        assert_eq!(judge(407, Sent::Digest(&first), &stale), (Unknown, true));
        let second = nonces.unasked().unwrap();
        for (status, offers, expected) in [
            (403, &empty, Unknown),
            (407, &stale, Exhausted),
            (407, &digest, Refused),
            (407, &basic, Refused),
            (502, &empty, Unknown),
            (204, &empty, Accepted),
        ] {
            let sent = Sent::Digest(&second);
            assert_eq!(judge(status, sent, offers), (expected, false), "{status}");
            assert_eq!(nonces.is_spent(), status != 204);
        }
        assert_eq!(judge(407, Sent::Digest(&second), &digest), (Unknown, true));
    }
}
