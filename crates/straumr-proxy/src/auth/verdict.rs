use super::{Answer, Challenges, Next, Nonces, Seen, Session, Stale};
use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED;

/// Credentials on a completed request, excluding caller-provided headers.
#[derive(Clone, Copy)]
pub(crate) enum Sent<'a> {
    Anonymous,
    Credentials,
    Digest(&'a Answer),
}

/// What one complete HTTP reply says about the credentials on the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginVerdict {
    Accepted,
    Refused,
    /// Digest has called one nonce too many stale. The credentials are not sent any
    /// more, unless one that is under way still succeeds.
    Exhausted,
    Unknown,
}

/// The last verdict of a handshake, and whether it was told since.
pub(crate) struct News {
    verdict: LoginVerdict,
    fresh: bool,
}
impl News {
    pub fn none() -> Self {
        Self {
            verdict: LoginVerdict::Unknown,
            fresh: false,
        }
    }
    /// A reply that says nothing changes nothing.
    pub fn is(&mut self, verdict: LoginVerdict) {
        if verdict != LoginVerdict::Unknown {
            self.verdict = verdict;
            self.fresh = true;
        }
    }
    pub fn verdict(&self) -> LoginVerdict {
        self.verdict
    }
    pub fn take(&mut self) -> Option<LoginVerdict> {
        std::mem::take(&mut self.fresh).then_some(self.verdict)
    }
}

impl LoginVerdict {
    /// Also how to answer with Digest, if that is asked for and worth it. `seen` is
    /// what was known when the request was made.
    pub fn judge(
        status: straumr_http_core::Status,
        sent: Sent<'_>,
        offers: &Challenges,
        nonces: &Nonces,
        seen: &Seen,
    ) -> (Self, Option<Next>) {
        let disclosed = !matches!(sent, Sent::Anonymous);
        let verdict = match status {
            _ if disclosed && status.class() == straumr_http_core::StatusClass::Success => {
                if let Sent::Digest(answer) = sent {
                    nonces.succeeded(answer);
                }
                Self::Accepted
            }
            PROXY_AUTHENTICATION_REQUIRED => match (Session::pick(offers), sent) {
                (Some((offer, stale)), Sent::Digest(answer)) => {
                    match nonces.challenged(answer, offer, stale) {
                        Stale::Refused => Self::Refused,
                        Stale::Exhausted => Self::Exhausted,
                        Stale::Again => return (Self::Unknown, Some(Next::Current)),
                    }
                }
                // Basic failed at a proxy that accepts Basic. Switching
                // schemes would send a rejected password again.
                (Some(_), Sent::Credentials) if offers.basic() => Self::Refused,
                (Some((offer, _)), _) => {
                    return (Self::Unknown, Some(nonces.offered(offer, seen)));
                }
                (None, _) if disclosed => Self::Refused,
                (None, _) => Self::Unknown,
            },
            _ => Self::Unknown,
        };
        (verdict, None)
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
        let judge = |status, sent, offers| {
            let status = straumr_http_core::Status::new(status).unwrap();
            let (verdict, next) =
                LoginVerdict::judge(status, sent, offers, &nonces, &nonces.look());
            (verdict, next.is_some())
        };
        for (status, sent, offers, expected) in [
            (200, Sent::Anonymous, &empty, Unknown),
            (200, Sent::Credentials, &empty, Accepted),
            (299, Sent::Credentials, &empty, Accepted),
            (300, Sent::Credentials, &empty, Unknown),
            (403, Sent::Credentials, &empty, Unknown),
            (407, Sent::Anonymous, &basic, Unknown),
            (407, Sent::Credentials, &basic, Refused),
            (407, Sent::Credentials, &both, Refused),
            (407, Sent::Credentials, &empty, Refused),
            (502, Sent::Credentials, &empty, Unknown),
        ] {
            assert_eq!(judge(status, sent, offers), (expected, false), "{status}");
        }
        assert!(!nonces.wants_digest());
        // Digest alone can replace preemptive Basic.
        assert_eq!(judge(407, Sent::Credentials, &digest), (Unknown, true));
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
