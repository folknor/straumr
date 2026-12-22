use super::{Challenges, Session};
use std::sync::Arc;

/// Credentials on a completed request, excluding caller-provided headers.
#[derive(Clone, Copy)]
pub(crate) enum Sent<'a> {
    Anonymous,
    Credentials,
    Digest(&'a Session),
}

/// What one complete HTTP reply says about the credentials on the request.
#[derive(Clone)]
pub(crate) enum LoginVerdict {
    Accepted,
    Refused,
    Retry(Arc<Session>),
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
        if !matches!(verdict, LoginVerdict::Unknown) {
            self.verdict = verdict;
            self.fresh = true;
        }
    }
    pub fn verdict(&self) -> &LoginVerdict {
        &self.verdict
    }
    pub fn take(&mut self) -> Option<&LoginVerdict> {
        std::mem::take(&mut self.fresh).then_some(&self.verdict)
    }
}

impl LoginVerdict {
    pub fn judge(status: straumr_http_core::Status, sent: Sent<'_>, offers: &Challenges) -> Self {
        let disclosed = !matches!(sent, Sent::Anonymous);
        match status.as_u16() {
            200..=299 if disclosed => {
                if let Sent::Digest(session) = sent {
                    session.prove();
                }
                Self::Accepted
            }
            407 => {
                if let Some((mut next, stale)) = Session::pick(offers) {
                    if let Sent::Digest(last) = sent {
                        if !last.proven() && (!stale || last.renewed) {
                            return Self::Refused;
                        }
                        next.renewed = true;
                    } else if disclosed && offers.basic() {
                        // Basic failed at a proxy that accepts Basic. Switching
                        // schemes would send a rejected password again.
                        return Self::Refused;
                    }
                    Self::Retry(Arc::new(next))
                } else if disclosed {
                    Self::Refused
                } else {
                    Self::Unknown
                }
            }
            _ => Self::Unknown,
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
            let verdict = LoginVerdict::judge(
                straumr_http_core::Status::new(status).unwrap(),
                sent,
                offers,
            );
            assert_eq!(
                std::mem::discriminant(&verdict),
                std::mem::discriminant(&expected),
                "{status}"
            );
        }
        let Retry(first) = LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            Sent::Credentials,
            &digest,
        ) else {
            panic!("Digest alone can replace preemptive Basic");
        };
        let stale = Challenges::new([&b"Digest realm=r, nonce=n2, qop=auth, stale=true"[..]]);
        let Retry(second) = LoginVerdict::judge(
            straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
            Sent::Digest(&first),
            &stale,
        ) else {
            panic!("allow one stale nonce renewal");
        };
        for (status, offers, expected) in [
            (403, &empty, Unknown),
            (407, &stale, Refused),
            (502, &empty, Unknown),
            (204, &empty, Accepted),
        ] {
            let verdict = LoginVerdict::judge(
                straumr_http_core::Status::new(status).unwrap(),
                Sent::Digest(&second),
                offers,
            );
            assert_eq!(
                std::mem::discriminant(&verdict),
                std::mem::discriminant(&expected),
                "{status}"
            );
            assert_eq!(second.proven(), status == 204);
        }
        assert!(matches!(
            LoginVerdict::judge(
                straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED,
                Sent::Digest(&second),
                &digest
            ),
            Retry(_)
        ));
    }
}
