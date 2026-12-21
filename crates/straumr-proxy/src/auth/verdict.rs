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
pub(crate) enum LoginVerdict {
    Accepted,
    Refused,
    Retry(Arc<Session>),
    Unknown,
}

impl LoginVerdict {
    pub fn judge(status: u16, sent: Sent<'_>, offers: &Challenges) -> Self {
        let disclosed = !matches!(sent, Sent::Anonymous);
        match status {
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
