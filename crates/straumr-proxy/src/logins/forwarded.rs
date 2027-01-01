//! The login of a request that a proxy forwards: the turn with it, what of it went out, and what the
//! response says of it.
//!
//! The connection of such requests has no turn. Nobody knows when the next request comes, or
//! whether, and others would wait for that.
use super::{Key, Logins, Permit, Writing};
use crate::auth::{
    Challenges, Change, Disclosure, FollowUp, Judgement, Nonces, Prepared, RequestLogin, Selected,
    Unsent,
};
use crate::credentials::HttpLogin;
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use std::sync::Arc;

/// The turn to use a login, for a request that is there.
pub(crate) struct Admitted {
    login: HttpLogin<Selected>,
    nonces: Arc<Nonces>,
    permit: Option<Permit>,
    /// That of the stream.
    writing: Arc<Writing>,
}
/// The same once the login for the request is chosen.
pub(crate) struct Forwarded {
    permit: Option<Permit>,
    nonces: Arc<Nonces>,
    used: RequestLogin,
    /// That of the stream.
    writing: Arc<Writing>,
}

impl Admitted {
    /// Without a login.
    pub fn anonymous(writing: Arc<Writing>) -> Self {
        Self::without_turn(HttpLogin::Anonymous, writing)
    }
    /// The caller's own header. Nobody waits for a turn with that.
    pub fn header(header: http::HeaderValue, writing: Arc<Writing>) -> Self {
        Self::without_turn(HttpLogin::Header(header), writing)
    }
    fn without_turn(login: HttpLogin<Selected>, writing: Arc<Writing>) -> Self {
        Self {
            login,
            nonces: Arc::default(),
            permit: None,
            writing,
        }
    }
    /// Chosen now and not with the route: another request can have learned since
    /// that the proxy wants Digest, or with which nonce. A failure gives up the turn,
    /// which others may be waiting for.
    pub fn authorize(
        mut self,
        method: &http::Method,
        uri: &str,
        entropy: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<(Option<http::HeaderValue>, Forwarded)> {
        let Prepared {
            login: used,
            authorization: header,
        } = RequestLogin::initial(
            self.login,
            &self.nonces,
            Unsent::forwarded(method, uri),
            entropy,
        )?;
        if used.disclosure() == Disclosure::Password {
            watch(&mut self.permit, &self.writing)?;
        }
        Ok((
            header,
            Forwarded {
                permit: self.permit,
                nonces: self.nonces,
                used,
                writing: self.writing,
            },
        ))
    }
}

impl<'a> Unsent<'a> {
    /// What the proxy asks such a request for, only the next one can answer.
    pub fn forwarded(method: &'a http::Method, uri: &'a str) -> Self {
        Self {
            method: method.as_str(),
            uri,
            follow_up: FollowUp::None,
        }
    }
}

/// The password is in the request from here on. What went out of the requests before had
/// other turns.
fn watch(permit: &mut Option<Permit>, writing: &Writing) -> Result<()> {
    permit
        .as_mut()
        .ok_or(Error::Internal(crate::error::Invariant::LoginPlan))?
        .watch(writing)
}

pub(crate) enum Assessment {
    Passed,
    Challenged {
        dispatch: crate::model::ForwardDispatch,
        error: Error,
    },
}
#[cfg(test)]
impl Assessment {
    fn result(self) -> Result<()> {
        match self {
            Self::Passed => Ok(()),
            Self::Challenged { error, .. } => Err(error),
        }
    }
}

impl Forwarded {
    /// The header that the head has to have instead, if nothing of it is out. HTTP owns the
    /// head and its byte counts, so it is HTTP that replaces it.
    pub fn before_write(
        &mut self,
        unsent: Option<Unsent<'_>>,
        entropy: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<Option<http::HeaderValue>> {
        let before = self.used.disclosure();
        let header = match self.used.recheck(&self.nonces, unsent, entropy)? {
            Change::Keep => None,
            Change::Replace(header) => Some(header),
            // Nothing could follow it.
            Change::Remove => return Err(Error::Internal(crate::error::Invariant::LoginPlan)),
        };
        // A head that went without a login until now can have one.
        if before != Disclosure::Password && self.used.disclosure() == Disclosure::Password {
            watch(&mut self.permit, &self.writing)?;
        }
        // Last, as the source of random numbers can take its time.
        if let Some(permit) = &self.permit {
            permit.check()?;
        }
        Ok(header)
    }

    /// The turn ends with it.
    pub fn response(
        self,
        status: straumr_http_core::Status,
        fields: &[&[u8]],
        asked: straumr_dial::Dispatch,
    ) -> Assessment {
        use straumr_dial::Dispatch;
        use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED as REQUIRED;
        // A proxy that did not wait for the whole request says nothing about the
        // login in it.
        let whole = asked == Dispatch::Sent;
        use crate::model::{ForwardDispatch as Progress, ForwardLogin as Login};
        let challenged = |login, error| Assessment::Challenged {
            dispatch: match asked {
                Dispatch::NotSent => Progress::NotSent,
                Dispatch::MaybeSent => Progress::MaybeSent,
                Dispatch::Sent => Progress::Sent(login),
            },
            error,
        };
        let Self {
            mut permit,
            nonces,
            used,
            writing: _,
        } = self;
        if whole && let Some(permit) = &mut permit {
            permit.answered();
        }
        if status != REQUIRED {
            if whole && let Some(permit) = &mut permit {
                permit.record(used.response(status, &nonces));
            }
            return Assessment::Passed;
        }
        let offers = Challenges::new(fields.iter().copied());
        let sent = if whole { used } else { used.interrupted() };
        let unnamed = sent.disclosure() == Disclosure::Public;
        let judgement = match sent.judge(&offers, &nonces) {
            Ok(j) => j,
            Err(error) => return challenged(Login::Inconclusive, error),
        };
        if let Some(permit) = &mut permit {
            permit.record(judgement.verdict());
        }
        let login = match judgement {
            Judgement::Exhausted => Login::Exhausted,
            Judgement::Refused(_) => Login::Refused,
            _ if unnamed => Login::Anonymous,
            _ => Login::Inconclusive,
        };
        let error = judgement
            .answer()
            .and_then(|action| action.check_forward(&nonces))
            .err()
            .unwrap_or(Error::AuthenticationRequired);
        challenged(login, error)
    }
}

impl Logins {
    /// Waits for the turn. The task of the connection polls this, so nobody else has to.
    pub async fn admit_forward(
        &self,
        route: crate::model::ProxyRoute,
        key: Key,
        max_backoff: straumr_base::time::Timeout,
        writing: Arc<Writing>,
    ) -> Result<Admitted> {
        let permit = self.admit(route, &key, max_backoff, None).await?;
        Ok(Admitted {
            login: HttpLogin::Password(key.into_credentials()),
            nonces: permit.nonces(),
            permit: Some(permit),
            writing,
        })
    }
}

#[cfg(test)]
mod tests;
