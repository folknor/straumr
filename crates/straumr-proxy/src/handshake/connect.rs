//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::{
    Error, HttpViolation, Invariant, Limits, Proxy, ProxyViolation, Result, Target,
    auth::{Attempt, Challenges, LoginVerdict, News, Next, Nonces, Plan, Seen, Selected},
    handshake::Phase,
    secret::SecretBuf,
    tuning::HANDSHAKE_READ_SIZE,
};
use std::sync::Arc;
use straumr_crypto::rng::EntropySource;
use straumr_http_core::{ClientConn, ClientEvent, PeerError};

pub(super) struct Connect {
    proxy: Proxy,
    authority: straumr_http_core::grammar::OwnedAuthority,
    conn: ClientConn,
    requests_left: usize,
    pub entropy: Arc<dyn EntropySource>,
    pub login: Attempt,
    pub news: News,
    /// What is known of the proxy's Digest nonces, together with everybody else
    /// who has this login.
    nonces: Arc<Nonces>,
    /// The same as it was when the last request was made.
    seen: Seen,
    due: Option<Due>,
    retry: Option<http::HeaderValue>,
}

/// What `log_in` has to do.
enum Due {
    /// Answer the 407 whose head has come.
    Answer { plan: Plan, reusable: bool },
    /// Give the provider the token that came with a success, which counts once it
    /// is content.
    Finish {
        token: Vec<u8>,
        verdict: LoginVerdict,
    },
}

use straumr_http_core::fields::{CONNECT_AUTHORIZATION, PROXY_AUTHENTICATE};

fn response_error(error: PeerError) -> Error {
    Error::Protocol(ProxyViolation::HttpResponse(error))
}

impl Connect {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        provider: Option<Selected>,
        entropy: Arc<dyn EntropySource>,
        nonces: Arc<Nonces>,
    ) -> Result<(Self, Phase)> {
        let authority = straumr_http_core::grammar::OwnedAuthority::parse(format!(
            "{}:{}",
            target.host,
            target.port()
        ))
        .ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?;
        let crate::auth::Prepared {
            login,
            authorization,
            seen,
        } = Attempt::initial(
            proxy,
            provider,
            &nonces,
            "CONNECT",
            authority.view().as_str(),
            entropy.as_ref(),
        )?;
        let conn = ClientConn::with_limits(limits.response);
        let mut this = Self {
            proxy: proxy.clone(),
            authority,
            conn,
            requests_left: limits.login_requests() - 1,
            entropy,
            login,
            news: News::none(),
            nonces,
            seen,
            due: None,
            retry: None,
        };
        let bytes = this.request(authorization.as_ref())?;
        Ok((this, Phase::send(bytes)))
    }

    /// From here on these are the nonces of the login.
    pub fn share(&mut self, nonces: Arc<Nonces>) {
        self.nonces = nonces;
    }

    fn request(&mut self, authorization: Option<&http::HeaderValue>) -> Result<SecretBuf> {
        let own = self.proxy.connect_headers.iter();
        let fields: Vec<_> = authorization
            .map(|value| (CONNECT_AUTHORIZATION, value.as_bytes()))
            .into_iter()
            .chain(own.map(|(name, value)| (name.as_str(), value.as_bytes())))
            .collect();
        let mut out = SecretBuf::default();
        self.conn
            .send_connect(self.authority.view(), &fields, &mut out)
            .map_err(Error::InvalidConnect)?;
        Ok(out)
    }

    pub fn carries_secret(&self) -> bool {
        self.login.carries_secret() || !self.proxy.connect_headers.is_empty()
    }

    /// No request is made any more.
    pub fn abandon(&mut self) {
        self.due = None;
        self.retry = None;
    }

    pub fn needed(&self) -> usize {
        self.conn.handoff_read_bound().min(HANDSHAKE_READ_SIZE)
    }

    pub fn receive(&mut self, bytes: &[u8], heard: &mut super::Observation) -> Result<Phase> {
        if self.conn.feed(bytes) != bytes.len() {
            return Err(Error::Internal(Invariant::HttpInput));
        }
        self.advance(heard)
    }

    fn advance(&mut self, heard: &mut super::Observation) -> Result<Phase> {
        loop {
            let event = self.conn.poll().map_err(response_error)?;
            match event {
                ClientEvent::NeedInput => return Ok(Phase::Read),
                ClientEvent::Response(head) => {
                    heard.reply = Some(super::Reply::Connect);
                    match head.status() {
                        status if status.class() == straumr_http_core::StatusClass::Success => {
                            continue;
                        } // wait for Upgraded
                        straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED => {
                            let offers = Challenges::new(head.header_all(PROXY_AUTHENTICATE));
                            let reusable = self.conn.reusable_after_drain();
                            // First, so that no limit of ours hides a refusal.
                            let (verdict, plan) =
                                self.login
                                    .judge(&self.proxy, &offers, &self.nonces, &self.seen);
                            self.news.is(verdict);
                            let plan = plan?;
                            let http = |v| Error::Protocol(ProxyViolation::Http(v));
                            self.requests_left = self
                                .requests_left
                                .checked_sub(1)
                                .ok_or(http(HttpViolation::TooManyLoginRequests))?;
                            if !reusable && self.login.connection_bound() {
                                return Err(http(HttpViolation::ClosedDuringLogin));
                            }
                            self.due = Some(Due::Answer { plan, reusable });
                            return Ok(Phase::Login { last: false });
                        }
                        _ => {
                            return Err(Error::Refused {
                                status: head.status(),
                            });
                        }
                    }
                }
                ClientEvent::Body(_) => {}
                ClientEvent::ResponseEnd => {
                    if !self.conn.is_reusable() {
                        return Err(Error::Internal(Invariant::HttpEvent));
                    }
                    let retry = self
                        .retry
                        .take()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    return self.request(Some(&retry)).map(Phase::send);
                }
                ClientEvent::Upgraded => {
                    let head = self
                        .conn
                        .response()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    let offers = Challenges::new(head.header_all(PROXY_AUTHENTICATE));
                    let (verdict, token) =
                        self.login
                            .success(head.status(), &offers, &self.nonces, &self.seen)?;
                    let Some(token) = token else {
                        self.news.is(verdict);
                        return Ok(Phase::Open);
                    };
                    self.due = Some(Due::Finish { token, verdict });
                    return Ok(Phase::Login { last: true });
                }
                _ => return Err(Error::Internal(Invariant::HttpEvent)),
            }
        }
    }

    /// Basic does not go out to a proxy that has asked another request for Digest
    /// since this one was made. If nothing of it was sent, this is the same request
    /// with an answer to that challenge.
    pub fn before_write(&mut self, untouched: bool) -> Result<Option<SecretBuf>> {
        if !matches!(self.login, Attempt::Basic) || !self.nonces.wants_digest() {
            return Ok(None);
        }
        if !untouched {
            return Err(Error::AuthenticationRequired);
        }
        self.seen = self.nonces.look();
        let answer = self.login.carry_out(
            Plan::Digest(Next::Current),
            &self.proxy,
            self.authority.view().as_str(),
            &self.nonces,
            self.entropy.as_ref(),
        )?;
        let answer = answer.ok_or(Error::Internal(Invariant::LoginPlan))?;
        self.conn.reset();
        self.request(Some(&answer)).map(Some)
    }

    pub fn needs_credentials(&self) -> bool {
        match &self.due {
            Some(Due::Answer { plan, .. }) => self.login.needs_credentials(plan),
            // Nothing goes to the proxy any more, but the provider can still use them.
            Some(Due::Finish { .. }) => self.login.is_configured(),
            None => false,
        }
    }

    pub fn log_in(&mut self) -> Result<Phase> {
        match self.due.take() {
            Some(Due::Answer { plan, reusable }) => {
                let sent = self.login.sends_credentials();
                self.seen = self.nonces.look();
                let answer = self.login.carry_out(
                    plan,
                    &self.proxy,
                    self.authority.view().as_str(),
                    &self.nonces,
                    self.entropy.as_ref(),
                );
                let Some(answer) = self.heed(sent, answer)? else {
                    self.due = Some(Due::Answer {
                        plan: Plan::Step(None),
                        reusable,
                    });
                    return Ok(Phase::Login { last: false });
                };
                if !reusable {
                    self.conn.reset();
                    return self.request(Some(&answer)).map(Phase::Reconnect);
                }
                self.retry = Some(answer);
                self.advance(&mut super::Observation::default())
            }
            Some(Due::Finish { token, verdict }) => {
                let sent = self.login.sends_credentials();
                let finished = self.login.finish(&token);
                self.heed(sent, finished)?;
                self.news.is(verdict);
                Ok(Phase::Open)
            }
            None => Err(Error::Internal(Invariant::LoginPlan)),
        }
    }

    /// A provider can refuse the credentials as well, or say that the proxy has.
    /// `sent`: the proxy had something of them that it could refuse.
    fn heed<T>(&mut self, sent: bool, result: Result<T>) -> Result<T> {
        result.inspect_err(|error| {
            let refused = match error {
                Error::AuthenticationRejected { .. } => sent,
                Error::LoginDenied(_) => self.login.is_configured(),
                _ => false,
            };
            if refused {
                self.news.is(LoginVerdict::Refused);
            }
        })
    }
}
