//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::{
    Error, HttpViolation, Invariant, Limits, Proxy, ProxyViolation, Result, Target,
    auth::{
        Active, Attempt, Challenges, LoginVerdict, News, Next, Nonces, Plan, PreparedStep, Seen,
        Selected,
    },
    handshake::Phase,
    secret::SecretBuf,
    tuning::handshake::HANDSHAKE_READ_SIZE,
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
    retry: Option<http::HeaderValue>,
}

/// What `log_in` has to do.
pub(super) enum Retry {
    Reconnect,
    Drain,
}
pub(super) enum Due {
    Answer {
        plan: Plan,
        retry: Retry,
    },
    Finish {
        active: Active,
        token: Vec<u8>,
        verdict: LoginVerdict,
    },
}
impl Due {
    pub fn needs_credentials(&self) -> bool {
        match self {
            Self::Answer { plan, .. } => plan.identity(),
            Self::Finish { active, .. } => active.configured(),
        }
    }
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
                            let bound = self.login.connection_bound();
                            // First, so that no limit of ours hides a refusal.
                            let (verdict, plan) = self.login.take().judge(
                                &self.proxy,
                                &offers,
                                &self.nonces,
                                &self.seen,
                            );
                            self.news.is(verdict);
                            let plan = plan?;
                            let http = |v| Error::Protocol(ProxyViolation::Http(v));
                            self.requests_left = self
                                .requests_left
                                .checked_sub(1)
                                .ok_or(http(HttpViolation::TooManyLoginRequests))?;
                            if !reusable && bound {
                                return Err(http(HttpViolation::ClosedDuringLogin));
                            }
                            let retry = if reusable {
                                Retry::Drain
                            } else {
                                Retry::Reconnect
                            };
                            return Ok(Phase::Login(Box::new(Due::Answer { plan, retry })));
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
                    let (verdict, token) = self.login.take().success(
                        head.status(),
                        &offers,
                        &self.nonces,
                        &self.seen,
                    )?;
                    let Some((active, token)) = token else {
                        self.news.is(verdict);
                        return Ok(Phase::Open);
                    };
                    return Ok(Phase::Login(Box::new(Due::Finish {
                        active,
                        token,
                        verdict,
                    })));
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
        let answer = Plan::Digest(Next::Current).carry_out(
            &self.proxy,
            self.authority.view().as_str(),
            &self.nonces,
            self.entropy.as_ref(),
        )?;
        let PreparedStep::Send(login, answer) = answer else {
            return Err(Error::Internal(Invariant::LoginPlan));
        };
        self.login = login;
        self.conn.reset();
        self.request(Some(&answer)).map(Some)
    }

    pub fn log_in(&mut self, due: Due) -> Result<Phase> {
        let configured = due.needs_credentials();
        match due {
            Due::Answer { plan, retry } => {
                let sent = plan.disclosed();
                self.seen = self.nonces.look();
                let answer = plan.carry_out(
                    &self.proxy,
                    self.authority.view().as_str(),
                    &self.nonces,
                    self.entropy.as_ref(),
                );
                match self.heed(sent, configured, answer)? {
                    PreparedStep::Started(active) => Ok(Phase::Login(Box::new(Due::Answer {
                        plan: Plan::Initial(active),
                        retry,
                    }))),
                    PreparedStep::Send(login, header) => {
                        self.login = login;
                        match retry {
                            Retry::Reconnect => {
                                self.conn.reset();
                                self.request(Some(&header)).map(Phase::Reconnect)
                            }
                            Retry::Drain => {
                                self.retry = Some(header);
                                self.advance(&mut super::Observation::default())
                            }
                        }
                    }
                }
            }
            Due::Finish {
                active,
                token,
                verdict,
            } => {
                let sent = active.disclosed();
                self.heed(sent, configured, active.finish(&token))?;
                self.news.is(verdict);
                Ok(Phase::Open)
            }
        }
    }

    /// A provider can refuse the credentials as well, or say that the proxy has.
    /// `sent`: the proxy had something of them that it could refuse.
    fn heed<T>(&mut self, sent: bool, configured: bool, result: Result<T>) -> Result<T> {
        result.inspect_err(|error| {
            let refused = match error {
                Error::AuthenticationRejected { .. } => sent,
                Error::LoginDenied(_) => configured,
                _ => false,
            };
            if refused {
                self.news.is(LoginVerdict::Refused);
            }
        })
    }
}
