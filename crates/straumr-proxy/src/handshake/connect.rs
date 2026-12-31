//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::{
    HandshakeError as Error, HandshakeResult as Result, HttpViolation, Invariant, Limits, Proxy,
    ProxyViolation, Target,
    auth::{
        Active, Attempt, Challenges, LoginVerdict, News, Nonces, Plan, PreparedStep, Seen, Selected,
    },
    handshake::Phase,
    secret::SecretBuf,
    tuning::handshake::HANDSHAKE_READ_SIZE,
};
use std::sync::Arc;
use straumr_base::entropy::EntropySource;
use straumr_http_core::{ClientConn, ClientEvent, HttpRule};

pub(super) struct Connect {
    proxy: Proxy,
    authority: straumr_http_core::grammar::WebAuthority<String>,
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
            Self::Answer { plan, .. } => plan.needs_credentials(),
            Self::Finish { active, .. } => active.configured(),
        }
    }
}

use straumr_http_core::fields::{CONNECT_AUTHORIZATION, PROXY_AUTHENTICATE};

fn response_error(error: HttpRule) -> Error {
    Error::Protocol(ProxyViolation::HttpResponse(error))
}

impl Connect {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        http: crate::auth::HttpLogin<Selected>,
        entropy: Arc<dyn EntropySource>,
        nonces: Arc<Nonces>,
    ) -> Result<(Self, Phase)> {
        let authority = straumr_http_core::grammar::WebAuthority::parse_owned(format!(
            "{}:{}",
            target.host,
            target.port()
        ))
        .ok_or(Error::Invalid(crate::HandshakeInput::TargetHost))?;
        let crate::auth::Prepared {
            login,
            authorization,
            seen,
        } = Attempt::initial(
            http,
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
            .map(|(name, value)| straumr_http_core::HeaderField::sensitive(name.as_bytes(), value))
            .collect();
        let mut out = SecretBuf::default();
        self.conn
            .send_request(
                straumr_http_core::Request::connect(self.authority.view().into())
                    .with_fields(&fields, &[]),
                &mut out,
            )
            .map_err(Error::InvalidConnect)?;
        Ok(out)
    }

    pub fn disclosure(&self) -> crate::auth::Disclosure {
        use crate::auth::Disclosure;
        match self.login.disclosure() {
            Disclosure::Public if !self.proxy.connect_headers.is_empty() => Disclosure::Private,
            other => other,
        }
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
                            let judgement =
                                self.login.take().judge(&offers, &self.nonces, &self.seen)?;
                            self.news.is(judgement.verdict());
                            let plan = judgement.answer()?;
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
                    let (verdict, token) =
                        self.login
                            .take()
                            .success(head.status(), &offers, &self.nonces)?;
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
        let Some(plan) = self.login.recheck(&self.nonces, untouched)? else {
            return Ok(None);
        };
        self.seen = self.nonces.look();
        let answer = plan.carry_out(
            &self.proxy,
            self.authority.view().as_str(),
            &self.nonces,
            self.entropy.as_ref(),
            &mut self.news,
        )?;
        let PreparedStep::Send(login, answer) = answer else {
            return Err(Error::Internal(Invariant::LoginPlan));
        };
        self.login = login;
        self.conn.reset();
        self.request(Some(&answer)).map(Some)
    }

    pub fn log_in(&mut self, due: Due) -> Result<Phase> {
        match due {
            Due::Answer { plan, retry } => {
                self.seen = self.nonces.look();
                let answer = plan.carry_out(
                    &self.proxy,
                    self.authority.view().as_str(),
                    &self.nonces,
                    self.entropy.as_ref(),
                    &mut self.news,
                );
                match answer? {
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
                active.finish(&token, &mut self.news)?;
                self.news.is(verdict);
                Ok(Phase::Open)
            }
        }
    }
}
