//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::{
    Error, HttpViolation, Invariant, Limits, LoginProvider, Proxy, ProxyViolation, Result, Target,
    auth::{Attempt, Challenges, LoginVerdict, Session},
    handshake::{HANDSHAKE_READ_SIZE, Phase},
};
use std::sync::Arc;
use straumr_http_core::{ClientConn, ClientEvent, PeerError, Request};
use straumr_tls::tls::EntropySource;

pub(super) struct Connect {
    proxy: Proxy,
    authority: straumr_http_core::grammar::OwnedAuthority,
    conn: ClientConn,
    requests_left: usize,
    pub entropy: Arc<dyn EntropySource>,
    pub login: Attempt,
    pub verdict: LoginVerdict,
    retry: Option<Retry>,
}

/// The answer waits for ResponseEnd. The length is only a read-size hint:
/// ClientConn alone decides whether the reply is complete and reusable.
struct Retry {
    answer: Vec<u8>,
    remaining: Option<u64>,
}

fn response_error(error: PeerError) -> Error {
    Error::Protocol(ProxyViolation::HttpResponse(error))
}

impl Connect {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        provider: Option<Arc<dyn LoginProvider>>,
        entropy: Arc<dyn EntropySource>,
        cached: Option<Arc<Session>>,
    ) -> Result<(Self, Phase)> {
        let authority = straumr_http_core::grammar::OwnedAuthority::parse(format!(
            "{}:{}",
            target.host, target.port
        ))
        .ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?;
        let (login, authorization) = Attempt::initial(
            proxy,
            provider,
            cached,
            authority.view().as_str(),
            entropy.as_ref(),
        )?;
        let mut this = Self {
            proxy: proxy.clone(),
            authority,
            conn: ClientConn::with_limits(limits.response),
            requests_left: limits.login_requests() - 1,
            entropy,
            login,
            verdict: LoginVerdict::Unknown,
            retry: None,
        };
        let bytes = this.request(authorization.as_ref().map(http::HeaderValue::as_bytes))?;
        Ok((this, Phase::send(bytes)))
    }

    fn request(&mut self, authorization: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut request = Request::connect(self.authority.view());
        if let Some(value) = authorization {
            request = request.header("Proxy-Authorization", value);
        }
        for (name, value) in &self.proxy.connect_headers {
            request = request.header(name.as_str(), value.as_bytes());
        }
        let mut out = Vec::new();
        self.conn
            .send_request(&request, &mut out)
            .map_err(Error::InvalidConnect)?;
        Ok(out)
    }

    pub fn needed(&self) -> usize {
        if let Some(retry) = &self.retry {
            // No read-ahead into a future response. The client exposes no
            // payload span for a chunk until after it has been fed.
            return retry.remaining.map_or(1, |n| {
                usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .min(HANDSHAKE_READ_SIZE)
            });
        }
        let head = self.conn.remaining_input();
        let suffix = [&b"\r\n\r"[..], b"\r\n", b"\r"]
            .iter()
            .find(|s| head.ends_with(s))
            .map_or(0, |s| s.len());
        (4 - suffix).min(self.conn.limits().max_start_line() - head.len())
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Result<Phase> {
        if self.conn.feed(bytes) != bytes.len() {
            return Err(Error::Internal(Invariant::HttpInput));
        }
        loop {
            let event = self.conn.poll().map_err(response_error)?;
            match event {
                ClientEvent::NeedInput => {
                    // The core's combined head limit applies only to requests.
                    // A partial response still includes its status line here.
                    if self.retry.is_none()
                        && self.conn.remaining_input().len() >= self.conn.limits().max_start_line()
                    {
                        return Err(response_error(PeerError::HeadersTooLarge));
                    }
                    return Ok(Phase::Read);
                }
                ClientEvent::Response(head) => match head.status() {
                    status if status.class() == straumr_http_core::StatusClass::Success => continue, // wait for Upgraded
                    straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED => {
                        let offers = Challenges::new(head.header_all("proxy-authenticate"));
                        let reusable = head.persistence().is_keep_alive();
                        let remaining = head.content_length();
                        let bound = self.login.connection_bound();
                        let answer = self.answer(&offers)?;
                        if !reusable {
                            if bound {
                                return Err(Error::Protocol(ProxyViolation::Http(
                                    HttpViolation::ClosedDuringLogin,
                                )));
                            }
                            self.conn.reset();
                            return self.request(Some(&answer)).map(Phase::Reconnect);
                        }
                        self.retry = Some(Retry { answer, remaining });
                    }
                    _ => {
                        return Err(Error::Refused {
                            status: head.status(),
                        });
                    }
                },
                ClientEvent::Body(data) => {
                    if let Some(Retry {
                        remaining: Some(n), ..
                    }) = &mut self.retry
                    {
                        *n -= data.len() as u64;
                    }
                }
                ClientEvent::ResponseEnd => {
                    if !self.conn.is_reusable() {
                        return Err(Error::Internal(Invariant::HttpEvent));
                    }
                    let retry = self
                        .retry
                        .take()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    return self.request(Some(&retry.answer)).map(Phase::send);
                }
                ClientEvent::Upgraded => {
                    let head = self
                        .conn
                        .response()
                        .ok_or(Error::Internal(Invariant::HttpEvent))?;
                    let offers = Challenges::new(head.header_all("proxy-authenticate"));
                    self.verdict = self.login.success(head.status(), &offers)?;
                    return Ok(Phase::Open);
                }
                _ => return Err(Error::Internal(Invariant::HttpEvent)),
            }
        }
    }

    fn answer(&mut self, offers: &Challenges) -> Result<Vec<u8>> {
        self.requests_left =
            self.requests_left
                .checked_sub(1)
                .ok_or(Error::Protocol(ProxyViolation::Http(
                    HttpViolation::TooManyLoginRequests,
                )))?;
        let answer = self.login.answer(
            &self.proxy,
            offers,
            self.authority.view().as_str(),
            self.entropy.as_ref(),
        );
        if matches!(answer, Err(Error::AuthenticationRejected))
            && !matches!(self.login, Attempt::Custom)
        {
            self.verdict = LoginVerdict::Refused;
        }
        answer
    }
}
