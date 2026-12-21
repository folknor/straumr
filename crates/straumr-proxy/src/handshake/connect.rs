//! CONNECT login over the HTTP/1 client. The driver lends us a stream and
//! must get it back at exactly the first byte of the tunnel.
use crate::{
    Error, HttpViolation, Invariant, Limits, LoginProvider, Proxy, ProxyViolation, Result, Target,
    auth::{Attempt, Challenges, LoginVerdict, Session},
    handshake::{HANDSHAKE_READ_SIZE, Phase},
};
use std::sync::Arc;
use straumr_http::h1::{ClientConn, ClientEvent, HttpError, Request};
use straumr_tls::tls::EntropySource;

pub(super) struct Connect {
    proxy: Proxy,
    authority: String,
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

fn response_error(error: HttpError) -> Error {
    Error::Protocol(match error {
        HttpError::UnexpectedUpgrade => ProxyViolation::Http(HttpViolation::UnaskedUpgrade),
        HttpError::StartLineTooLong
        | HttpError::HeadersTooLarge
        | HttpError::FieldLineTooLong
        | HttpError::TooManyHeaders
        | HttpError::TooManyInterim
        | HttpError::BodyTooLarge => ProxyViolation::HttpResponse(error),
        _ => ProxyViolation::Http(HttpViolation::MalformedResponse),
    })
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
        let authority = format!("{}:{}", target.host, target.port);
        let (login, authorization) =
            Attempt::initial(proxy, provider, cached, &authority, entropy.as_ref())?;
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
        let mut request = Request::new("CONNECT", &self.authority).header("Host", &self.authority);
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
            let event = self.conn.poll().map_err(|error| {
                if self.retry.is_some() {
                    Error::Protocol(ProxyViolation::HttpResponse(error))
                } else {
                    response_error(error)
                }
            })?;
            match event {
                ClientEvent::NeedInput => {
                    // The core's combined head limit applies only to requests.
                    // A partial response still includes its status line here.
                    if self.retry.is_none()
                        && self.conn.remaining_input().len() >= self.conn.limits().max_start_line()
                    {
                        return Err(response_error(HttpError::HeadersTooLarge));
                    }
                    return Ok(Phase::Read);
                }
                ClientEvent::Response(head) => match head.status() {
                    200..=299 => continue, // wait for Upgraded
                    407 => {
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
                    status => return Err(Error::Refused { status }),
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
        let answer = self
            .login
            .answer(&self.proxy, offers, &self.authority, self.entropy.as_ref());
        if matches!(answer, Err(Error::AuthenticationRejected))
            && !matches!(self.login, Attempt::Custom)
        {
            self.verdict = LoginVerdict::Refused;
        }
        answer
    }
}
