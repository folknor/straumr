//! CONNECT and the framing of replies between login requests.
use crate::{
    Error, Limits, LoginProvider, Proxy, Result, Target,
    auth::{Attempt, Challenges, LoginVerdict, Session},
    handshake::{HANDSHAKE_READ_SIZE, Phase},
};
use std::sync::Arc;
use straumr_http::h1::{
    BodyFraming, ChunkStep, ChunkedDecoder, FieldSpan, Limits as HttpLimits, Method, Parsed,
    ResponseHead, parse_response_head, status::HandOff,
};
use straumr_tls::tls::EntropySource;

pub(super) struct Connect {
    proxy: Proxy,
    authority: String,
    limits: Limits,
    requests: usize,
    pub entropy: Arc<dyn EntropySource>,
    pub login: Attempt,
    pub verdict: LoginVerdict,
    reply: Reply,
}

enum Reply {
    Head(Vec<u8>),
    Body {
        remaining: usize,
        next: Vec<u8>,
    },
    Chunked {
        decoder: Box<ChunkedDecoder>,
        buf: Vec<u8>,
        next: Vec<u8>,
    },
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
        let this = Self {
            proxy: proxy.clone(),
            authority,
            limits,
            requests: 1,
            entropy,
            login,
            verdict: LoginVerdict::Unknown,
            reply: Reply::Head(Vec::new()),
        };
        let bytes = this.request(authorization.as_ref().map(http::HeaderValue::as_bytes));
        Ok((this, Phase::send(bytes)))
    }

    pub fn needed(&self) -> usize {
        match &self.reply {
            Reply::Head(buf) => {
                4 - [&b"\r\n\r"[..], b"\r\n", b"\r"]
                    .iter()
                    .find(|s| buf.ends_with(s))
                    .map_or(0, |s| s.len())
            }
            Reply::Body { remaining, .. } => (*remaining).min(HANDSHAKE_READ_SIZE),
            // Outside payload, read bytewise to stop exactly at the end.
            Reply::Chunked { decoder, .. } => usize::try_from(
                decoder
                    .remaining_chunk_data()
                    .clamp(1, HANDSHAKE_READ_SIZE as u64),
            )
            .unwrap_or(1),
        }
    }

    pub fn receive(&mut self, bytes: &[u8], left: usize) -> Result<Phase> {
        let next = match &mut self.reply {
            Reply::Head(buf) => {
                for &b in bytes {
                    if b == b'\n' && buf.last() != Some(&b'\r')
                        || b != b'\n' && buf.last() == Some(&b'\r')
                        || b == 0
                    {
                        return Err(Error::Protocol(crate::ProxyViolation::Http(
                            crate::HttpViolation::MalformedHead,
                        )));
                    }
                    buf.push(b);
                }

                if buf.ends_with(b"\r\n\r\n") {
                    let head = std::mem::take(buf);
                    let result = self.head(&head, left);
                    if matches!(result, Err(Error::AuthenticationRejected))
                        && !matches!(self.login, Attempt::Custom)
                    {
                        self.verdict = LoginVerdict::Refused;
                    }
                    return result;
                }
                if buf.len() >= self.limits.head_bytes() {
                    return Err(Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::HeadTooLong,
                    )));
                }
                return Ok(Phase::Read);
            }
            Reply::Body { remaining, next } => {
                *remaining -= bytes.len();
                if *remaining > 0 {
                    return Ok(Phase::Read);
                }
                next
            }
            Reply::Chunked {
                decoder: chunks,
                buf,
                next,
            } => {
                buf.extend_from_slice(bytes);
                let consumed = match chunks.decode(buf, false).map_err(|_| {
                    Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::MalformedChunked,
                    ))
                })? {
                    ChunkStep::NeedMore { consumed } | ChunkStep::Done { consumed } => consumed,
                    ChunkStep::Data { skip, len } => skip + len,
                    ChunkStep::Trailers { skip, len } => {
                        chunks.decode(b"", false).map_err(|_| {
                            Error::Protocol(crate::ProxyViolation::Http(
                                crate::HttpViolation::MalformedTrailers,
                            ))
                        })?;
                        skip + len
                    }
                    _ => return Err(Error::Internal(crate::Invariant::UnknownChunkEvent)),
                };
                buf.drain(..consumed);

                if !chunks.is_done() {
                    return Ok(Phase::Read);
                }
                next
            }
        };
        let request = std::mem::take(next);
        self.reply = Reply::Head(Vec::new());
        Ok(Phase::send(request))
    }

    fn request(&self, authorization: Option<&[u8]>) -> Vec<u8> {
        let authority = &self.authority;
        let mut out = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
        let mut field = |name: &[u8], value: &[u8]| {
            for part in [name, b": ", value, b"\r\n"] {
                out.extend_from_slice(part);
            }
        };
        if let Some(value) = authorization {
            field(b"Proxy-Authorization", value);
        }
        for (name, value) in &self.proxy.headers {
            field(name.as_str().as_bytes(), value.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    fn head(&mut self, head: &[u8], left: usize) -> Result<Phase> {
        let mut slots = vec![FieldSpan::default(); head.iter().filter(|&&b| b == b'\n').count()];
        let Parsed::Complete { head, .. } =
            parse_response_head(head, &self.limits.response, Method::Connect, &mut slots).map_err(
                |_| {
                    Error::Protocol(crate::ProxyViolation::Http(
                        crate::HttpViolation::MalformedResponse,
                    ))
                },
            )?
        else {
            return Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::IncompleteResponse,
            )));
        };
        let response = head.view();
        let status = response.status();
        match (response.persistence().hand_off(), status) {
            (Some(HandOff::Upgrade), _) => Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::UnaskedUpgrade,
            ))),
            // Interim. The total bounds how many there can be.
            (None, 100..=199) => Ok(Phase::Read),
            (Some(HandOff::Tunnel), _) => {
                self.verdict = self.login.success(status, &challenges(response))?;
                Ok(Phase::Open)
            }
            (None, 407) => self.challenged(response, left),
            (None, status) => Err(Error::Refused { status }),
        }
    }

    fn challenged(&mut self, response: ResponseHead<'_>, left: usize) -> Result<Phase> {
        if self.requests >= self.limits.login_requests() {
            return Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::TooManyLoginRequests,
            )));
        }
        self.requests += 1;
        // Only a token already sent binds the login to this connection.
        let bound = self.login.connection_bound();
        let answer = self.login.answer(
            &self.proxy,
            &challenges(response),
            &self.authority,
            self.entropy.as_ref(),
        )?;
        let next = self.request(Some(&answer));
        if response.persistence().is_keep_alive() {
            match response.framing() {
                BodyFraming::None | BodyFraming::Length(0) => return Ok(Phase::send(next)),
                BodyFraming::Length(n) if let Ok(remaining) = usize::try_from(n) => {
                    self.reply = Reply::Body { remaining, next };
                    return Ok(Phase::Read);
                }
                BodyFraming::Chunked => {
                    let decoder =
                        ChunkedDecoder::new(&HttpLimits::new().with_max_body(left as u64));
                    self.reply = Reply::Chunked {
                        decoder: Box::new(decoder),
                        buf: Vec::new(),
                        next,
                    };
                    return Ok(Phase::Read);
                }
                _ => {}
            }
        }
        if bound {
            return Err(Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::ClosedDuringLogin,
            )));
        }
        Ok(Phase::Reconnect(next))
    }
}

fn challenges(head: ResponseHead<'_>) -> Challenges {
    Challenges::new(head.headers().filter_map(|(field, value)| {
        field
            .eq_ignore_ascii_case("proxy-authenticate")
            .then_some(value)
    }))
}
