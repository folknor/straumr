//! Single-exchange HTTP/1 adapter, including forward-proxy head handling.
use super::*;

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    sent: usize,
}

impl Output {
    fn consume(&mut self, n: usize) {
        self.sent += n;
        if self.sent == self.bytes.len() {
            self.clear();
        } else if self.sent >= self.bytes.len() - self.sent {
            self.bytes.drain(..self.sent);
            self.sent = 0;
        }
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.sent = 0;
    }
}

pub(super) struct H1Engine {
    conn: h1::ClientConn,
    out: Output,
    forward: Option<Box<dyn ForwardProxy>>,
    forward_head: usize,
    wrote_head: bool,
    retired: bool,
    read_ahead: usize,
}

impl H1Engine {
    pub(super) fn new(cfg: &Config, forward: Option<Box<dyn ForwardProxy>>) -> Result<Self> {
        let mut conn = h1::ClientConn::with_limits(
            h1::Limits::new()
                .with_max_body(u64::MAX)
                .try_with_max_header_bytes(cfg.limits.h1_response_head_bytes)
                .map_err(|_| Error::new(ErrorKind::Invalid))?
                .try_with_max_headers(cfg.limits.h1_response_fields)
                .map_err(|_| Error::new(ErrorKind::Invalid))?
                .with_max_interim(cfg.limits.interim),
        );
        conn.set_report_informational(true);
        Ok(Self {
            conn,
            forward,
            out: Output::default(),
            forward_head: 0,
            wrote_head: false,
            retired: false,
            read_ahead: cfg.limits.h1_read_ahead,
        })
    }
}

impl Engine for H1Engine {
    type Key = ();
    type Upload = h1::BodyToken;
    const PROTOCOL: Protocol = Protocol::Http1;

    fn limit(&self) -> usize {
        1
    }
    fn exclusive(&self) -> Option<((), usize)> {
        Some(((), self.read_ahead))
    }
    fn retired(&self) -> bool {
        self.retired
    }
    fn reusable(&self) -> bool {
        self.forward.is_none()
    }

    fn feed(&mut self, bytes: &[u8], idle: bool, _: Instant) -> Result<usize> {
        // A keep-alive peer may close between requests, but it cannot send
        // unsolicited responses.
        if idle && !bytes.is_empty() {
            return Err(Error::new(ErrorKind::Protocol));
        }
        if bytes.is_empty() {
            if !idle {
                self.conn.feed_eof();
            }
            return Ok(0);
        }
        Ok(self.conn.feed(bytes))
    }

    fn output(&self) -> &[u8] {
        &self.out.bytes[self.out.sent..]
    }

    fn before_write(&mut self) -> Result<()> {
        if self.forward_head > 0
            && let Some(proxy) = &mut self.forward
        {
            proxy.before_write().map_err(|e| {
                if self.wrote_head {
                    Error::with_source(ErrorKind::Transport, e)
                } else {
                    e.unprocessed()
                }
            })?;
        }

        Ok(())
    }

    fn consume(&mut self, n: usize, _: Instant) {
        self.wrote_head = true;
        self.forward_head = self.forward_head.saturating_sub(n);
        self.out.consume(n);
    }

    fn reset(&mut self, (): ()) {
        self.retired = true;
        self.out.clear();
    }
    fn stop_upload(&mut self) {
        self.out.clear();
    }

    fn begin(&mut self, r: &Request) -> Result<((), Option<h1::BodyToken>)> {
        if self.forward.is_some() && r.url.scheme() != "http" {
            self.retired = true;
            return Err(Error::new(ErrorKind::Invalid));
        }
        let host = crate::transport::authority(&r.url);
        let path = request_path(r);
        let empty = r.body.is_empty();
        let target = if self.forward.is_some() {
            r.url.as_str()
        } else {
            path
        };
        let mut head = h1::Request::new(r.method.as_str(), target).header("host", host);
        if let Some(proxy) = &self.forward {
            head = head.close();
            if let Some(value) = proxy.try_authorization(r.method.as_str(), target)? {
                head = head.header("proxy-authorization", value.as_bytes());
            }
        }
        for (k, v) in &r.headers {
            head = head.header(k.as_str(), v.as_bytes());
        }
        if !empty {
            // HTTP/1 can omit framing for an empty request body.
            head = match r.body.length {
                Some(n) => head.content_length(n),
                None => head.chunked(),
            };
            if r.expect_continue {
                head = head.expect_continue();
            }
        }
        let token = self
            .conn
            .send_request(&head, &mut self.out.bytes)
            .map_err(|e| Error::with_source(crate::ErrorKind::Invalid, e))?;

        if self.forward.is_some() {
            self.forward_head = self.output().len();
        }
        Ok(((), token))
    }

    fn send(&mut self, token: h1::BodyToken, bytes: &[u8]) -> Result<usize> {
        if bytes.is_empty() {
            self.conn.end_body(token, &mut self.out.bytes)
        } else {
            self.conn.send_body(token, bytes, &mut self.out.bytes)
        }
        .map_err(|_| Error::new(ErrorKind::Upload))?;
        Ok(bytes.len())
    }

    fn poll(&mut self, idle: bool) -> Result<Step<'_, ()>> {
        if idle {
            return Ok(Step::NeedInput);
        }
        let event = match self.conn.poll().map_err(|e| {
            let kind = match e {
                h1::HttpError::UnexpectedEof => ErrorKind::Truncated,
                h1::HttpError::TooManyInterim => ErrorKind::Limit,
                _ => ErrorKind::Protocol,
            };
            Error::with_source(kind, e)
        })? {
            h1::ClientEvent::NeedInput => return Ok(Step::NeedInput),
            h1::ClientEvent::Continue => ExchangeEvent::Interim(100),
            h1::ClientEvent::Informational(r) => ExchangeEvent::Interim(r.status()),
            h1::ClientEvent::Response(r) => {
                if let Some(mut proxy) = self.forward.take() {
                    self.retired = true;
                    let challenges: Vec<&[u8]> = r
                        .headers()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authenticate"))
                        .map(|(_, v)| v)
                        .collect();
                    proxy.response(
                        StatusCode::from_u16(r.status())
                            .map_err(|_| Error::new(ErrorKind::Protocol))?,
                        &challenges,
                    )?;
                }

                ExchangeEvent::Head {
                    status: r.status(),
                    headers: headers(r.headers().map(|(k, v)| (k.as_bytes(), v)))?,
                    end: false,
                }
            }
            h1::ClientEvent::Body(bytes) => ExchangeEvent::Data { bytes, end: false },
            h1::ClientEvent::ResponseEnd => ExchangeEvent::End,
            _ => return Err(Error::new(ErrorKind::Protocol)),
        };
        Ok(Step::Exchange((), event))
    }

    fn response_end(&mut self) -> Result<()> {
        if !self.conn.remaining_input().is_empty() {
            return Err(Error::new(ErrorKind::Protocol));
        }
        if !self.conn.is_reusable() || !self.output().is_empty() {
            self.retired = true;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_http1_accepts_eof_but_rejects_unsolicited_bytes() {
        let mut wire = H1Engine::new(&Config::default(), None).unwrap();
        let now = Instant::now();
        assert_eq!(
            wire.feed(b"x", true, now).unwrap_err().kind(),
            ErrorKind::Protocol
        );
        assert_eq!(wire.feed(b"", true, now).unwrap(), 0);
    }
}
