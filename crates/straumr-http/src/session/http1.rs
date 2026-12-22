//! Single-exchange HTTP/1 adapter, including forward-proxy head handling.
use super::*;
use straumr_http_core as h1;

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
    /// Bytes of the request head that wait in `out`.
    head_left: usize,
    read_ahead: usize,
    /// A head was reported as the end, and the core still owes `ResponseEnd`.
    bare: bool,
}

impl H1Engine {
    pub(super) fn new(cfg: &Settings, forward: Option<Box<dyn ForwardProxy>>) -> Self {
        let mut conn = h1::ClientConn::with_limits(cfg.h1);
        conn.set_report_informational(true);
        Self {
            conn,
            forward,
            out: Output::default(),
            head_left: 0,
            read_ahead: cfg.limits.h1_read_ahead,
            bare: false,
        }
    }
}

impl Engine for H1Engine {
    type Key = ();
    type Upload = h1::BodyToken;
    const PROTOCOL: Protocol = Protocol::Http1;
    const RESET: Option<Retirement> = Some(Retirement::Http1Reset);

    fn limit(&self) -> usize {
        1
    }
    fn exclusive(&self) -> Option<((), usize)> {
        Some(((), self.read_ahead))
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
        if self.head_left > 0
            && let Some(proxy) = &mut self.forward
        {
            proxy.before_write().map_err(Error::connected)?;
        }

        Ok(())
    }

    fn consume(&mut self, n: usize, _: Instant) {
        self.head_left = self.head_left.saturating_sub(n);
        self.out.consume(n);
    }

    fn reset(&mut self, (): ()) {
        self.stop_upload();
    }
    fn head_waits(&self) -> bool {
        self.head_left > 0
    }
    fn stop_upload(&mut self) {
        self.out.clear();
        self.head_left = 0;
    }

    fn begin(
        &mut self,
        r: &Request,
        host: straumr_http_core::Authority<'_>,
    ) -> Result<((), Option<h1::BodyToken>)> {
        if self.forward.is_some() && r.url.scheme() != "http" {
            return Err(Error::new(ErrorKind::Invalid));
        }
        let path = request_path(&r.url);
        let empty = r.body.is_empty();
        let target = if self.forward.is_some() {
            r.url.as_str()
        } else {
            path
        };
        // The builder checks each field and keeps the lines, which are then
        // copied to the output. Repeated in place on an x86-64 desktop, the
        // build took about 0.4 us with 8 fields and 1 us with 32, in loopback
        // requests of 15 and 17 us. Part of that is checks any writer needs.
        // Saving the rest takes a second, borrowed input to the core's writer
        // that can undo a partly written head; it was not judged worth that.
        let mut head = h1::Request::new(r.method.clone(), target).header("host", host.as_str());
        if let Some(proxy) = &self.forward {
            head = head.close();
            let value = proxy
                .try_authorization(&r.method, target)
                .map_err(Error::connected)?;
            if let Some(value) = value {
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

        self.head_left = self.output().len();
        Ok(((), token))
    }

    fn send(&mut self, token: h1::BodyToken, bytes: &[u8], last: bool) -> Result<usize> {
        let upload = |_| Error::new(ErrorKind::Upload);
        if !bytes.is_empty() {
            self.conn
                .send_body(token, bytes, &mut self.out.bytes)
                .map_err(upload)?;
        }
        if last {
            self.conn
                .end_body(token, &mut self.out.bytes)
                .map_err(upload)?;
        }
        Ok(bytes.len())
    }

    fn poll<'a>(&'a mut self, idle: bool, seen: &mut dyn FnMut(())) -> Result<Step<'a, ()>> {
        if idle {
            return Ok(Step::NeedInput);
        }
        let event = self.conn.poll().map_err(|e| {
            // Which rule was broken does not tell whether a head was understood
            // before that. Whatever came, the peer has spoken.
            if e != h1::PeerError::UnexpectedEof {
                seen(());
            }
            let kind = match e {
                h1::PeerError::UnexpectedEof => ErrorKind::Truncated,
                h1::PeerError::TooManyInterim => ErrorKind::Limit,
                _ => ErrorKind::Protocol,
            };
            Error::with_source(kind, e)
        })?;
        if matches!(
            event,
            h1::ClientEvent::Continue
                | h1::ClientEvent::Informational(_)
                | h1::ClientEvent::Response(_)
        ) {
            seen(());
        }
        let event = match event {
            h1::ClientEvent::NeedInput => return Ok(Step::NeedInput),
            h1::ClientEvent::Continue => ExchangeEvent::Interim(h1::status::CONTINUE),
            h1::ClientEvent::Informational(r) => ExchangeEvent::Interim(r.status()),
            h1::ClientEvent::Response(r) => {
                if let Some(mut proxy) = self.forward.take() {
                    let challenges: Vec<&[u8]> = r
                        .headers()
                        .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authenticate"))
                        .map(|(_, v)| v)
                        .collect();
                    proxy
                        .response(r.status(), &challenges)
                        .map_err(Error::connected)?;
                }

                self.bare = matches!(
                    r.framing(),
                    h1::BodyFraming::None | h1::BodyFraming::Length(0)
                );
                ExchangeEvent::Head {
                    status: r.status(),
                    headers: HeaderMap::try_from(r.headers()).map_err(header_error)?,
                    end: self.bare,
                }
            }
            h1::ClientEvent::Body(bytes) => ExchangeEvent::Data { bytes, end: false },
            h1::ClientEvent::ResponseEnd => ExchangeEvent::End,
            _ => return Err(Error::new(ErrorKind::Protocol)),
        };
        Ok(Step::Exchange((), event))
    }

    fn response_end(&mut self, excess: bool) -> Result<Option<Retirement>> {
        // A head reported as the end leaves the core one event short of it.
        if std::mem::take(&mut self.bare)
            && !matches!(self.conn.poll(), Ok(h1::ClientEvent::ResponseEnd))
        {
            return Err(Error::new(ErrorKind::Protocol));
        }
        // The core may take less than it is offered, so what it holds is not
        // always all that has arrived.
        if excess || !self.conn.remaining_input().is_empty() {
            return Err(Error::new(ErrorKind::Protocol));
        }
        Ok((!self.conn.is_reusable() || !self.output().is_empty())
            .then_some(Retirement::Http1NonPersistent))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_http1_accepts_eof_but_rejects_unsolicited_bytes() {
        let mut wire = H1Engine::new(&Settings::new(Config::default()).unwrap(), None);
        let now = Instant::now();
        assert_eq!(
            wire.feed(b"x", true, now).unwrap_err().kind(),
            ErrorKind::Protocol
        );
        assert_eq!(wire.feed(b"", true, now).unwrap(), 0);
    }
}
