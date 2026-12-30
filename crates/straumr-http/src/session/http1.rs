//! Single-exchange HTTP/1 adapter, including forward-proxy head handling.
use super::*;
use crate::{ForwardExchange, ForwardProxy, ForwardRequest, PreparedForward};
use straumr_http_core as h1;

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    sent: usize,
    protected: bool,
}

impl Drop for Output {
    fn drop(&mut self) {
        self.clear();
    }
}

// Body bytes can queue before the head has left. Keep a single contiguous
// queue for dispatch accounting, wiping the old storage on every growth.
impl h1::Output for Output {
    fn put(&mut self, bytes: &[u8]) {
        if self.protected && bytes.len() > self.bytes.capacity() - self.bytes.len() {
            let capacity = (self.bytes.len() + bytes.len()).max(self.bytes.capacity() * 2);
            let mut grown = Vec::with_capacity(capacity);
            grown.extend_from_slice(&self.bytes);
            straumr_base::wipe::slice(&mut self.bytes);
            self.bytes = grown;
        }
        self.bytes.extend_from_slice(bytes);
    }
}

impl Output {
    fn consume(&mut self, n: usize, head_left: usize) {
        if self.protected {
            straumr_base::wipe::slice(&mut self.bytes[self.sent..self.sent + n]);
            self.protected = head_left != 0;
        }
        self.sent += n;
        if self.sent == self.bytes.len() {
            self.clear();
        } else if !self.protected && self.sent >= self.bytes.len() - self.sent {
            self.bytes.drain(..self.sent);
            self.sent = 0;
        }
    }

    fn clear(&mut self) {
        if self.protected {
            straumr_base::wipe::slice(&mut self.bytes);
            self.protected = false;
        }
        self.bytes.clear();
        self.sent = 0;
    }
}

/// Where the connection leads.
enum Forward {
    /// To the origin, or through a tunnel to it.
    Direct,
    To(Through),
    /// It was to a proxy that forwards, which hears no more. Nothing else may begin here, as it
    /// would be sent as if to the origin.
    Over,
}
/// A proxy that forwards, and what it has for one request after the other.
struct Through {
    proxy: Box<dyn ForwardProxy>,
    /// For the request with this number, which is still in the queue. It can hold the turn with
    /// a password, so it does not stay without that request.
    next: Option<(JobId, Box<dyn ForwardRequest>)>,
    /// From when a request has its head, of which any part can have gone out, to when its final
    /// response has begun. The body of that can still be on the way.
    exchange: Option<Box<dyn ForwardExchange>>,
}

pub(super) struct H1Engine {
    conn: h1::ClientConn,
    out: Output,
    forward: Forward,
    /// Bytes of the request head that wait in `out`.
    head_left: usize,
    /// How much of that head was handed to the transport.
    head: Dispatch,
    /// The same when the last bytes were read, and when those were with which the
    /// response began that is not complete yet.
    read_at: Dispatch,
    began_at: Option<Dispatch>,
    /// A request has begun here, and one had before the last.
    reused: bool,
    /// The response before was an interim one, and ended.
    interim: bool,
    read_ahead: crate::ReadAheadBytes,
    /// A head was reported as the end, and the core still owes `ResponseEnd`.
    bare: bool,
}

impl H1Engine {
    pub(super) fn new(cfg: &Settings, forward: Option<Box<dyn ForwardProxy>>) -> Self {
        let mut conn = h1::ClientConn::with_limits(cfg.limits.http1());
        conn.set_report_informational(true);
        Self {
            conn,
            forward: forward.map_or(Forward::Direct, |proxy| {
                Forward::To(Through {
                    proxy,
                    next: None,
                    exchange: None,
                })
            }),
            out: Output::default(),
            head_left: 0,
            head: Dispatch::NotSent,
            read_at: Dispatch::NotSent,
            began_at: None,
            reused: false,
            interim: false,
            read_ahead: cfg.limits.h1_read_ahead,
            bare: false,
        }
    }
    fn exchange(&mut self) -> Option<&mut Box<dyn ForwardExchange>> {
        match &mut self.forward {
            Forward::To(through) => through.exchange.as_mut(),
            Forward::Direct | Forward::Over => None,
        }
    }
}

impl Through {
    /// The header of the request that was made ready, and the exchange that it begins.
    fn authorize(&mut self, job: JobId, method: &Method, target: &str) -> Result<PreparedForward> {
        let next = self.next.take();
        let Some((_, request)) =
            next.filter(|(number, _)| *number == job && self.exchange.is_none())
        else {
            return Err(Error::invariant());
        };
        request.authorize(method, target).map_err(Error::connected)
    }
}

fn unsolicited() -> Error {
    Error::with_source(ErrorKind::Protocol, h1::PeerError::UnexpectedData)
}

/// Why the core does not take a request.
fn not_begun(e: h1::UsageError) -> Error {
    use h1::{InvalidState as State, UsageError as Usage};
    let kind = match e {
        // The connection ended, or the peer spoke out of turn, before it.
        Usage::UnexpectedData | Usage::InvalidState(State::ConnectionGone | State::ReachedEof) => {
            ErrorKind::ConnectionClosed
        }
        Usage::InvalidState(_) | Usage::MissingHost => return Error::invariant_from(e),
        _ => ErrorKind::Invalid,
    };
    Error::with_source(kind, e)
}

/// The limits are those that `Config::derive` gives the core. What it does not
/// set is a default that no setting changes.
#[test]
fn fixed_framing_limits_retain_the_bound() {
    for (over, kind) in [
        (h1::OverLimit::CHUNK_DIGITS, LimitKind::ResponseLine),
        (h1::OverLimit::EMPTY_CODINGS, LimitKind::ResponseHeadBytes),
    ] {
        assert_eq!(over.max(), 16);
        assert_eq!(
            peer_kind(h1::PeerError::OverLimit(over)),
            ErrorKind::Limit(kind)
        );
    }
}

fn peer_kind(e: h1::PeerError) -> ErrorKind {
    use h1::LimitKind as Core;
    let Some(limit) = e.limit() else {
        return match e {
            h1::PeerError::UnexpectedEof => ErrorKind::Truncated,
            _ => ErrorKind::Protocol,
        };
    };
    ErrorKind::Limit(match limit {
        Core::Interim => LimitKind::InterimResponses,
        Core::HeadBytes
        | Core::EmptyCodings
        | Core::HeaderBytes
        | Core::TrailerBytes
        | Core::ChunkExtensionBytes
        | Core::InterimBytes => LimitKind::ResponseHeadBytes,
        Core::Headers | Core::TrailerFields => LimitKind::ResponseFields,
        Core::StartLine | Core::FieldLine | Core::ChunkLine | Core::ChunkDigits => {
            LimitKind::ResponseLine
        }
        // No body is too long for this core, and the others are of HTTP/2.
        _ => return ErrorKind::Protocol,
    })
}

impl Engine for H1Engine {
    type Key = ();
    type Upload = h1::BodyToken;
    const PROTOCOL: Protocol = Protocol::Http1;
    const RESET: Option<Retirement> = Some(Retirement::Http1Reset);

    fn limit(&self) -> usize {
        1
    }
    fn serial(&self) -> Option<()> {
        Some(())
    }
    fn input_credit(&self) -> Option<((), usize)> {
        Some(((), self.read_ahead.get()))
    }

    fn feed_eof(&mut self) -> Result<()> {
        self.conn.feed_eof();
        Ok(())
    }

    fn feed(&mut self, bytes: &[u8], idle: bool, _: Instant) -> Result<usize> {
        if idle {
            return Err(unsolicited());
        }
        // On a fresh connection this can be a notice, such as a 503 of a server
        // that is full. On another it is left over from before, or a notice that
        // the wait was too long, and no answer to a request that has not gone
        // out at all (RFC 9112 section 9.2).
        if self.reused && self.head == Dispatch::NotSent {
            return Err(Error::with_source(
                ErrorKind::ConnectionClosed,
                h1::PeerError::UnexpectedData,
            ));
        }
        self.read_at = self.head;
        self.began_at.get_or_insert(self.head);
        Ok(self.conn.feed(bytes))
    }

    fn receiving(&self) -> Option<()> {
        self.began_at.map(drop)
    }

    fn output(&self) -> &[u8] {
        &self.out.bytes[self.out.sent..]
    }

    fn let_go(&mut self) -> bool {
        // Bytes that the transport took of the head can still go out.
        let stays = self.exchange().is_some() && self.head != Dispatch::NotSent;
        if !stays && !matches!(self.forward, Forward::Direct) {
            self.forward = Forward::Over;
        }
        stays
    }

    fn before_write(&mut self) -> Result<()> {
        if self.head_left > 0
            && let Some(exchange) = self.exchange()
        {
            exchange.before_write().map_err(Error::connected)?;
        }

        Ok(())
    }

    fn consume(&mut self, n: usize, _: Instant) {
        if self.head_left > 0 && n > 0 {
            self.head = if n < self.head_left {
                Dispatch::MaybeSent
            } else {
                Dispatch::Sent
            };
        }
        self.head_left = self.head_left.saturating_sub(n);
        self.out.consume(n, self.head_left);
    }

    fn write_failed(&mut self) {
        if self.head_left > 0 {
            self.head = Dispatch::MaybeSent;
        }
    }

    fn reset(&mut self, (): ()) {
        self.stop_upload();
    }
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        next: &Queued,
        clock: &Arc<dyn Clock>,
    ) -> Poll<()> {
        if self.prepared().is_some_and(|number| number != next.number) {
            self.forget();
        }
        let Forward::To(through) = &mut self.forward else {
            return Poll::Ready(());
        };
        let (_, request) = through.next.get_or_insert_with(|| {
            let deadline = Cutoff::from_engine(Arc::clone(clock), next.connect_end);
            (next.number, through.proxy.request(&next.host, &deadline))
        });
        request.poll_ready(cx)
    }
    fn prepared(&self) -> Option<JobId> {
        match &self.forward {
            Forward::To(Through {
                next: Some((number, _)),
                ..
            }) => Some(*number),
            _ => None,
        }
    }
    fn forget(&mut self) {
        if let Forward::To(through) = &mut self.forward {
            discard(through.next.take());
        }
    }
    fn head_waits(&self) -> bool {
        self.head_left > 0
    }
    fn stop_upload(&mut self) {
        self.out.clear();
        self.head_left = 0;
    }

    fn committed(&mut self, reused: bool) {
        self.reused = reused;
    }

    fn begin_prepared(&mut self, job: JobId, r: &Prepared) -> Result<((), Option<h1::BodyToken>)> {
        let host = &r.host;
        let forward = !matches!(self.forward, Forward::Direct);
        let target = if forward {
            host.url().as_str()
        } else {
            host.target().as_str()
        };
        // Whatever fails from here on lets go of what the proxy had for this request, and the
        // connection is there for the next.
        let prepared = match &mut self.forward {
            Forward::Direct => None,
            Forward::To(through) => Some(through.authorize(job, &r.method, target)?),
            Forward::Over => return Err(Error::invariant()),
        };
        // The builder checks each field and keeps the lines, which are then
        // copied to the output. Repeated in place on an x86-64 desktop, the
        // build took about 0.4 us with 8 fields and 1 us with 32, in loopback
        // requests of 15 and 17 us. Part of that is checks any writer needs.
        // Saving the rest takes a second, borrowed input to the core's writer
        // that can undo a partly written head; it was not judged worth that.
        let mut head = h1::Request::new(r.method.clone(), target)
            .generated_header("host", host.authority().as_str());
        for (k, v) in &r.headers {
            head = head.header(k.as_str(), v);
        }
        if let Some(plan) = r.upload {
            // HTTP/1 can omit framing for an empty request body.
            head = match plan.length {
                Some(n) => head.content_length(n),
                None => head.chunked(),
            };
            if plan.expect == ContinueState::Waiting {
                head = head.expect_continue();
            }
        }
        let token = match prepared.as_ref().and_then(|p| p.header.as_ref()) {
            Some(value) => {
                self.out.protected = true;
                self.conn.send_request_with_proxy_authorization(
                    &head,
                    value.as_bytes(),
                    &mut self.out.bytes,
                )
            }
            None => self.conn.send_request(&head, &mut self.out.bytes),
        }
        .map_err(not_begun)?;
        if let (Forward::To(through), Some(prepared)) = (&mut self.forward, prepared) {
            through.exchange = Some(prepared.exchange);
        }

        self.head_left = self.output().len();
        self.head = Dispatch::NotSent;
        self.began_at = None;
        Ok(((), token))
    }

    fn send(&mut self, token: h1::BodyToken, bytes: &[u8], last: bool) -> Result<usize> {
        // The reader is held to the length, and the upload ends with an answer
        // that did not wait for it.
        let upload = |e| Error::invariant_from(e);
        if !bytes.is_empty() {
            self.conn
                .send_body(token, bytes, &mut self.out)
                .map_err(upload)?;
        }
        if last {
            self.conn.end_body(token, &mut self.out).map_err(upload)?;
        }
        Ok(bytes.len())
    }

    fn poll<'a>(
        &'a mut self,
        idle: bool,
        _: Instant,
        seen: &mut dyn FnMut(()),
    ) -> Result<Step<'a, ()>> {
        if idle {
            return Ok(Step::NeedInput);
        }
        if std::mem::take(&mut self.interim) {
            // Everything is polled for after each read, so what is left behind
            // the interim response came with the read that completed it.
            let more = !self.conn.remaining_input().is_empty();
            self.began_at = more.then_some(self.read_at);
        }
        let event = self.conn.poll().map_err(|e| {
            // Which rule was broken does not tell whether a head was understood
            // before that. Whatever came, the peer has spoken.
            if e != h1::PeerError::UnexpectedEof {
                seen(());
            }
            Error::with_source(peer_kind(e), e)
        })?;
        let event = match event {
            h1::ClientEvent::NeedInput => return Ok(Step::NeedInput),
            h1::ClientEvent::Continue => {
                seen(());
                self.interim = true;
                ExchangeEvent::Interim(h1::status::CONTINUE)
            }
            h1::ClientEvent::Informational(r) => {
                seen(());
                self.interim = true;
                ExchangeEvent::Interim(r.status())
            }
            h1::ClientEvent::Response(r) => {
                seen(());
                if let Forward::To(through) = &mut self.forward
                    && let Some(exchange) = through.exchange.take()
                {
                    let challenges: Vec<&[u8]> = r
                        .headers()
                        .filter(|(k, _)| {
                            k.eq_ignore_ascii_case(straumr_http_core::fields::PROXY_AUTHENTICATE)
                        })
                        .map(|(_, v)| v)
                        .collect();
                    let asked = match (self.began_at, self.head) {
                        (Some(Dispatch::Sent), _) => Dispatch::Sent,
                        (_, Dispatch::NotSent) => Dispatch::NotSent,
                        _ => Dispatch::MaybeSent,
                    };
                    exchange
                        .response(r.status(), &challenges, asked)
                        .map_err(Error::connected)?;
                }

                self.bare = r.framing().ends_at_head();
                ExchangeEvent::Head {
                    status: r.status(),
                    headers: HeaderMap::try_from(r.headers()).map_err(header_error)?,
                    end: self.bare,
                }
            }
            h1::ClientEvent::Body(bytes) => ExchangeEvent::Data { bytes, end: false },
            h1::ClientEvent::ResponseEnd => ExchangeEvent::End,
            _ => return Err(Error::invariant()),
        };
        Ok(Step::Exchange((), event))
    }

    fn response_end(&mut self, excess: bool) -> Result<Option<Retirement>> {
        // A head reported as the end leaves the core one event short of it.
        if std::mem::take(&mut self.bare)
            && !matches!(
                self.conn
                    .poll()
                    .map_err(|e| Error::with_source(peer_kind(e), e))?,
                h1::ClientEvent::ResponseEnd
            )
        {
            return Err(Error::invariant());
        }
        // The core may take less than it is offered, so what it holds is not
        // always all that has arrived.
        if excess || !self.conn.remaining_input().is_empty() {
            return Err(unsolicited());
        }
        if !self.conn.is_reusable() || !self.output().is_empty() {
            return Ok(Some(Retirement::Http1NonPersistent));
        }
        // ResponseEnd leaves the completed response available until the next
        // poll. We never pipeline, so that poll must put the core at idle.
        if !matches!(self.conn.poll(), Ok(h1::ClientEvent::Idle)) {
            return Err(Error::invariant());
        }
        self.conn.shrink_idle();
        Ok(None)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{forwards, forwards_one};

    /// With what the proxy has to make ready first.
    fn begin(wire: &mut H1Engine, request: &Request, host: &OriginHost) -> Result<()> {
        let next = Queued {
            number: JobId::FIRST,
            host: host.clone(),
            connect_end: Deadline::NEVER,
            end: Deadline::NEVER,
        };
        let clock = straumr_time::SystemClock::shared();
        let ready = wire.poll_ready(&mut Context::from_waker(Waker::noop()), &next, clock);
        assert!(ready.is_ready());
        wire.begin(request, host).map(|_| ())
    }

    #[test]
    fn what_send_refuses_is_never_the_readers_fault() {
        let mut wire = H1Engine::new(&Settings::new(Config::default()).unwrap(), None);
        let mut request = Request::new(Method::POST, "http://example.com/")
            .unwrap()
            .body(Body::bytes("abc"));
        request.expect_continue = true;
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let token = wire.begin(&request, &host).unwrap().1.unwrap();
        let refused = |wire: &mut H1Engine, bytes| {
            let error = wire.send(token, bytes, true).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Invariant));
            let source = std::error::Error::source(&error).unwrap();
            *source.downcast_ref::<h1::UsageError>().unwrap()
        };
        let long = refused(&mut wire, b"abcd");
        assert_eq!(
            long,
            h1::UsageError::BodyOverrun {
                remaining: 3,
                attempted: 4
            }
        );
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
        let now = Instant::now();
        wire.feed(answer, false, now).unwrap();
        wire.poll(false, now, &mut |()| {}).unwrap();
        let declined = h1::UsageError::InvalidState(h1::InvalidState::UploadRefused);
        assert_eq!(refused(&mut wire, b"abc"), declined);
    }

    /// What a response can be an answer to is decided when it begins, however it is
    /// cut into reads and whatever comes before it.
    #[test]
    fn a_proxys_answer_is_held_against_the_head_that_was_out_when_it_began() {
        type Asked = Arc<std::sync::OnceLock<Dispatch>>;
        struct Hook(Asked);
        impl ForwardRequest for Hook {
            fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
                Ok(PreparedForward {
                    header: None,
                    exchange: self,
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(
                self: Box<Self>,
                _: h1::Status,
                _: &[&[u8]],
                asked: Dispatch,
            ) -> Result<()> {
                self.0.get_or_init(|| asked);
                Ok(())
            }
        }
        enum Do {
            Read(&'static str),
            Part,
            Rest,
            Fail,
        }
        use Do::*;
        const FINAL: &str = "HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n";
        const HINTS: &str = "HTTP/1.1 103 Early\r\n\r\n";
        const BOTH: &str = "\r\nHTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n";
        for (steps, expected) in [
            (&[Read(FINAL)][..], Dispatch::NotSent),
            (&[Part, Read(FINAL)], Dispatch::MaybeSent),
            (&[Fail, Read(FINAL)], Dispatch::MaybeSent),
            (&[Part, Rest, Read(FINAL)], Dispatch::Sent),
            (&[Rest, Fail, Read(FINAL)], Dispatch::Sent),
            // The status was chosen before the rest had come.
            (
                &[Part, Read("HTTP/1.1 407"), Rest, Read(&FINAL[12..])],
                Dispatch::MaybeSent,
            ),
            // Only the interim response was.
            (
                &[Part, Read("HTTP/1.1 103 Early\r\n"), Rest, Read(BOTH)],
                Dispatch::Sent,
            ),
            (&[Part, Read(HINTS), Rest, Read(FINAL)], Dispatch::Sent),
            (
                &[
                    Part,
                    Read("HTTP/1.1 103 Early\r\n\r\nHTTP/1.1"),
                    Rest,
                    Read(&FINAL[8..]),
                ],
                Dispatch::MaybeSent,
            ),
        ] {
            let asked = Asked::default();
            let hook = forwards_one(Box::new(Hook(Arc::clone(&asked))));
            let settings = Settings::new(Config::default()).unwrap();
            let mut wire = H1Engine::new(&settings, Some(hook));
            let request = Request::get("http://example.com/").unwrap();
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            begin(&mut wire, &request, &host).unwrap();
            let now = Instant::now();
            for step in steps {
                match step {
                    Part => wire.consume(3, now),
                    Rest => wire.consume(wire.output().len(), now),
                    Fail => wire.write_failed(),
                    Read(bytes) => {
                        assert_eq!(
                            wire.feed(bytes.as_bytes(), false, now).unwrap(),
                            bytes.len()
                        );
                        while asked.get().is_none()
                            && !matches!(
                                wire.poll(false, now, &mut |()| {}).unwrap(),
                                Step::NeedInput
                            )
                        {}
                    }
                }
            }
            assert_eq!(asked.get(), Some(&expected));
        }
    }

    /// No request goes out that the proxy has not seen, whatever became of the one before. And
    /// what the login holds is let go of with its request.
    #[test]
    fn a_forward_proxy_is_asked_for_each_request() {
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum End {
            NoCredentials,
            NoHead,
            Waits,
            Answered,
        }
        struct Hook {
            end: End,
            _held: Arc<()>,
        }
        impl ForwardRequest for Hook {
            fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
                if self.end == End::NoCredentials {
                    return Err(Error::new(ErrorKind::Local(LocalKind::Random)));
                }
                Ok(PreparedForward {
                    header: Some(HeaderValue::from_static("Basic dTpw")),
                    exchange: self,
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(self: Box<Self>, _: h1::Status, _: &[&[u8]], _: Dispatch) -> Result<()> {
                Ok(())
            }
        }
        let now = Instant::now();
        let invariant = ErrorKind::Local(LocalKind::Invariant);
        for (end, method, failure) in [
            (
                End::NoCredentials,
                Method::GET,
                Some(ErrorKind::Local(LocalKind::Random)),
            ),
            // The core lets no credentials into a TRACE, which echoes them.
            (End::NoHead, Method::TRACE, Some(ErrorKind::Invalid)),
            (End::Waits, Method::GET, None),
            (End::Answered, Method::GET, None),
        ] {
            let held = Arc::new(());
            let (made, mut first) = (Arc::downgrade(&held), Some(end));
            let hook = forwards(move || {
                Box::new(Hook {
                    end: first.take().unwrap_or(End::Waits),
                    _held: made.upgrade().unwrap(),
                })
            });
            let settings = Settings::new(Config::default()).unwrap();
            let mut wire = H1Engine::new(&settings, Some(hook));
            let mut request = Request::get("http://example.com/").unwrap();
            request.method = method;
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            let begun = begin(&mut wire, &request, &host).err();
            assert_eq!(begun.as_ref().map(Error::kind), failure, "{end:?}");
            if end == End::NoHead {
                let error = begun.unwrap();
                let source = std::error::Error::source(&error).unwrap();
                let source = source.downcast_ref::<h1::UsageError>();
                assert_eq!(
                    source,
                    Some(&h1::UsageError::TraceCredential.at(h1::FieldSection::Generated, 1))
                );
            }
            assert_eq!(wire.output().is_empty(), failure.is_some(), "{end:?}");
            if end == End::Answered {
                wire.consume(wire.output().len(), now);
                let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
                assert_eq!(wire.feed(answer, false, now).unwrap(), answer.len());
                assert!(matches!(
                    wire.poll(false, now, &mut |()| {}).unwrap(),
                    Step::Exchange((), ExchangeEvent::Head { end: true, .. })
                ));
                assert!(wire.response_end(false).unwrap().is_none());
            }
            let holders = 1 + usize::from(end == End::Waits);
            assert_eq!(Arc::strong_count(&held), holders, "{end:?}");

            let queued = wire.output().to_vec();
            request.method = Method::GET;
            let again = wire.begin(&request, &host).err().unwrap();
            assert_eq!(again.kind(), invariant, "{end:?}");
            // The core may refuse it as well, and would be the source then. Here
            // the source is the place where this crate refused it itself.
            let source = std::error::Error::source(&again).unwrap();
            assert!(!source.is::<h1::UsageError>(), "{end:?}");
            assert!(
                source.to_string().starts_with("invariant failed at "),
                "{end:?}: {source}"
            );
            assert_eq!(wire.output(), queued, "{end:?}");
            // The refusal took nothing from the request under way.
            assert_eq!(Arc::strong_count(&held), holders, "{end:?}");
            assert_eq!(wire.exchange().is_some(), end == End::Waits);

            // Asked for, it goes out, unless the one before is still under way.
            let next = begin(&mut wire, &request, &host).err();
            let refused = (end == End::Waits).then_some(invariant);
            assert_eq!(next.map(|e| e.kind()), refused, "{end:?}");
            assert!(wire.output().starts_with(b"GET http://example.com/ "));
            assert_eq!(Arc::strong_count(&held), 2, "{end:?}");
        }
    }

    /// It would be given to its caller as the answer, and be somebody else's.
    /// From the first byte on nobody can tell the two apart.
    #[test]
    fn nothing_answers_an_unsent_request_on_a_reused_connection() {
        const ANSWER: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        let now = Instant::now();
        let request = Request::get("http://example.com/").unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        for sent in [0, 1] {
            let mut wire = H1Engine::new(&Settings::new(Config::default()).unwrap(), None);
            wire.begin(&request, &host).unwrap();
            wire.consume(wire.output().len(), now);
            assert_eq!(wire.feed(ANSWER, false, now).unwrap(), ANSWER.len());
            assert!(matches!(
                wire.poll(false, now, &mut |()| {}).unwrap(),
                Step::Exchange((), ExchangeEvent::Head { end: true, .. })
            ));
            assert!(wire.response_end(false).unwrap().is_none());

            wire.begin(&request, &host).unwrap();
            wire.committed(true);
            wire.consume(sent, now);
            let fed = wire.feed(ANSWER, false, now);
            if sent == 0 {
                assert_eq!(fed.unwrap_err().kind(), ErrorKind::ConnectionClosed);
            } else {
                assert_eq!(fed.unwrap(), ANSWER.len());
            }
        }
    }

    #[test]
    fn reusable_responses_release_the_input_storage() {
        let now = Instant::now();
        let request = Request::get("http://example.com/").unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        for size in [0, 8192] {
            let mut wire = H1Engine::new(&Settings::new(Config::default()).unwrap(), None);
            wire.begin(&request, &host).unwrap();
            wire.consume(wire.output().len(), now);
            let mut answer =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n").into_bytes();
            answer.resize(answer.len() + size, b'x');
            assert_eq!(wire.feed(&answer, false, now).unwrap(), answer.len());
            assert!(matches!(
                wire.poll(false, now, &mut |()| {}).unwrap(),
                Step::Exchange((), ExchangeEvent::Head { end, .. }) if end == (size == 0)
            ));
            if size != 0 {
                assert!(matches!(
                    wire.poll(false, now, &mut |()| {}).unwrap(),
                    Step::Exchange((), ExchangeEvent::Data { bytes, .. }) if bytes.len() == size
                ));
                assert!(matches!(
                    wire.poll(false, now, &mut |()| {}).unwrap(),
                    Step::Exchange((), ExchangeEvent::End)
                ));
            }
            assert!(wire.response_end(false).unwrap().is_none());
            assert_eq!(wire.conn.into_buffer().capacity(), 0);
        }
    }

    #[test]
    fn idle_http1_rejects_unsolicited_bytes() {
        let mut wire = H1Engine::new(&Settings::new(Config::default()).unwrap(), None);
        let now = Instant::now();
        assert_eq!(
            wire.feed(b"x", true, now).unwrap_err().kind(),
            ErrorKind::Protocol
        );
    }
}
