//! Single-exchange HTTP/1 adapter, including forward-proxy head handling.
use super::*;
use crate::{
    BeforeWrite, ForwardExchange, ForwardProxy, ForwardRequest, PreparedForward, UnsentHead,
};
use straumr_base::time::Reading;
use straumr_http_core::h1;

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
impl straumr_http_core::Output for Output {
    fn remaining_capacity(&self) -> usize {
        isize::MAX as usize - self.bytes.len()
    }
    fn reserve(&mut self, additional: usize) {
        if self.protected && additional > self.bytes.capacity() - self.bytes.len() {
            let capacity = (self.bytes.len() + additional).max(
                self.bytes
                    .capacity()
                    .saturating_mul(2)
                    .min(isize::MAX as usize),
            );
            let mut grown = Vec::with_capacity(capacity);
            grown.extend_from_slice(&self.bytes);
            straumr_base::wipe::slice(&mut self.bytes);
            self.bytes = grown;
        } else {
            self.bytes.reserve(additional);
        }
    }
    fn put(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.bytes.extend_from_slice(bytes);
    }
}

impl Output {
    /// The head of `request`, and the token for its body if that follows.
    fn begin(
        &mut self,
        conn: &mut h1::ClientConn,
        request: &Prepared,
        forward: bool,
        login: Option<&HeaderValue>,
    ) -> Result<Option<h1::BodyToken>> {
        let fields: Vec<_> = request
            .headers
            .iter()
            .map(straumr_http_core::HeaderField::from)
            .collect();
        let host = &request.host;
        let method = request.method.clone();
        let mut head = if forward {
            let head =
                h1::Request::absolute(method, host.scheme(), host.authority(), host.target());
            // Proxy authentication signed the sanitized URL of this same hop.
            debug_assert_eq!(head.target(), host.url().as_str());
            head
        } else {
            h1::Request::origin(method, host.authority(), host.target())
        };
        if let Some(plan) = request.upload {
            // HTTP/1 can omit framing for an empty request body.
            head = match plan.length {
                Some(n) => head.content_length(n),
                None => head.chunked(),
            };
            if plan.expect == ContinueState::Waiting {
                head = head.expect_continue();
            }
        }
        let login = login.map(|v| {
            straumr_http_core::HeaderField::sensitive(
                straumr_http_core::fields::PROXY_AUTHORIZATION.as_bytes(),
                v.as_bytes(),
            )
        });
        // Before the login is written.
        self.protected = login.is_some();
        conn.send_request(head.with_fields(&fields, login.as_slice()), self)
            .map_err(not_begun)
    }

    fn consume(&mut self, n: usize, head_waits: bool) {
        let taken = &mut self.bytes[self.sent..][..n];
        if self.protected {
            straumr_base::wipe::slice(taken);
            self.protected = head_waits;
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
    proxy: straumr_base::panics::Contained<Box<dyn ForwardProxy>>,
    /// For the request with this number, which is still in the queue. It can hold the turn with
    /// a password, so it does not stay without that request.
    next: Option<(
        JobId,
        straumr_base::panics::Contained<Box<dyn ForwardRequest>>,
    )>,
    /// From when a request has its head, of which any part can have gone out, to when its final
    /// response has begun. The body of that can still be on the way.
    exchange: Option<straumr_base::panics::Contained<Box<dyn ForwardExchange>>>,
}

pub(super) struct H1Engine {
    conn: h1::ClientConn,
    out: Output,
    forward: Forward,
    /// How much of that head was handed to the transport.
    pub(super) head: Dispatch,
    /// The same when the last bytes were read, and when those were with which the
    /// response began that is not complete yet.
    read_at: Dispatch,
    began_at: Option<Dispatch>,
    /// The reservation came from inventory or another caller's dial.
    reused: bool,
    /// The response before was an interim one, and ended.
    interim: bool,
}

impl H1Engine {
    pub(super) fn new(
        cfg: &SessionConfig,
        forward: Option<straumr_base::panics::Contained<Box<dyn ForwardProxy>>>,
    ) -> Self {
        let mut conn = h1::ClientConn::with_limits(cfg.h1);
        conn.set_informational(straumr_http_core::h1::Informational::Report);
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

            head: Dispatch::NotSent,
            read_at: Dispatch::NotSent,
            began_at: None,
            reused: false,
            interim: false,
        }
    }
    fn exchange(&mut self) -> Option<&mut Box<dyn ForwardExchange>> {
        match &mut self.forward {
            Forward::To(through) => through.exchange.as_deref_mut(),
            Forward::Direct | Forward::Over => None,
        }
    }
}

impl Through {
    /// The header of the request that was made ready, and the exchange that it begins.
    fn authorize(&mut self, job: JobId, method: &Method, target: &str) -> Result<PreparedForward> {
        let next = self.next.take();
        let Some((_, mut request)) =
            next.filter(|(number, _)| *number == job && self.exchange.is_none())
        else {
            return Err(Error::invariant());
        };
        request.authorize(method, target).map_err(Error::forwarded)
    }
}

fn unsolicited() -> Error {
    Error::wire(WireFailure::Http1(
        straumr_http_core::HttpRule::UnexpectedData,
    ))
}

/// Why the core does not take a request.
fn not_begun(e: straumr_http_core::UsageError) -> Error {
    use straumr_http_core::{InvalidState as State, UsageError as Usage};
    match e {
        Usage::InvalidState(State::ConnectionGone | State::ReachedEof) => {}
        Usage::InvalidState(_) | Usage::MissingHost => return Error::invariant_from(e),
        _ => {}
    }
    Error::wire(WireFailure::Request1(e))
}

impl H1Engine {
    pub(super) fn let_go(&mut self) -> bool {
        // Bytes that the transport took of the head can still go out.
        let stays = self.exchange().is_some() && self.head != Dispatch::NotSent;
        if !stays && !matches!(self.forward, Forward::Direct) {
            self.forward = Forward::Over;
        }
        stays
    }

    /// Asks the proxy that forwards about the next write, which can call for another login as
    /// long as nothing of the head is out.
    pub(super) fn before_write(&mut self, request: &Prepared, span: &mut WriteSpan) -> Result<()> {
        let sent = self.head;
        let queued = self.output().len();
        let Some(exchange) = self.exchange() else {
            return Ok(());
        };
        match sent {
            Dispatch::Sent => return Ok(()),
            Dispatch::MaybeSent => return exchange.before_write().map_err(Error::forwarded),
            Dispatch::NotSent => {}
        }
        // Before the proxy goes by another login: from then on the old head is of no use.
        let old = span.unsent_head(queued).ok_or_else(Error::invariant)?;
        let uri = request.host.url().as_str();
        let head = UnsentHead {
            method: &request.method,
            uri,
        };
        let login = match exchange
            .before_first_write(head)
            .map_err(Error::forwarded)?
        {
            BeforeWrite::Go => return Ok(()),
            BeforeWrite::Replace(login) => login,
        };
        // Only the bytes of the head are other ones. What the core keeps of the request does
        // not depend on the login. So it goes on with the body, of which a part can be encoded
        // behind the head already, and with an answer that began too early. The head comes from
        // a core of its own, whose token for the body is of no use.
        let mut out = Output::default();
        let mut scratch = h1::ClientConn::with_limits(*self.conn.limits());
        out.begin(&mut scratch, request, true, Some(&login))?;
        let new = out.bytes.len();
        let body = &self.output()[old..];
        if body.len() > straumr_http_core::Output::remaining_capacity(&out) {
            return Err(not_begun(straumr_http_core::UsageError::OutputTooLarge));
        }
        straumr_http_core::Output::put(&mut out, body);
        span.replace_head(new, out.bytes.len());
        // The old one wipes itself.
        self.out = out;
        Ok(())
    }

    pub(super) fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        next: &Queued,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Poll<()> {
        if self.prepared().is_some_and(|number| number != next.number) {
            self.forget();
        }
        let Forward::To(through) = &mut self.forward else {
            return Poll::Ready(());
        };
        let (_, request) = through.next.get_or_insert_with(|| {
            let deadline = Cutoff::from_engine(clock.clone(), next.connect_end);
            (
                next.number,
                straumr_base::panics::Contained::new(through.proxy.request(&next.host, &deadline)),
            )
        });
        request.poll_ready(cx)
    }
    pub(super) fn prepared(&self) -> Option<JobId> {
        match &self.forward {
            Forward::To(Through {
                next: Some((number, _)),
                ..
            }) => Some(*number),
            _ => None,
        }
    }
    pub(super) fn forget(&mut self) {
        if let Forward::To(through) = &mut self.forward {
            discard(through.next.take());
        }
    }
    pub(super) fn stop_upload(&mut self) {
        self.out.clear();
    }

    pub(super) fn committed(&mut self, reused: bool) {
        self.reused = reused;
    }

    pub(super) fn response_end(
        &mut self,
        at_head: bool,
        excess: bool,
    ) -> Result<Option<Retirement>> {
        // A body event borrows the connection for the caller of poll. Consume
        // a head-only response here, after that borrow, before checking reuse.
        if at_head && !self.conn.finish_empty_response() {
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
impl Engine for H1Engine {
    type Key = ();
    type Upload = h1::BodyToken;
    const PROTOCOL: HttpProtocol = HttpProtocol::Http1;
    const RESET: Option<Retirement> = Some(Retirement::Http1Reset);

    fn limit(&self) -> usize {
        1
    }
    fn serial(&mut self) -> Option<((), &mut H1Engine)> {
        Some(((), self))
    }
    fn feed_eof(&mut self) -> Result<()> {
        self.conn.feed_eof();
        Ok(())
    }

    fn feed(&mut self, bytes: &[u8], idle: bool, _: Reading) -> Result<usize> {
        if idle {
            return Err(unsolicited());
        }
        // On a fresh connection this can be a notice, such as a 503 of a server
        // that is full. On another it is left over from before, or a notice that
        // the wait was too long, and no answer to a request that has not gone
        // out at all (RFC 9112 section 9.2).
        if self.reused && self.head == Dispatch::NotSent {
            return Err(Error::wire(WireFailure::BeforeRequest));
        }
        self.read_at = self.head;
        self.began_at.get_or_insert(self.head);
        Ok(self.conn.feed(bytes))
    }

    fn receiving(&self) -> Option<()> {
        self.began_at.map(drop)
    }

    fn transmission(&self, _: Self::Key, body: bool) -> Transmission {
        let head = self.output().len();
        Transmission::Serial {
            head,
            tail: head,
            started: false,
            last: !body,
        }
    }
    fn output(&self) -> &[u8] {
        &self.out.bytes[self.out.sent..]
    }

    fn consume(&mut self, n: usize, _: Reading) {
        self.out.consume(n, self.head != Dispatch::Sent);
    }
    fn reset(&mut self, (): ()) {
        self.stop_upload();
    }
    fn begin_prepared(&mut self, job: JobId, r: &Prepared) -> Result<((), Option<h1::BodyToken>)> {
        let host = &r.host;
        let forward = !matches!(self.forward, Forward::Direct);
        // Whatever fails from here on lets go of what the proxy had for this request, and the
        // connection is there for the next.
        let prepared = match &mut self.forward {
            Forward::Direct => None,
            Forward::To(through) => Some(through.authorize(job, &r.method, host.url().as_str())?),
            Forward::Over => return Err(Error::invariant()),
        };
        let login = prepared.as_ref().and_then(|p| p.header.as_ref());
        let token = self.out.begin(&mut self.conn, r, forward, login)?;
        if let (Forward::To(through), Some(prepared)) = (&mut self.forward, prepared) {
            through.exchange = Some(prepared.exchange);
        }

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
        _: Reading,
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
            if e != straumr_http_core::HttpRule::UnexpectedEof {
                seen(());
            }
            Error::wire(WireFailure::Http1(e))
        })?;
        let event = match event {
            h1::ClientEvent::NeedInput => return Ok(Step::NeedInput),
            h1::ClientEvent::Continue => {
                seen(());
                self.interim = true;
                ExchangeEvent::Interim(straumr_http_core::status::CONTINUE)
            }
            h1::ClientEvent::Informational(r) => {
                seen(());
                self.interim = true;
                ExchangeEvent::Interim(r.status())
            }
            h1::ClientEvent::Response(r) => {
                seen(());
                if let Forward::To(through) = &mut self.forward
                    && let Some(mut exchange) = through.exchange.take()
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
                        .map_err(Error::forwarded)?;
                }

                let status = r.status();
                let headers = HeaderMap::try_from(r.headers()).map_err(header_error)?;
                ExchangeEvent::Head {
                    status,
                    headers,
                    drain: match (r.persistence(), r.framing()) {
                        (h1::Persistence::KeepAlive, h1::BodyFraming::Length(n)) => Some(n),
                        _ => None,
                    },
                    end: r.framing() == h1::BodyFraming::None
                        && !matches!(r.persistence(), h1::Persistence::HandOff(_)),
                }
            }
            h1::ClientEvent::Body(bytes) => ExchangeEvent::Data { bytes, end: false },
            h1::ClientEvent::ResponseEnd => ExchangeEvent::End,
            h1::ClientEvent::Idle
            | h1::ClientEvent::Upgraded
            | h1::ClientEvent::Closed
            | h1::ClientEvent::Trailers(_) => return Err(Error::invariant()),
        };
        Ok(Step::Exchange((), event))
    }
}
#[cfg(test)]
mod tests {
    /// The limits are those that `Config::derive` gives the core. What it does not
    /// set is a default that no setting changes.
    #[test]
    fn fixed_framing_limits_retain_the_bound() {
        for (over, kind) in [
            (
                straumr_http_core::OverLimit::CHUNK_DIGITS,
                LimitKind::ResponseLine,
            ),
            (
                straumr_http_core::OverLimit::EMPTY_CODINGS,
                LimitKind::ResponseHeadBytes,
            ),
        ] {
            assert_eq!(over.max(), 16);
            assert_eq!(
                Error::wire(WireFailure::Http1(straumr_http_core::HttpRule::OverLimit(
                    over
                )))
                .kind(),
                ErrorKind::Limit(kind)
            );
        }
    }
    use super::*;
    use crate::testing::{forwards, forwards_one};

    #[test]
    fn both_proxy_logins_write_the_authorized_target() {
        let request = Request::get("https://[::1]:444//path?q=%23#fragment")
            .build()
            .unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let prepared = Prepared::for_engine(&request, &host);
        for (forward, login) in [
            (false, None),
            (true, None),
            (true, Some(HeaderValue::from_static("Basic YTpi"))),
        ] {
            let mut out = Output::default();
            let _token = out
                .begin(
                    &mut h1::ClientConn::new(),
                    &prepared,
                    forward,
                    login.as_ref(),
                )
                .unwrap();
            let target = if forward {
                host.url().as_str()
            } else {
                host.target().as_str()
            };
            assert!(
                out.bytes.starts_with(
                    format!("GET {target} HTTP/1.1\r\nhost: [::1]:444\r\n").as_bytes()
                )
            );
            assert!(target.ends_with("//path?q=%23"));
        }
    }

    /// With what the proxy has to make ready first.
    fn begin(wire: &mut H1Engine, request: &Request, host: &OriginHost) -> Result<()> {
        let next = Queued {
            number: JobId::FIRST,
            host: host.clone(),
            connect_end: Deadline::Never,
            end: Deadline::Never,
        };
        let clock = straumr_host::SystemClock::shared();
        let ready = wire.poll_ready(&mut Context::from_waker(Waker::noop()), &next, clock);
        assert!(ready.is_ready());
        wire.begin(request, host).map(|_| ())
    }

    #[test]
    fn what_send_refuses_is_never_the_readers_fault() {
        let mut wire = H1Engine::new(&SessionConfig::from(&Config::default()), None);
        let request = Request::builder(Method::POST, "http://example.com/")
            .body(Body::bytes("abc"))
            .expect_continue()
            .build()
            .unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let token = wire.begin(&request, &host).unwrap().1.unwrap();
        let refused = |wire: &mut H1Engine, bytes| {
            let error = wire.send(token, bytes, true).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Invariant));
            let source = std::error::Error::source(&error).unwrap();
            *source
                .downcast_ref::<straumr_http_core::UsageError>()
                .unwrap()
        };
        let long = refused(&mut wire, b"abcd");
        assert_eq!(
            long,
            straumr_http_core::UsageError::BodyOverrun {
                remaining: 3,
                attempted: 4
            }
        );
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
        let now = Reading::system();
        wire.feed(answer, false, now).unwrap();
        wire.poll(false, now, &mut |()| {}).unwrap();
        let declined = straumr_http_core::UsageError::InvalidState(
            straumr_http_core::InvalidState::UploadRefused,
        );
        assert_eq!(refused(&mut wire, b"abc"), declined);
    }

    /// What a response can be an answer to is decided when it begins, however it is
    /// cut into reads and whatever comes before it.
    #[test]
    fn a_proxys_answer_is_held_against_the_head_that_was_out_when_it_began() {
        type Asked = Arc<std::sync::OnceLock<Dispatch>>;
        #[derive(Clone)]
        struct Hook(Asked);
        impl ForwardRequest for Hook {
            fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
                Ok(PreparedForward {
                    header: None,
                    exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_first_write(
                &mut self,
                _: straumr_dial::UnsentHead<'_>,
            ) -> ConnectResult<straumr_dial::BeforeWrite> {
                self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
            }
            fn before_write(&mut self) -> ConnectResult<()> {
                Ok(())
            }
            fn response(
                &mut self,
                _: straumr_http_core::Status,
                _: &[&[u8]],
                asked: Dispatch,
            ) -> ConnectResult<()> {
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
            let settings = SessionConfig::from(&Config::default());
            let mut wire =
                H1Engine::new(&settings, Some(straumr_base::panics::Contained::new(hook)));
            let request = Request::get("http://example.com/").build().unwrap();
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            begin(&mut wire, &request, &host).unwrap();
            let now = Reading::system();
            let mut span = WriteSpan::new(
                wire.transmission((), true),
                true,
                Arc::new(Progress::new(connection())),
            );
            for step in steps {
                match step {
                    Part | Rest => {
                        let n = if matches!(step, Part) {
                            3
                        } else {
                            wire.output().len()
                        };
                        span.advance(n);
                        wire.head = span.head(false);
                        wire.consume(n, now);
                    }
                    Fail => wire.head = span.head(true),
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
        #[derive(Clone)]
        struct Hook {
            end: End,
            _held: Arc<()>,
        }
        impl ForwardRequest for Hook {
            fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
                if self.end == End::NoCredentials {
                    return Err(ConnectError::new(ConnectReason::Random));
                }
                Ok(PreparedForward {
                    header: Some(HeaderValue::from_static("Basic dTpw")),
                    exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
                })
            }
        }
        impl ForwardExchange for Hook {
            fn before_first_write(
                &mut self,
                _: straumr_dial::UnsentHead<'_>,
            ) -> ConnectResult<straumr_dial::BeforeWrite> {
                self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
            }
            fn before_write(&mut self) -> ConnectResult<()> {
                Ok(())
            }
            fn response(
                &mut self,
                _: straumr_http_core::Status,
                _: &[&[u8]],
                _: Dispatch,
            ) -> ConnectResult<()> {
                Ok(())
            }
        }
        let now = Reading::system();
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
            let settings = SessionConfig::from(&Config::default());
            let mut wire =
                H1Engine::new(&settings, Some(straumr_base::panics::Contained::new(hook)));
            let mut request = Request::get("http://example.com/").build().unwrap();
            request.method = method;
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            let begun = begin(&mut wire, &request, &host).err();
            assert_eq!(begun.as_ref().map(Error::kind), failure, "{end:?}");
            if end == End::NoHead {
                let error = begun.unwrap();
                let source = std::error::Error::source(&error).unwrap();
                let source = source.downcast_ref::<straumr_http_core::UsageError>();
                assert_eq!(
                    source,
                    Some(
                        &straumr_http_core::FieldRule::TraceCredential
                            .at(straumr_http_core::FieldSection::Generated.field(1))
                    )
                );
            }
            assert_eq!(wire.output().is_empty(), failure.is_some(), "{end:?}");
            if end == End::Answered {
                wire.head = Dispatch::Sent;
                wire.consume(wire.output().len(), now);
                let answer = b"HTTP/1.1 204 No Content\r\n\r\n";
                assert_eq!(wire.feed(answer, false, now).unwrap(), answer.len());
                assert!(matches!(
                    wire.poll(false, now, &mut |()| {}).unwrap(),
                    Step::Exchange((), ExchangeEvent::Head { end: true, .. })
                ));
                assert!(wire.response_end(true, false).unwrap().is_none());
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
            assert!(!source.is::<straumr_http_core::UsageError>(), "{end:?}");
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
        let now = Reading::system();
        let request = Request::get("http://example.com/").build().unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        for sent in [0, 1] {
            let mut wire = H1Engine::new(&SessionConfig::from(&Config::default()), None);
            wire.begin(&request, &host).unwrap();
            wire.head = Dispatch::Sent;
            wire.consume(wire.output().len(), now);
            assert_eq!(wire.feed(ANSWER, false, now).unwrap(), ANSWER.len());
            assert!(matches!(
                wire.poll(false, now, &mut |()| {}).unwrap(),
                Step::Exchange((), ExchangeEvent::Head { end: true, .. })
            ));
            assert!(wire.response_end(true, false).unwrap().is_none());

            wire.begin(&request, &host).unwrap();
            wire.committed(true);
            if sent > 0 {
                wire.head = Dispatch::MaybeSent;
            }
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
        let now = Reading::system();
        let request = Request::get("http://example.com/").build().unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        for size in [0, 8192] {
            let mut wire = H1Engine::new(&SessionConfig::from(&Config::default()), None);
            wire.begin(&request, &host).unwrap();
            wire.head = Dispatch::Sent;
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
            assert!(wire.response_end(size == 0, false).unwrap().is_none());
            assert!(!wire.conn.shrink_idle(), "nothing is left to free");
        }
    }

    #[test]
    fn idle_http1_rejects_unsolicited_bytes() {
        let mut wire = H1Engine::new(&SessionConfig::from(&Config::default()), None);
        let now = Reading::system();
        assert_eq!(
            wire.feed(b"x", true, now).unwrap_err().kind(),
            ErrorKind::Protocol
        );
    }
}
