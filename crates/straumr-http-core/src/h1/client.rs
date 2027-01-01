//! The client side of an HTTP/1.1 connection, without I/O.

mod prepare;
use prepare::UpgradeOffer;

use super::{
    BodyToken, CloseReason, Persistence, Request, ResponseHead,
    buffer::Buffer,
    decoder::{Decoder, Received, TrailerMode},
    encoder::Encoder,
    interpret::{ResponseInfo, interpret_response},
    request::Continue,
    scanner::HeadScanner,
};
use crate::{
    ContinueState, HandOff, Headers, HttpRule, Limits, TargetForm, UsageError,
    grammar::{Protocol, Selection},
};

/// The error for sending a body the server declined (a final status in
/// answer to `Expect: 100-continue`).
const REFUSED: UsageError = UsageError::InvalidState(crate::InvalidState::UploadRefused);

/// What a [`ClientConn`] has for the caller after [`poll`](ClientConn::poll).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
///
/// let mut conn = ClientConn::new();
/// let mut out = Vec::new();
/// conn.send_request(&Request::get("/").header("host", "example.com"), &mut out).unwrap();
/// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
/// let mut body = Vec::new();
/// loop {
///     match conn.poll().unwrap() {
///         ClientEvent::Response(resp) => assert_eq!(resp.status(), 200),
///         ClientEvent::Body(chunk) => body.extend_from_slice(chunk),
///         ClientEvent::ResponseEnd => break,
///         other => panic!("{other:?}"),
///     }
/// }
/// assert_eq!(body, b"abc");
/// ```
pub enum ClientEvent<'a> {
    /// The final response head arrived. Its body follows as
    /// [`Body`](ClientEvent::Body) events, then
    /// [`ResponseEnd`](ClientEvent::ResponseEnd). Interim (1xx) responses
    /// before it are skipped unless
    /// [`set_informational`](ClientConn::set_informational)
    /// asked for them; either way they count against
    /// [`Limits::max_interim`](crate::Limits::max_interim) and, together,
    /// [`Limits::max_interim_bytes`](crate::Limits::max_interim_bytes).
    Response(ResponseHead<'a>),
    /// An interim response other than `101` (for example `103 Early Hints`,
    /// or `102 Processing`), only with
    /// [`set_informational(Informational::Report)`](ClientConn::set_informational).
    /// The final response follows.
    Informational(ResponseHead<'a>),
    /// The server answered `100 Continue` to a request built with
    /// [`Request::expect_continue`](crate::h1::Request::expect_continue): send
    /// the body now.
    Continue,
    /// A run of body bytes, after chunked decoding.
    Body(&'a [u8]),
    /// The response's trailer fields, just before
    /// [`ResponseEnd`](ClientEvent::ResponseEnd): only with
    /// [`set_trailers(Trailers::Report)`](ClientConn::set_trailers) and a
    /// non-empty trailer section.
    ///
    /// Fields that trailers may not hold are dropped, so there is no event
    /// for a section without others
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// Keep the rest apart from the head: only the definition of a field can
    /// allow it to be merged. To forward them, also leave out those that
    /// [`crate::ResponseMessage::hop_by_hop`] names.
    Trailers(Headers<'a>),
    /// The response is complete.
    ResponseEnd,
    /// More input is needed (or, for a body that runs until close,
    /// [`feed_eof`](ClientConn::feed_eof) once the server closes).
    NeedInput,
    /// No request is outstanding; send the next one.
    Idle,
    /// The server switched protocols (101 to an upgrade request, or 2xx to
    /// `CONNECT`); the response head was reported just before. Bytes of the
    /// new protocol that already arrived are in
    /// [`remaining_input`](ClientConn::remaining_input).
    Upgraded,
    /// The connection cannot carry another request: close the socket.
    Closed,
}

/// Body bytes print as their length: a body can carry credentials that no
/// field redaction sees (a token in a JSON answer).
impl std::fmt::Debug for ClientEvent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Response(head) => f.debug_tuple("Response").field(head).finish(),
            Self::Informational(head) => f.debug_tuple("Informational").field(head).finish(),
            Self::Continue => f.write_str("Continue"),
            Self::Body(bytes) => f.debug_tuple("Body").field(&crate::Hidden(bytes)).finish(),
            Self::Trailers(fields) => f.debug_tuple("Trailers").field(fields).finish(),
            Self::ResponseEnd => f.write_str("ResponseEnd"),
            Self::NeedInput => f.write_str("NeedInput"),
            Self::Idle => f.write_str("Idle"),
            Self::Upgraded => f.write_str("Upgraded"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

enum ClientState {
    Idle,
    Active(RequestPlan, ReceivePhase),
    Upgraded(ResponseInfo),
    /// The current request remains unanswered.
    Failed,
    /// A final response ended HTTP reads. The caller may still finish
    /// an upload it started without waiting for 100 Continue.
    ReadClosed(ReqWrite),
    Closed,
}

impl ClientState {
    fn name(&self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Active(_, ReceivePhase::Head(_) | ReceivePhase::Interim(..)) => "Head",
            Self::Active(_, ReceivePhase::Body(..)) => "Body",
            Self::Active(_, ReceivePhase::Complete(_)) => "Complete",
            Self::Upgraded(_) => "Upgraded",
            Self::Failed => "Failed",
            Self::ReadClosed(_) => "ReadClosed",
            Self::Closed => "Closed",
        }
    }
}

enum ReceivePhase {
    Head(InterimBudget),
    /// Pinned until the next poll.
    Interim(InterimBudget, ResponseInfo),
    Body(ResponseInfo, Decoder),
    Complete(ResponseInfo),
}

#[derive(Clone, Copy, Default)]
struct InterimBudget {
    bytes: usize,
    count: u16,
}

impl InterimBudget {
    fn charge(&mut self, len: usize, limits: &Limits) -> Result<(), HttpRule> {
        if self.count == limits.max_interim().0 {
            return Err(limits.over_interim().into());
        }
        self.count += 1;
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > limits.max_interim_bytes().0 {
            return Err(limits.over_interim_bytes().into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqWrite {
    Streaming(BodyToken, Encoder, ContinueState),
    Sent,
}

const INACTIVE_UPLOAD: UsageError = UsageError::InvalidState(crate::InvalidState::InactiveUpload);

impl ReqWrite {
    /// RFC 9110 section 7.8 requires the complete request before switching.
    /// A fixed-length upload may have emitted its last byte before end_body.
    /// A chunked upload needs the final chunk that only end_body writes.
    fn wire_complete(self) -> bool {
        match self {
            Self::Sent => true,
            Self::Streaming(_, Encoder::Length(length), _) => length.remaining() == 0,
            _ => false,
        }
    }

    fn encoder(&mut self, token: BodyToken) -> Result<&mut Encoder, UsageError> {
        match self {
            Self::Streaming(_, _, ContinueState::Declined) => Err(REFUSED),
            Self::Streaming(current, encoder, _) if *current == token => Ok(encoder),
            Self::Sent | Self::Streaming(..) => Err(INACTIVE_UPLOAD),
        }
    }
}

/// The client side of one HTTP/1.1 connection: a sans-IO state machine.
///
/// One request is outstanding at a time. Pipelining is left out on purpose: whoever wants
/// requests side by side has HTTP/2, a lost connection would leave several requests in doubt
/// instead of one, and every state here would exist once for each place in the queue.
/// [`ServerConn`](crate::h1::ServerConn) answers a client that pipelines.
///
/// [`send_request`](Self::send_request)
/// serializes a [`Request`]; [`feed`](Self::feed) and [`poll`](Self::poll)
/// parse the response. When the response allows it, the connection returns
/// to [`ClientEvent::Idle`] and can send the next request (keep-alive).
///
/// The response is framed with the request in mind: a `HEAD` request's
/// response has no body whatever its headers say, a `CONNECT` 2xx becomes a
/// tunnel, and a response with neither `Content-Length` nor
/// `Transfer-Encoding` runs until the server closes.
///
/// Absolute-form targets and CONNECT identify a proxy hop. Only their
/// responses honor the legacy Proxy-Connection close and keep-alive
/// options. The high-level forward-proxy driver can reuse a persistent
/// connection for successive requests.
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
///
/// let mut conn = ClientConn::new();
/// let mut out = Vec::new();
/// conn.send_request(&Request::get("/a").header("host", "h"), &mut out).unwrap();
/// assert_eq!(out, b"GET /a HTTP/1.1\r\nhost: h\r\n\r\n");
/// let _ = conn.feed(b"HTTP/1.1 204 No Content\r\n\r\n");
/// assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
/// assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
/// assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
/// ```
pub struct ClientConn {
    buf: Buffer,
    limits: Limits,
    head: HeadScanner,
    trailers: HeadScanner,
    state: ClientState,
    report_interim: super::Informational,
    trailer_mode: TrailerMode,
}

/// Request facts kept until the corresponding response completes.
struct RequestPlan {
    context: crate::h1::ResponseContext,
    persistence: Persistence,
    offer: UpgradeOffer,
    upload: ReqWrite,
}

impl RequestPlan {
    fn permits_next_response(&self) -> bool {
        self.persistence.is_keep_alive() && self.upload == ReqWrite::Sent
    }
}

impl Default for ClientConn {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ClientConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConn")
            .field("state", &self.state.name())
            .field("buffered", &self.buf.unread().len())
            .field("limits", &self.limits)
            .finish()
    }
}

impl ClientConn {
    /// A connection with the default [`Limits`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ClientConn::new();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::h1::ClientEvent::Idle)));
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Limits::new())
    }

    /// A connection enforcing `limits` on responses.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_http_core::h1::ClientConn::with_limits(straumr_http_core::Limits::new().with_max_body(straumr_http_core::BodyLimit(1 << 24)));
    /// assert_eq!(conn.limits().max_body().0, 1 << 24);
    /// ```
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self {
            buf: Buffer::new(limits.buffer_capacity()),
            limits,
            head: HeadScanner::new(),
            trailers: HeadScanner::new(),
            state: ClientState::Idle,
            report_interim: super::Informational::Discard,
            trailer_mode: TrailerMode::Discard,
        }
    }

    /// The limits this connection enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::ClientConn::new().limits().max_headers().0, 100);
    /// ```
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Copies as much of `bytes` into the input buffer as fits; returns how
    /// many were taken (see [`ServerConn::feed`](crate::h1::ServerConn::feed)).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ClientConn::new();
    /// assert_eq!(conn.feed(b"HTTP/1.1"), 8);
    /// ```
    #[must_use = "bytes beyond the returned count were not taken"]
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        self.buf.feed(bytes)
    }

    /// Spare space at the end of the input buffer; follow with
    /// [`commit`](Self::commit).
    ///
    /// As with [`ServerConn::read_buf`](crate::h1::ServerConn::read_buf), it is
    /// never empty after [`ClientEvent::NeedInput`], and at other times it
    /// can be while input waits to be processed: then
    /// [`poll`](Self::poll) until `NeedInput`. It can hold bytes of earlier
    /// input.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ClientConn::new();
    /// assert!(!conn.read_buf().is_empty());
    /// ```
    pub fn read_buf(&mut self) -> &mut [u8] {
        self.buf.spare()
    }

    /// Records that `n` bytes were written into [`read_buf`](Self::read_buf).
    /// Excess counts are rejected without changing buffered input.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ClientConn::new();
    /// conn.read_buf()[..4].copy_from_slice(b"HTTP");
    /// conn.commit(4).unwrap();
    /// ```
    pub fn commit(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        self.buf.commit(n)
    }

    /// Records that the server closed its sending side: ends a body that
    /// runs until close, or reports [`HttpRule::UnexpectedEof`] mid-message.
    /// No further requests can be sent. Keep polling for what is buffered of
    /// the response to the last one.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// let _ = conn.feed(b"HTTP/1.0 200 OK\r\n\r\nall of it");
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(b"all of it")));
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::NeedInput));
    /// conn.feed_eof();
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::Closed));
    /// ```
    pub fn feed_eof(&mut self) {
        self.buf.set_eof();
    }

    /// Writes `request` into `out` and starts waiting for its response.
    ///
    /// A full body is sent with `content-length` (omitted for an empty body
    /// on methods that do not expect one) and returns `None`. A streamed
    /// body returns `Some(token)`. Pass it to [`send_body`](Self::send_body)
    /// and [`end_body`](Self::end_body) for this request only.
    /// A parse failure or protocol handoff invalidates the token. When a
    /// normal final response closes the read side, an ongoing upload can
    /// still finish unless the server refused the expectation.
    ///
    /// A request built with [`Request::expect_continue`] is sent head first:
    /// [`is_waiting_for_continue`](Self::is_waiting_for_continue) is true
    /// until the server answers `100 Continue` (reported as
    /// [`ClientEvent::Continue`]: then send the body), a final status (then
    /// the body must not be sent and the connection closes after the
    /// response), or the caller sends the body anyway (RFC 9110 section
    /// 10.1.1 allows it after a wait of its choosing).
    ///
    /// # Errors
    ///
    /// - the first error recorded by the [`Request`] builder;
    /// - [`UsageError::MissingHost`] when the request has no `host` header;
    /// - [`UsageError::BodyNotAllowed`] for a `CONNECT` with a body, a
    ///   declared length of zero included, or a `TRACE` with content
    ///   (RFC 9110 sections 9.3.6 and 9.3.8);
    /// - [`UsageError::InvalidState`] when a request is outstanding, when the
    ///   connection has reached EOF, closed or upgraded, when a `100-continue` expectation
    ///   has no content, or when [`Request::expect_continue`] is used with a
    ///   buffered body;
    /// - [`UsageError::UnexpectedData`] when response bytes nobody asked for
    ///   are buffered.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, h1::{ClientConn, Request}};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// assert_eq!(conn.send_request(&Request::get("/"), &mut out), Err(UsageError::MissingHost));
    /// conn.send_request(&Request::post("/f").header("host", "a").body(&b"xyz"[..]), &mut out).unwrap();
    /// assert_eq!(out, b"POST /f HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\nxyz");
    /// ```
    pub fn send_request<'a>(
        &mut self,
        input: impl Into<crate::h1::Submission<'a>>,
        out: &mut impl crate::Output,
    ) -> Result<Option<BodyToken>, UsageError> {
        let plan = self.write_request(input.into(), out)?;
        let token = match plan.upload {
            ReqWrite::Streaming(token, _, _) => Some(token),
            ReqWrite::Sent => None,
        };
        self.next_head();
        self.state = ClientState::Active(plan, ReceivePhase::Head(InterimBudget::default()));
        Ok(token)
    }

    /// Whether another request can be sent now. Unread bytes are only
    /// solicited while a response is outstanding.
    fn admit(&self) -> Result<(), UsageError> {
        let idle = matches!(self.state, ClientState::Idle) || self.settled();
        if idle && !self.buf.unread().is_empty() {
            return Err(UsageError::UnexpectedData);
        }
        if self.buf.is_eof() {
            return Err(UsageError::InvalidState(crate::InvalidState::ReachedEof));
        }
        match self.state {
            _ if idle => Ok(()),
            ClientState::Active(
                _,
                ReceivePhase::Head(_) | ReceivePhase::Interim(..) | ReceivePhase::Body(..),
            ) => Err(UsageError::InvalidState(
                crate::InvalidState::ResponseOutstanding,
            )),
            _ => Err(UsageError::InvalidState(
                crate::InvalidState::ConnectionGone,
            )),
        }
    }

    /// Returns the connection to its initial state for a new socket,
    /// keeping the buffer and field-index allocations and the limits and
    /// reporting settings. A request still outstanding is forgotten. The bytes
    /// of the old input stay in the buffer, as with
    /// [`ServerConn::reset`](crate::h1::ServerConn::reset).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// assert!(!conn.is_reusable());
    /// conn.reset();
    /// assert!(conn.is_reusable());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn reset(&mut self) {
        self.buf.reset();
        self.head.reset();
        self.trailers.reset();
        self.state = ClientState::Idle;
    }

    /// Frees the input buffer and the field indexes while no request is
    /// outstanding and nothing is buffered. Returns whether memory was
    /// released.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = conn.feed(b"HTTP/1.1 204 No Content\r\n\r\n");
    /// while !matches!(conn.poll()?, ClientEvent::Idle) {}
    /// assert!(conn.shrink_idle());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn shrink_idle(&mut self) -> bool {
        // Input now is an error the next poll reports.
        if !matches!(self.state, ClientState::Idle) || !self.buf.unread().is_empty() {
            return false;
        }
        self.buf.unpin();
        let freed = self.buf.shrink();
        if freed {
            self.head.fields = Vec::new();
            self.trailers.fields = Vec::new();
        }
        freed
    }

    fn upload(&mut self) -> Result<&mut ReqWrite, UsageError> {
        match &mut self.state {
            ClientState::Active(current, _) => Ok(&mut current.upload),
            ClientState::ReadClosed(upload) => Ok(upload),
            _ => Err(INACTIVE_UPLOAD),
        }
    }

    /// Writes body bytes of a streamed request.
    ///
    /// Sending body bytes while waiting for `100 Continue` ends the wait.
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyOverrun`] past the declared length;
    /// [`UsageError::InvalidState`] when the token is stale or foreign,
    /// or when the server answered an `expect_continue` request with a final
    /// status (the body must not be sent then).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let request = Request::post("/up").header("host", "a").chunked();
    /// let token = conn.send_request(&request, &mut out).unwrap().unwrap();
    /// conn.send_body(token, b"part", &mut out).unwrap();
    /// conn.end_body(token, &mut out).unwrap();
    /// assert!(out.ends_with(b"4\r\npart\r\n0\r\n\r\n"));
    /// ```
    pub fn send_body(
        &mut self,
        token: BodyToken,
        data: &[u8],
        out: &mut impl crate::Output,
    ) -> Result<(), UsageError> {
        let upload = self.upload()?;
        upload.encoder(token)?.write(data, out)?;
        if !data.is_empty()
            && let ReqWrite::Streaming(_, _, state) = upload
        {
            state.started();
        }
        Ok(())
    }

    /// Ends a streamed request body.
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyIncomplete`] when fewer bytes than declared were
    /// sent; [`UsageError::InvalidState`] when the token is stale or
    /// foreign, or when the server answered an `expect_continue` request
    /// with a final status (the body must not be sent then).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let request = Request::post("/").header("host", "a").content_length(2);
    /// let token = conn.send_request(&request, &mut out).unwrap().unwrap();
    /// conn.send_body(token, b"ok", &mut out).unwrap();
    /// conn.end_body(token, &mut out).unwrap();
    /// assert!(out.ends_with(b"\r\n\r\nok"));
    /// ```
    pub fn end_body(
        &mut self,
        token: BodyToken,
        out: &mut impl crate::Output,
    ) -> Result<(), UsageError> {
        self.end_body_with_trailers(token, &[], out)
    }

    /// Ends a streamed chunked request body with a trailer section (see
    /// [`ServerConn::end_body_with_trailers`](crate::h1::ServerConn::end_body_with_trailers)
    /// for the fields that are refused).
    ///
    /// # Errors
    ///
    /// [`crate::FieldRule::ForbiddenTrailer`] as the cause for a forbidden field,
    /// [`UsageError::TrailerNotAllowed`] for a body
    /// that is not chunked; the field errors of
    /// [`Request::header`]; otherwise as [`end_body`](Self::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let token = conn.send_request(&Request::put("/f").header("host", "a").chunked(), &mut out)?.unwrap();
    /// conn.send_body(token, b"data", &mut out)?;
    /// conn.end_body_with_trailers(token, &[("content-digest", b"sha-256=:x:")], &mut out)?;
    /// assert!(out.ends_with(b"0\r\ncontent-digest: sha-256=:x:\r\n\r\n"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn end_body_with_trailers(
        &mut self,
        token: BodyToken,
        trailers: &[(&str, &[u8])],
        out: &mut impl crate::Output,
    ) -> Result<(), UsageError> {
        let upload = self.upload()?;
        let encoder = upload.encoder(token)?;
        encoder.finish_with_trailers(trailers, out)?;
        *upload = ReqWrite::Sent;
        Ok(())
    }

    /// Advances the response parser and reports what happened.
    ///
    /// # Errors
    ///
    /// Any [`HttpRule`] parse error; the connection is then closed and must
    /// not be reused.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{HttpRule, h1::{ClientConn, Request}};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx");
    /// assert_eq!(conn.poll().unwrap_err(), HttpRule::DuplicateContentLength);
    /// ```
    pub fn poll(&mut self) -> Result<ClientEvent<'_>, HttpRule> {
        loop {
            match self.state {
                ClientState::Idle => {
                    if !self.buf.unread().is_empty() {
                        self.state = ClientState::Closed;
                        return Err(HttpRule::UnexpectedData);
                    }
                    if self.buf.is_eof() {
                        self.state = ClientState::Closed;
                        return Ok(ClientEvent::Closed);
                    }
                    return Ok(ClientEvent::Idle);
                }
                ClientState::Active(ref current, ref mut phase) => match phase {
                    ReceivePhase::Head(_) => return self.poll_head(),
                    ReceivePhase::Interim(budget, _) => {
                        *phase = ReceivePhase::Head(*budget);
                        self.next_head();
                    }
                    ReceivePhase::Body(..) => return self.poll_body(),
                    ReceivePhase::Complete(_) if current.permits_next_response() => {
                        self.state = ClientState::Idle;
                    }
                    ReceivePhase::Complete(_) => {
                        self.state = ClientState::ReadClosed(current.upload);
                        return Ok(ClientEvent::Closed);
                    }
                },
                ClientState::Upgraded(_) => return Ok(ClientEvent::Upgraded),
                ClientState::ReadClosed(_) | ClientState::Closed | ClientState::Failed => {
                    return Ok(ClientEvent::Closed);
                }
            }
        }
    }

    fn poll_head(&mut self) -> Result<ClientEvent<'_>, HttpRule> {
        loop {
            let eof = self.buf.is_eof();
            let head = match self.head.read_head(self.buf.unread(), &self.limits) {
                Ok(Some(head)) => head,
                Ok(None) if eof => return Err(self.fail(HttpRule::UnexpectedEof)),
                Ok(None) => return Ok(self.need_input()),
                Err(e) => return Err(self.fail(e)),
            };
            let ClientState::Active(current, phase) = &mut self.state else {
                unreachable!()
            };
            let ReceivePhase::Head(budget) = phase else {
                unreachable!()
            };
            let len = head.bytes().len();
            let info = match interpret_response(head, &self.limits, current.context) {
                Ok(info) => info,
                Err(e) => return Err(self.fail(e)),
            };
            self.buf.accept_head(len);
            // A close on any head, even a skipped 1xx, rules out another
            // request. A later head cannot undo it or the request's close.
            if current.persistence.is_keep_alive() {
                current.persistence = info.persistence;
            }
            if let crate::status::ResponseKind::HandOff(kind) = info.kind {
                // RFC 9110 section 7.8 requires every selected protocol to
                // have been offered. A handoff retires the HTTP upload.
                let head = ResponseHead::new(self.buf.head(), &self.head.fields, &info);
                if kind == HandOff::Upgrade {
                    let switch = if current.upload.wire_complete() {
                        current.offer.switches_to_offered(head)
                    } else {
                        Err(crate::UpgradeRefusal::UploadIncomplete)
                    };
                    if let Err(reason) = switch {
                        return Err(self.fail(HttpRule::UnexpectedUpgrade(reason)));
                    }
                }
                self.state = ClientState::Upgraded(info);
            } else if info.kind.is_interim() {
                if let Err(e) = budget.charge(len, &self.limits) {
                    return Err(self.fail(e));
                }
                if info.kind == crate::status::ResponseKind::Continue
                    && let ReqWrite::Streaming(_, _, state) = &mut current.upload
                    && state.continued()
                {
                    self.next_head();
                    return Ok(ClientEvent::Continue);
                }
                if self.report_interim == super::Informational::Report {
                    *phase = ReceivePhase::Interim(*budget, info);
                    return Ok(ClientEvent::Informational(self.view()));
                }
                self.next_head();
                continue;
            } else {
                // A final status instead of 100 leaves the promised body
                // unsent and prevents reuse (RFC 9110 section 10.1.1).
                if let ReqWrite::Streaming(_, _, state) = &mut current.upload {
                    state.final_response();
                }
                let mut decoder = Decoder::new();
                decoder.start(info.framing);
                *phase = ReceivePhase::Body(info, decoder);
            }
            return Ok(ClientEvent::Response(self.view()));
        }
    }

    /// The parser has used every complete byte: the buffer makes room.
    fn need_input(&mut self) -> ClientEvent<'_> {
        self.buf.await_input();
        ClientEvent::NeedInput
    }

    /// Drops the current (interim) head and waits for the next one.
    fn next_head(&mut self) {
        self.buf.unpin();
        self.head.reset();
    }

    /// The next poll will enter the idle state, where unsolicited input
    /// and EOF still preclude a new request.
    fn settled(&self) -> bool {
        matches!(&self.state,
            ClientState::Active(current, ReceivePhase::Complete(_)) if current.permits_next_response())
    }

    /// Consume the end of an empty final response together with its head.
    /// Only the head can be pending here. A chunked response, even an
    /// empty one, must still be polled through the trailers.
    pub fn finish_empty_response(&mut self) -> bool {
        let ClientState::Active(_, phase) = &mut self.state else {
            return false;
        };
        let ReceivePhase::Body(info, _) = phase else {
            return false;
        };
        if info.framing != crate::h1::BodyFraming::None {
            return false;
        }
        *phase = ReceivePhase::Complete(*info);
        true
    }

    fn poll_body(&mut self) -> Result<ClientEvent<'_>, HttpRule> {
        let ClientState::Active(_, phase) = &mut self.state else {
            unreachable!()
        };
        let ReceivePhase::Body(info, decoder) = phase else {
            unreachable!()
        };
        let step = match decoder.receive(
            &mut self.buf,
            &self.limits,
            &mut self.trailers,
            self.trailer_mode,
        ) {
            Ok(step) => step,
            Err(e) => return Err(self.fail(e)),
        };
        match step {
            Received::Data(range) => Ok(ClientEvent::Body(self.buf.range(range))),
            Received::Trailers(section) => Ok(ClientEvent::Trailers(Headers::new(
                self.buf.range(section),
                &self.trailers.fields,
            ))),
            Received::Done => {
                *phase = ReceivePhase::Complete(*info);
                Ok(ClientEvent::ResponseEnd)
            }
            Received::NeedMore => Ok(ClientEvent::NeedInput),
        }
    }

    fn fail(&mut self, e: HttpRule) -> HttpRule {
        self.state = ClientState::Failed;
        e
    }

    fn view(&self) -> ResponseHead<'_> {
        let info = match &self.state {
            ClientState::Active(
                _,
                ReceivePhase::Interim(_, info)
                | ReceivePhase::Body(info, _)
                | ReceivePhase::Complete(info),
            )
            | ClientState::Upgraded(info) => info,
            _ => unreachable!("a head is pinned in this phase"),
        };
        ResponseHead::new(self.buf.head(), &self.head.fields, info)
    }

    /// The current response's head, from its arrival until the connection
    /// moves on from it: the next `poll` after `ResponseEnd` or the next
    /// [`send_request`](Self::send_request) (still available after an
    /// upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
    /// assert_eq!(conn.response().unwrap().status(), 200);
    /// ```
    #[must_use]
    pub fn response(&self) -> Option<ResponseHead<'_>> {
        match self.state {
            ClientState::Active(_, ReceivePhase::Body(..) | ReceivePhase::Complete(_))
            | ClientState::Upgraded(_) => Some(self.view()),
            _ => None,
        }
    }

    /// Whether the server switched protocols and the connection now belongs
    /// to another protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_http_core::h1::ClientConn::new().is_upgraded());
    /// ```
    #[must_use]
    pub fn is_upgraded(&self) -> bool {
        matches!(self.state, ClientState::Upgraded(_))
    }

    /// Input that arrived after the last message parsed: after
    /// [`ClientEvent::Upgraded`], the first bytes of the new protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a").upgrade("x"), &mut Vec::new()).unwrap();
    /// let _ = conn.feed(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\nhi");
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::Response(_)));
    /// assert!(matches!(conn.poll().unwrap(), ClientEvent::Upgraded));
    /// assert_eq!(conn.remaining_input(), b"hi");
    /// ```
    #[must_use]
    pub fn remaining_input(&self) -> &[u8] {
        self.buf.unread()
    }

    /// After a final response head, whether draining its body could
    /// permit another request. Check `is_reusable` again after ResponseEnd.
    ///
    /// [`is_reusable`](Self::is_reusable) cannot answer that, as it is false for as long as there is
    /// a body to read. Whoever has no use for the body, as a proxy handshake that was refused,
    /// has to know beforehand whether reading it is worth anything.
    pub fn reusable_after_drain(&self) -> bool {
        matches!(&self.state,ClientState::Active(plan,ReceivePhase::Body(..)) if plan.permits_next_response())
    }

    /// After NeedInput, a conservative upper bound on a single read
    /// that must stop before a handoff or another response.
    pub fn handoff_read_bound(&self) -> usize {
        match &self.state {
            ClientState::Active(_, ReceivePhase::Head(_)) => {
                HeadScanner::read_bound(self.remaining_input(), &self.limits)
            }
            ClientState::Active(_, ReceivePhase::Body(_, decoder)) => decoder.read_bound(),
            _ => 1,
        }
    }

    /// With `Report`, each interim response other than `101` (for example
    /// `103 Early Hints`) is reported as [`ClientEvent::Informational`]
    /// before the final response; when `Discard` (the default) they are
    /// skipped. A `100` that ends a wait is always reported as
    /// [`ClientEvent::Continue`] instead. Interim responses count against
    /// [`Limits::max_interim`](crate::Limits::max_interim) either way.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.set_informational(straumr_http_core::h1::Informational::Report);
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = conn.feed(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n");
    /// let ClientEvent::Informational(hints) = conn.poll()? else { panic!() };
    /// assert_eq!(hints.status(), 103);
    /// assert_eq!(hints.header("link"), Some(&b"</a.css>; rel=preload"[..]));
    /// assert!(matches!(conn.poll()?, ClientEvent::Response(r) if r.status() == 204));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_informational(&mut self, report: super::Informational) {
        self.report_interim = report;
    }

    /// With `Report`, a response's trailer fields are kept (bounded by the
    /// trailer budgets of [`Limits`]) and reported as
    /// [`ClientEvent::Trailers`] just before [`ClientEvent::ResponseEnd`];
    /// when `Discard` (the default) they are validated and discarded.
    /// A proxy needs them to pass them on, and nobody else can tell it of them.
    ///
    /// The setting when the section completes applies to every field in it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.set_trailers(straumr_http_core::h1::Trailers::Report);
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nServer-Timing: db;dur=5\r\n\r\n");
    /// let mut saw = false;
    /// loop {
    ///     match conn.poll()? {
    ///         ClientEvent::Trailers(t) => saw = t.len() == 1,
    ///         ClientEvent::ResponseEnd => break,
    ///         _ => {}
    ///     }
    /// }
    /// assert!(saw);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_trailers(&mut self, report: super::Trailers) {
        self.trailer_mode = TrailerMode::reporting(report);
    }

    /// Whether a request built with
    /// [`Request::expect_continue`](crate::h1::Request::expect_continue) is
    /// still waiting: no `100 Continue`, no final response, and no body
    /// bytes sent yet. A client may stop waiting on its own timer and send
    /// the body anyway (RFC 9110 section 10.1.1).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let upload = Request::put("/big").header("host", "a").content_length(4).expect_continue();
    /// let token = conn.send_request(&upload, &mut out)?.unwrap();
    /// assert!(conn.is_waiting_for_continue());
    /// let _ = conn.feed(b"HTTP/1.1 100 Continue\r\n\r\n");
    /// assert!(matches!(conn.poll()?, ClientEvent::Continue));
    /// assert!(!conn.is_waiting_for_continue());
    /// conn.send_body(token, b"data", &mut out)?;
    /// conn.end_body(token, &mut out)?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn is_waiting_for_continue(&self) -> bool {
        matches!(&self.state, ClientState::Active(current, _) if matches!(current.upload, ReqWrite::Streaming(_,_,ContinueState::Waiting)))
    }

    /// Whether the connection can carry another request now: no request
    /// is outstanding (or the last response completed), both sides allow
    /// keep-alive, the server has not closed, and nothing unsolicited is buffered.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// assert!(conn.is_reusable());
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// assert!(!conn.is_reusable());
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    /// while !matches!(conn.poll()?, ClientEvent::ResponseEnd) {}
    /// assert!(conn.is_reusable());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn is_reusable(&self) -> bool {
        self.admit().is_ok()
    }
}

#[cfg(test)]
mod tests;
