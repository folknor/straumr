//! The client side of an HTTP/1.1 connection, without I/O.

use std::collections::VecDeque;

use crate::{
    CloseReason, HandOff, Headers, Limits, OutgoingBody, PeerError, Persistence, Progress, Request,
    ResponseHead, TargetForm, UsageError,
    body::{BodyLength, BodyToken, Decoder, Encoder, Step, TrailerMode},
    buffer::Buffer,
    fields::{check_request_field, check_trailers, is_continue},
    grammar::{is_upgrade_protocol, list_elements, protocol_matches},
    memchr::find_byte,
    method::Kind,
    out::{OutBody, request::Continue},
    parse::{
        interpret::{ResponseInfo, check_target, interpret_response},
        scanner::{HeadKind, HeadScanner, Scan, drop_forbidden_trailers},
    },
    wire::{
        field_line_len, push_framing, push_last_chunk_with_trailers, request_line_len, write_field,
        write_request_line,
    },
};

/// The validated protocols offered by the outstanding request.
#[derive(Debug, Default)]
struct UpgradeOffer(Vec<Box<[u8]>>);

impl UpgradeOffer {
    fn from_request(request: &Request) -> Self {
        if request.upgrade {
            // Only Request::upgrade can add these fields, and it validates each token.
            Self(request.header_list("upgrade").map(Box::from).collect())
        } else {
            Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a `101` switches only to protocols the request offered: the
    /// response's `Upgrade` fields name at least one protocol, and every one of
    /// them matches a protocol in the request offer.
    /// Names compare ASCII case-insensitively; a bare name matches a versioned
    /// one either way (`websocket` and `websocket/13`).
    fn switches_to_offered(&self, response: ResponseHead<'_>) -> bool {
        if !response
            .header_list("connection")
            .any(|option| option.eq_ignore_ascii_case(b"upgrade"))
        {
            return false;
        }
        let mut named = false;
        for chosen in response.header_list("upgrade") {
            if !is_upgrade_protocol(chosen) {
                return false;
            }
            named = true;
            let offered = self
                .0
                .iter()
                .any(|o| protocol_matches(chosen, o) || protocol_matches(o, chosen));
            if !offered {
                return false;
            }
        }
        named
    }
}

/// The error for sending a body the server declined (a final status in
/// answer to `Expect: 100-continue`).
const REFUSED: UsageError = UsageError::InvalidState(crate::InvalidState::UploadRefused);

/// What a [`ClientConn`] has for the caller after [`poll`](ClientConn::poll).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
#[non_exhaustive]
pub enum ClientEvent<'a> {
    /// The final response head arrived. Its body follows as
    /// [`Body`](ClientEvent::Body) events, then
    /// [`ResponseEnd`](ClientEvent::ResponseEnd). Interim (1xx) responses
    /// before it are skipped unless
    /// [`set_report_informational`](ClientConn::set_report_informational)
    /// asked for them; either way they count against
    /// [`Limits::max_interim`](crate::Limits::max_interim) and, together,
    /// [`Limits::max_interim_bytes`](crate::Limits::max_interim_bytes).
    Response(ResponseHead<'a>),
    /// An interim response other than `101` (for example `103 Early Hints`,
    /// or `102 Processing`), only with
    /// [`set_report_informational(true)`](ClientConn::set_report_informational).
    /// The final response follows.
    Informational(ResponseHead<'a>),
    /// The server answered `100 Continue` to a request built with
    /// [`Request::expect_continue`](crate::Request::expect_continue): send
    /// the body now.
    Continue,
    /// A run of body bytes, after chunked decoding.
    Body(&'a [u8]),
    /// The response's trailer fields, just before
    /// [`ResponseEnd`](ClientEvent::ResponseEnd): only with
    /// [`set_report_trailers(true)`](ClientConn::set_report_trailers) and a
    /// non-empty trailer section.
    ///
    /// Fields that trailers may not hold are dropped, so there is no event
    /// for a section without others
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// Keep the rest apart from the head: only the definition of a field can
    /// allow it to be merged. To forward them, also leave out those that
    /// [`ResponseHead::hop_by_hop`] names.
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

/// Opt-in tolerances for responses a strict client would refuse. All are
/// off by default; requests are never parsed leniently.
///
/// - `obs_fold_in_responses`: replace each obsolete line fold in a response
///   head (a field line continued on the next line, which begins with a
///   space or tab) by overwriting the fold's CR and LF with spaces, as RFC
///   9112 section 5.2 tells a user agent to do. The rewrite happens in
///   place in the connection's buffer, so offsets do not move, views stay
///   borrowed, and nothing is allocated. Whitespace before the first field
///   is still refused. Trailer sections are never unfolded.
///
/// Bare LF, bare CR and whitespace before a colon are never tolerated.
/// Only successful CONNECT ignores framing fields. Otherwise a response
/// with both `Content-Length` and `Transfer-Encoding` is refused, even on
/// HEAD and 304. A 204 may arrive with a single valid `Content-Length`
/// and still ends at the blank line, and so may a 1xx, a 101 included (RFC
/// 9112 section 6.3). Over HTTP/2 a length on a 1xx is malformed.
/// `Transfer-Encoding` is refused on 1xx and, except as the answer to
/// CONNECT, on 204.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ClientConn, ClientEvent, ClientLeniency, Request};
///
/// let mut conn = ClientConn::new();
/// conn.set_leniency(ClientLeniency::new().with_obs_fold_in_responses(true));
/// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
/// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nX-Long: part one,\r\n part two\r\nContent-Length: 0\r\n\r\n");
/// let ClientEvent::Response(resp) = conn.poll()? else { panic!() };
/// assert_eq!(resp.header("x-long"), Some(&b"part one,   part two"[..]));
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClientLeniency {
    /// Replace obs-folds in response fields with spaces instead of refusing
    /// them with [`PeerError::ObsFold`].
    pub obs_fold_in_responses: bool,
}

impl ClientLeniency {
    /// Every tolerance off (the strict default).
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_http_core::ClientLeniency::new().obs_fold_in_responses);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            obs_fold_in_responses: false,
        }
    }

    /// Sets [`obs_fold_in_responses`](Self::obs_fold_in_responses).
    ///
    /// # Examples
    ///
    /// ```
    /// let l = straumr_http_core::ClientLeniency::new().with_obs_fold_in_responses(true);
    /// assert!(l.obs_fold_in_responses);
    /// ```
    #[must_use]
    pub const fn with_obs_fold_in_responses(mut self, on: bool) -> Self {
        self.obs_fold_in_responses = on;
        self
    }
}

/// The in-place obs-fold rewrite of one response head. It walks the head's
/// line ends once, overall linear however the input is split, and tells the
/// head scanner how much it may see: a line end whose next byte has not
/// arrived is held back, because only that byte says whether the line is
/// folded. The scanner therefore never completes a field line that is about
/// to be continued.
#[derive(Clone, Copy, Debug)]
struct Unfold {
    /// Where the search for the next LF resumes.
    scan: usize,
    /// Start of the line being examined.
    line_start: usize,
    /// The status line has ended (it is never folded).
    past_status: bool,
    /// The blank line that ends the head was seen.
    done: bool,
}

impl Unfold {
    const fn new() -> Self {
        Self {
            scan: 0,
            line_start: 0,
            past_status: false,
            done: false,
        }
    }

    /// Rewrites the folds found in `msg` (the head so far) and returns how
    /// many of its bytes the head scanner may examine.
    fn run(&mut self, msg: &mut [u8], eof: bool) -> usize {
        if self.done {
            return msg.len();
        }
        loop {
            let Some(off) = msg.get(self.scan..).and_then(|rest| find_byte(b'\n', rest)) else {
                self.scan = msg.len();
                return msg.len();
            };
            let lf = self.scan + off;
            if !self.past_status {
                self.past_status = true;
                self.line_start = lf + 1;
                self.scan = lf + 1;
                continue;
            }
            // line_start <= lf: it only ever moves to just past an LF.
            let line = msg.get(self.line_start..lf).unwrap_or(&[]);
            if line.is_empty() || line == b"\r" {
                self.done = true;
                return msg.len();
            }
            let crlf = lf > 0 && msg.get(lf - 1) == Some(&b'\r');
            match msg.get(lf + 1) {
                None if eof => {
                    self.scan = msg.len();
                    return msg.len();
                }
                None => {
                    // Revisit this LF once its next byte arrives.
                    self.scan = lf;
                    return lf;
                }
                Some(&b) if crlf && (b == b' ' || b == b'\t') => {
                    // RFC 9112 section 5.2: replace the fold with SP. The
                    // line goes on, so its start stays where it was.
                    msg[lf - 1] = b' ';
                    msg[lf] = b' ';
                    self.scan = lf + 1;
                }
                Some(_) => {
                    self.line_start = lf + 1;
                    self.scan = lf + 1;
                }
            }
        }
    }
}

/// How folds in the current response head are read, decided once per head so
/// that no head is read half one way and half the other.
#[derive(Clone, Copy, Debug)]
enum Folds {
    /// No byte of the head has been examined yet.
    Undecided,
    /// Left for the head scanner to refuse.
    Refused,
    /// Rewritten to spaces before the head scanner sees them.
    Joined(Unfold),
}

enum State {
    Idle,
    Active(RequestPlan, ResponsePhase),
    Upgraded(ResponseInfo),
    /// The current request, as well as the queue, remains unanswered.
    Failed,
    /// A final response ended HTTP reads. The caller may still finish
    /// an upload it started without waiting for 100 Continue.
    ReadClosed(ReqWrite),
    Closed,
}

enum ResponsePhase {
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
    fn charge(&mut self, len: usize, limits: &Limits) -> Result<(), PeerError> {
        if self.count == limits.max_interim() {
            return Err(limits.over_interim());
        }
        self.count += 1;
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes > limits.max_interim_bytes() {
            return Err(limits.over_interim_bytes());
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Admission {
    Idle,
    Pipeline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqWrite {
    WaitingContinue(BodyToken, Encoder),
    Streaming(BodyToken, Encoder),
    /// A final status arrived instead of 100 Continue.
    Refused,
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
            Self::WaitingContinue(_, Encoder::Length(length))
            | Self::Streaming(_, Encoder::Length(length)) => length.remaining() == 0,
            _ => false,
        }
    }

    fn resume(&mut self) -> bool {
        if let Self::WaitingContinue(token, encoder) = *self {
            *self = Self::Streaming(token, encoder);
            true
        } else {
            false
        }
    }

    fn encoder(&mut self, token: BodyToken) -> Result<&mut Encoder, UsageError> {
        match self {
            Self::WaitingContinue(current, encoder) | Self::Streaming(current, encoder)
                if *current == token =>
            {
                Ok(encoder)
            }
            Self::Refused => Err(REFUSED),
            Self::Sent | Self::WaitingContinue(..) | Self::Streaming(..) => Err(INACTIVE_UPLOAD),
        }
    }
}

/// The client side of one HTTP/1.1 connection: a sans-IO state machine.
///
/// By default one request is outstanding at a time; with
/// [`Limits::try_with_pipeline_depth`], idempotent requests may be pipelined
/// behind it (see [`can_send`](Self::can_send)).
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
/// options. The high-level forward-proxy driver also requests close and
/// retires the connection independently of these response fields.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    scanner: HeadScanner,
    trailers: HeadScanner,
    /// Preallocate the ring only when pipelining is enabled. After ResponseEnd
    /// the current slot can still hold the previous response while all depth
    /// slots are occupied by requests awaiting their turn.
    queue: VecDeque<RequestPlan>,
    state: State,
    report_interim: bool,
    trailer_mode: TrailerMode,
    leniency: ClientLeniency,
    folds: Folds,
}

/// Request facts kept until the corresponding response completes.
struct RequestPlan {
    method: Kind,
    proxy: bool,
    persistence: Persistence,
    offer: UpgradeOffer,
    upload: ReqWrite,
}

impl RequestPlan {
    // EOF prevents new requests but queued responses can still be buffered.
    fn permits_next_response(&self) -> bool {
        self.persistence.is_keep_alive() && self.upload == ReqWrite::Sent
    }

    // A close request can be the last in a pipeline. Admission checks
    // persistence separately before allowing another request behind it.
    fn pipelinable(&self) -> bool {
        self.method != Kind::Connect
            && self.method.is_idempotent()
            && self.offer.is_empty()
            && self.upload == ReqWrite::Sent
    }
}

fn write_request(
    request: &Request,
    admission: Admission,
    out: &mut Vec<u8>,
) -> Result<RequestPlan, UsageError> {
    if !request.has_host {
        return Err(UsageError::MissingHost);
    }
    if request.expect_continue == Continue::Wait && request.body.bytes().is_some() {
        return Err(UsageError::InvalidState(
            crate::InvalidState::ExpectNeedsStream,
        ));
    }
    let method = Kind::from(request.method());
    let expects_body = matches!(method, Kind::Post | Kind::Put | Kind::Patch);
    let mut encoder = match request.body.outgoing() {
        OutgoingBody::Empty | OutgoingBody::Full(0) if !expects_body => Encoder::Discard,
        OutgoingBody::Empty => Encoder::Length(BodyLength::new(0)),
        OutgoingBody::Full(n) | OutgoingBody::Length(n) => Encoder::Length(BodyLength::new(n)),
        OutgoingBody::Chunked => Encoder::Chunked,
    };
    // RFC 9110 section 9.3.6: a CONNECT request has no content. One proxy
    // would read it as a body, another as the start of the tunnel or, once it
    // has refused the tunnel, as the next request.
    // TRACE also forbids content (RFC 9110 section 9.3.8).
    if (method == Kind::Connect && encoder != Encoder::Discard)
        || (method == Kind::Trace && !encoder.is_empty())
    {
        return Err(UsageError::BodyNotAllowed);
    }
    // RFC 9110 section 10.1.1 also applies to a manually supplied Expect.
    if request.expect_continue != Continue::Absent && encoder.is_empty() {
        return Err(UsageError::InvalidState(
            crate::InvalidState::ContinueNeedsBody,
        ));
    }
    let upload = if request.body.bytes().is_some() {
        ReqWrite::Sent
    } else if request.expect_continue == Continue::Wait {
        ReqWrite::WaitingContinue(BodyToken::issue(), encoder)
    } else {
        ReqWrite::Streaming(BodyToken::issue(), encoder)
    };
    let form = TargetForm::classify(method, request.target().as_bytes());
    let plan = RequestPlan {
        method,
        proxy: matches!(form, TargetForm::Absolute | TargetForm::Authority),
        persistence: if request.close {
            Persistence::CloseAfter(CloseReason::Connection)
        } else {
            Persistence::KeepAlive
        },
        offer: UpgradeOffer::from_request(request),
        upload,
    };
    if matches!(admission, Admission::Pipeline) && !plan.pipelinable() {
        return Err(UsageError::InvalidState(
            crate::InvalidState::NotPipelinable,
        ));
    }
    write_request_line(
        out,
        request.method().as_str().as_bytes(),
        request.target().as_bytes(),
    );
    out.extend_from_slice(request.fields());
    push_framing(out, encoder);
    if request.close {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let OutBody::Full(b) = &request.body {
        encoder.write(b, out)?;
    }
    Ok(plan)
}

impl Default for ClientConn {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ClientConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConn")
            .field("progress", &self.progress())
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
    /// let mut conn = straumr_http_core::ClientConn::new();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::ClientEvent::Idle)));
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
    /// let conn = straumr_http_core::ClientConn::with_limits(straumr_http_core::Limits::new().with_max_body(straumr_http_core::BodyLimit(1 << 24)));
    /// assert_eq!(conn.limits().max_body().0, 1 << 24);
    /// ```
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self::from_buffer(Buffer::new(limits.buffer_capacity()), limits)
    }

    /// A connection enforcing `limits` that reads into `storage` (its
    /// capacity is used up to [`Limits::buffer_capacity`], its contents are
    /// ignored), for drivers that pool buffers. Give it back with
    /// [`into_buffer`](Self::into_buffer).
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_http_core::ClientConn::with_buffer(Vec::with_capacity(4096), straumr_http_core::Limits::new());
    /// assert!(conn.into_buffer().capacity() >= 4096);
    /// ```
    #[must_use]
    pub fn with_buffer(storage: Vec<u8>, limits: Limits) -> Self {
        Self::from_buffer(
            Buffer::with_storage(storage, limits.buffer_capacity()),
            limits,
        )
    }

    fn from_buffer(buf: Buffer, limits: Limits) -> Self {
        Self {
            buf,
            limits,
            scanner: HeadScanner::new(),
            trailers: HeadScanner::new(),
            queue: VecDeque::with_capacity(match limits.pipeline_depth() {
                1 => 0,
                depth => usize::from(depth),
            }),
            state: State::Idle,
            report_interim: false,
            trailer_mode: TrailerMode::Discard,
            leniency: ClientLeniency::new(),
            folds: Folds::Undecided,
        }
    }

    /// The limits this connection enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::ClientConn::new().limits().max_headers(), 100);
    /// ```
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Copies as much of `bytes` into the input buffer as fits; returns how
    /// many were taken (see [`ServerConn::feed`](crate::ServerConn::feed)).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ClientConn::new();
    /// assert_eq!(conn.feed(b"HTTP/1.1"), 8);
    /// ```
    #[must_use = "bytes beyond the returned count were not taken"]
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        self.buf.feed(bytes)
    }

    /// Spare space at the end of the input buffer; follow with
    /// [`commit`](Self::commit).
    ///
    /// As with [`ServerConn::read_buf`](crate::ServerConn::read_buf), it is
    /// never empty after [`ClientEvent::NeedInput`], and at other times it
    /// can be while input waits to be processed: then
    /// [`poll`](Self::poll) until `NeedInput`.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ClientConn::new();
    /// assert!(!conn.read_buf().is_empty());
    /// ```
    pub fn read_buf(&mut self) -> &mut [u8] {
        self.buf.spare()
    }

    /// Records that `n` bytes were written into [`read_buf`](Self::read_buf).
    /// An `n` larger than the slice `read_buf` returned is clamped to its
    /// length: committing bytes that were not written would hand stale
    /// buffer contents to the parser.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ClientConn::new();
    /// conn.read_buf()[..4].copy_from_slice(b"HTTP");
    /// conn.commit(4);
    /// ```
    pub fn commit(&mut self, n: usize) {
        self.buf.commit(n);
    }

    /// Records that the server closed its sending side: ends a body that
    /// runs until close, or reports [`PeerError::UnexpectedEof`] mid-message.
    /// No further requests can be sent. Keep polling for buffered responses
    /// to requests already sent.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
    /// - [`UsageError::InvalidState`] when a request is outstanding and this
    ///   one cannot be pipelined (depth 1, depth full, or not idempotent with
    ///   a full body; see [`can_send`](Self::can_send)), when the connection
    ///   has reached EOF, closed or upgraded, when a `100-continue` expectation
    ///   has no content, or when [`Request::expect_continue`] is used with a
    ///   buffered body;
    /// - [`UsageError::UnexpectedData`] when response bytes nobody asked for
    ///   are buffered.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, UsageError, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// assert_eq!(conn.send_request(&Request::get("/"), &mut out), Err(UsageError::MissingHost));
    /// conn.send_request(&Request::post("/f").header("host", "a").body(&b"xyz"[..]), &mut out).unwrap();
    /// assert_eq!(out, b"POST /f HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\nxyz");
    /// ```
    pub fn send_request(
        &mut self,
        request: &Request,
        out: &mut Vec<u8>,
    ) -> Result<Option<BodyToken>, UsageError> {
        if let Some(e) = request.error() {
            return Err(e);
        }
        let admission = self.admission()?;
        let plan = write_request(request, admission, out)?;
        let token = match plan.upload {
            ReqWrite::WaitingContinue(token, _) | ReqWrite::Streaming(token, _) => Some(token),
            ReqWrite::Sent | ReqWrite::Refused => None,
        };
        match admission {
            Admission::Idle => self.start_response(plan),
            Admission::Pipeline => self.queue.push_back(plan),
        }
        Ok(token)
    }

    /// Writes a `CONNECT` for `authority` with these fields after `Host`, and
    /// starts waiting for its response. It writes the bytes and has the errors
    /// that [`send_request`](Self::send_request) has for
    /// [`Request::connect`] with the same fields, but goes straight to `out`:
    /// there is no [`Request`] with a copy of a proxy login in between. `out`
    /// is told the whole length before the first byte, so that one which
    /// follows it does not grow with half a login inside. Nothing is written
    /// on an error.
    ///
    /// # Errors
    ///
    /// Those of [`send_request`](Self::send_request) for a request without a
    /// body.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Authority, ClientConn, ClientEvent};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let host = Authority::parse("example.com:443").unwrap();
    /// conn.send_connect(host, &[("Proxy-Authorization", b"Basic dTpw")], &mut out)?;
    /// assert_eq!(
    ///     out,
    ///     b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
    ///       Proxy-Authorization: Basic dTpw\r\n\r\n"
    /// );
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\n\r\n");
    /// assert!(matches!(conn.poll()?, ClientEvent::Response(_)));
    /// assert!(conn.is_upgraded());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn send_connect(
        &mut self,
        authority: crate::Authority<'_>,
        fields: &[(&str, &[u8])],
        out: &mut impl crate::Output,
    ) -> Result<(), UsageError> {
        const METHOD: &[u8] = b"CONNECT";
        let target = authority.as_str().as_bytes();
        check_target(Kind::Connect, target).map_err(|_| UsageError::InvalidTarget)?;
        let host = ("Host", target);
        let (mut has_host, mut expects) = (false, false);
        let mut len = 0usize;
        for &(name, value) in std::iter::once(&host).chain(fields) {
            has_host |= check_request_field(name, value, has_host)?;
            len = len
                .checked_add(field_line_len(name.as_bytes(), value))
                .filter(|&len| len <= u32::MAX as usize)
                .ok_or(UsageError::HeadersTooLarge)?;
            expects |= name.eq_ignore_ascii_case("expect") && list_elements(value).any(is_continue);
        }
        let admission = self.admission()?;
        if expects {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ContinueNeedsBody,
            ));
        }
        if matches!(admission, Admission::Pipeline) {
            return Err(UsageError::InvalidState(
                crate::InvalidState::NotPipelinable,
            ));
        }
        out.reserve(request_line_len(METHOD.len(), target.len()) + len + b"\r\n".len());
        write_request_line(out, METHOD, target);
        for &(name, value) in std::iter::once(&host).chain(fields) {
            write_field(out, name, value);
        }
        out.put(b"\r\n");
        self.start_response(RequestPlan {
            method: Kind::Connect,
            proxy: true,
            persistence: Persistence::KeepAlive,
            offer: UpgradeOffer::default(),
            // An empty body: there is nothing to stream.
            upload: ReqWrite::Sent,
        });
        Ok(())
    }

    fn start_response(&mut self, plan: RequestPlan) {
        self.next_head();
        self.state = State::Active(plan, ResponsePhase::Head(InterimBudget::default()));
    }

    /// The number of requests sent whose response has not completed:
    /// 0 when idle, up to [`Limits::pipeline_depth`] when pipelining. After
    /// the connection closed it is the number of requests that never got
    /// a response (send them again on a new connection if they are safe to
    /// repeat).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Limits, Request};
    ///
    /// let mut conn = ClientConn::with_limits(Limits::new().try_with_pipeline_depth(4).unwrap());
    /// let get = |p: &str| Request::get(p).header("host", "a");
    /// let mut out = Vec::new();
    /// conn.send_request(&get("/1"), &mut out)?;
    /// conn.send_request(&get("/2"), &mut out)?;
    /// assert_eq!(conn.outstanding(), 2);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.queue.len()
            + match self.state {
                State::Active(_, ResponsePhase::Complete(_))
                | State::Idle
                | State::Upgraded(_)
                | State::ReadClosed(_)
                | State::Closed => 0,
                State::Active(..) | State::Failed => 1,
            }
    }

    /// Whether [`send_request`](Self::send_request) would accept another
    /// request now. With no request outstanding: the connection is open
    /// and nothing unsolicited is buffered. With requests outstanding
    /// (pipelining): fewer than [`Limits::pipeline_depth`] are outstanding,
    /// all of them are idempotent with their bodies fully sent, none asked
    /// to close, upgrade, or `CONNECT`, none is waiting for `100 Continue`, and the
    /// response being read, once its head has arrived, keeps the connection
    /// open (RFC 9112 section 9.6: after `close`, or a response that ends
    /// with the connection, the client sends nothing more). The new request
    /// must also be idempotent with a full body (RFC 9112 section 9.3.2: a
    /// client should not pipeline non-idempotent requests).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Limits, Request};
    ///
    /// let mut conn = ClientConn::new(); // depth 1: no pipelining
    /// assert!(conn.can_send());
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// assert!(!conn.can_send());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.admission().is_ok()
    }

    /// Classify a new request before considering its method or body.
    /// Unread bytes are only solicited while a response is outstanding.
    fn admission(&self) -> Result<Admission, UsageError> {
        let idle = matches!(self.state, State::Idle) || self.settled();
        if idle && !self.buf.unread().is_empty() {
            return Err(UsageError::UnexpectedData);
        }
        if self.buf.is_eof() {
            return Err(UsageError::InvalidState(crate::InvalidState::ReachedEof));
        }
        if idle {
            return Ok(Admission::Idle);
        }
        let State::Active(current, _) = &self.state else {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ConnectionGone,
            ));
        };
        if self.outstanding() >= usize::from(self.limits.pipeline_depth()) {
            return Err(UsageError::InvalidState(crate::InvalidState::PipelineFull));
        }
        if !current.pipelinable()
            || !current.persistence.is_keep_alive()
            || self
                .queue
                .back()
                .is_some_and(|tail| !tail.persistence.is_keep_alive())
        {
            return Err(UsageError::InvalidState(
                crate::InvalidState::NotPipelinable,
            ));
        }
        Ok(Admission::Pipeline)
    }

    /// Returns the connection to its initial state for a new socket,
    /// keeping the buffer and field-index allocations and the limits and
    /// reporting settings. Requests still outstanding are forgotten.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Progress, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// conn.reset();
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// assert!(conn.can_send());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn reset(&mut self) {
        self.buf.reset();
        self.scanner.reset();
        self.trailers.reset();
        self.state = State::Idle;
        self.queue.clear();
    }

    /// Gives the input buffer's storage back, for a pool.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::ClientConn::new().into_buffer().capacity(), 0);
    /// ```
    #[must_use]
    pub fn into_buffer(mut self) -> Vec<u8> {
        self.buf.take_storage()
    }

    /// Frees the input buffer and the field indexes while no request is
    /// outstanding and nothing is buffered. Returns whether memory was
    /// released.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
        if !matches!(self.state, State::Idle) || !self.buf.unread().is_empty() {
            return false;
        }
        self.buf.unpin();
        let freed = self.buf.shrink();
        if freed {
            self.scanner.fields = Vec::new();
            self.trailers.fields = Vec::new();
        }
        freed
    }

    fn upload(&mut self) -> Result<&mut ReqWrite, UsageError> {
        match &mut self.state {
            State::Active(current, _) => Ok(&mut current.upload),
            State::ReadClosed(upload) => Ok(upload),
            _ => Err(INACTIVE_UPLOAD),
        }
    }

    /// Writes body bytes of a streamed request.
    ///
    /// Sending body bytes while waiting for `100 Continue` ends the wait.
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyLengthMismatch`] past the declared length;
    /// [`UsageError::InvalidState`] when the token is stale or foreign,
    /// or when the server answered an `expect_continue` request with a final
    /// status (the body must not be sent then).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Request};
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
        out: &mut Vec<u8>,
    ) -> Result<(), UsageError> {
        let upload = self.upload()?;
        upload.encoder(token)?.write(data, out)?;
        if !data.is_empty() {
            upload.resume();
        }
        Ok(())
    }

    /// Ends a streamed request body.
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyLengthMismatch`] when fewer bytes than declared were
    /// sent; [`UsageError::InvalidState`] when the token is stale or
    /// foreign, or when the server answered an `expect_continue` request
    /// with a final status (the body must not be sent then).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// let mut out = Vec::new();
    /// let request = Request::post("/").header("host", "a").content_length(2);
    /// let token = conn.send_request(&request, &mut out).unwrap().unwrap();
    /// conn.send_body(token, b"ok", &mut out).unwrap();
    /// conn.end_body(token, &mut out).unwrap();
    /// assert!(out.ends_with(b"\r\n\r\nok"));
    /// ```
    pub fn end_body(&mut self, token: BodyToken, out: &mut Vec<u8>) -> Result<(), UsageError> {
        self.end_body_with_trailers(token, &[], out)
    }

    /// Ends a streamed chunked request body with a trailer section (see
    /// [`ServerConn::end_body_with_trailers`](crate::ServerConn::end_body_with_trailers)
    /// for the fields that are refused).
    ///
    /// # Errors
    ///
    /// [`UsageError::TrailerNotAllowed`] for a forbidden field or a body
    /// that is not chunked; the field errors of
    /// [`Request::header`]; otherwise as [`end_body`](Self::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Request};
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
        out: &mut Vec<u8>,
    ) -> Result<(), UsageError> {
        let upload = self.upload()?;
        let encoder = upload.encoder(token)?;
        if !trailers.is_empty() && *encoder != Encoder::Chunked {
            return Err(UsageError::TrailerNotAllowed);
        }
        if *encoder == Encoder::Chunked {
            push_last_chunk_with_trailers(out, trailers)?;
        } else {
            check_trailers(trailers)?;
            encoder.finish(out)?;
        }
        *upload = ReqWrite::Sent;
        Ok(())
    }

    /// Advances the response parser and reports what happened.
    ///
    /// # Errors
    ///
    /// Any [`PeerError`] parse error; the connection is then closed and must
    /// not be reused.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, PeerError, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new()).unwrap();
    /// let _ = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx");
    /// assert_eq!(conn.poll().unwrap_err(), PeerError::DuplicateContentLength);
    /// ```
    pub fn poll(&mut self) -> Result<ClientEvent<'_>, PeerError> {
        loop {
            match self.state {
                State::Idle => {
                    if !self.buf.unread().is_empty() {
                        self.state = State::Closed;
                        return Err(PeerError::UnexpectedData);
                    }
                    if self.buf.is_eof() {
                        self.state = State::Closed;
                        return Ok(ClientEvent::Closed);
                    }
                    return Ok(ClientEvent::Idle);
                }
                State::Active(ref current, ref mut phase) => match phase {
                    ResponsePhase::Head(_) => return self.poll_head(),
                    ResponsePhase::Interim(budget, _) => {
                        *phase = ResponsePhase::Head(*budget);
                        self.next_head();
                    }
                    ResponsePhase::Body(..) => return self.poll_body(),
                    ResponsePhase::Complete(_) if current.permits_next_response() => {
                        if let Some(next) = self.queue.pop_front() {
                            self.start_response(next);
                        } else {
                            self.state = State::Idle;
                        }
                    }
                    ResponsePhase::Complete(_) => {
                        // Queued requests remain unanswered and counted.
                        self.state = State::ReadClosed(current.upload);
                        return Ok(ClientEvent::Closed);
                    }
                },
                State::Upgraded(_) => return Ok(ClientEvent::Upgraded),
                State::ReadClosed(_) | State::Closed | State::Failed => {
                    return Ok(ClientEvent::Closed);
                }
            }
        }
    }

    fn poll_head(&mut self) -> Result<ClientEvent<'_>, PeerError> {
        loop {
            let start = self.buf.pin();
            if matches!(self.folds, Folds::Undecided) && !self.buf.from(start).is_empty() {
                self.folds = if self.leniency.obs_fold_in_responses {
                    Folds::Joined(Unfold::new())
                } else {
                    Folds::Refused
                };
            }
            let visible = if let Folds::Joined(unfold) = &mut self.folds {
                let eof = self.buf.is_eof();
                unfold.run(self.buf.tail_mut(start), eof)
            } else {
                self.buf.from(start).len()
            };
            let msg = self.buf.from(start);
            let progress = self
                .scanner
                .advance(
                    msg.get(..visible).unwrap_or(msg),
                    &self.limits,
                    HeadKind::Head,
                    true,
                )
                .map_err(|e| self.fail(e))?;
            let len = match progress {
                Scan::Partial if self.buf.is_eof() => {
                    return Err(self.fail(PeerError::UnexpectedEof));
                }
                Scan::Partial => return Ok(self.need_input()),
                Scan::Done(len) => len,
            };
            let State::Active(current, phase) = &mut self.state else {
                unreachable!()
            };
            let ResponsePhase::Head(budget) = phase else {
                unreachable!()
            };
            let info = match interpret_response(
                self.buf.from(start),
                self.scanner.start_line(),
                &self.scanner.fields,
                &self.limits,
                current.method,
                current.proxy,
            ) {
                Ok(info) => info,
                Err(e) => return Err(self.fail(e)),
            };
            self.buf.consume(len);
            self.buf.extend_pin_to_pos();
            if let Persistence::HandOff(kind) = info.persistence {
                // RFC 9110 section 7.8 requires every selected protocol to
                // have been offered. A handoff retires the HTTP upload.
                let head = ResponseHead::new(self.buf.from(start), &self.scanner.fields, &info);
                if kind == HandOff::Upgrade
                    && (!current.upload.wire_complete() || !current.offer.switches_to_offered(head))
                {
                    return Err(self.fail(PeerError::UnexpectedUpgrade));
                }
                self.state = State::Upgraded(info);
            } else if info.status.is_informational() {
                if let Err(e) = budget.charge(len, &self.limits) {
                    return Err(self.fail(e));
                }
                if info.status == 100 && current.upload.resume() {
                    self.next_head();
                    return Ok(ClientEvent::Continue);
                }
                if self.report_interim {
                    *phase = ResponsePhase::Interim(*budget, info);
                    return Ok(ClientEvent::Informational(self.view()));
                }
                self.next_head();
                continue;
            } else {
                // Neither peer can undo the other's close.
                if current.persistence.is_keep_alive() {
                    current.persistence = info.persistence;
                }
                // A final status instead of 100 leaves the promised body
                // unsent and prevents reuse (RFC 9110 section 10.1.1).
                if matches!(current.upload, ReqWrite::WaitingContinue(..)) {
                    current.upload = ReqWrite::Refused;
                }
                let mut decoder = Decoder::new();
                decoder.start(info.framing);
                *phase = ResponsePhase::Body(info, decoder);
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
        self.buf.wipe_consumed();
        self.buf.unpin();
        self.buf.pin_at_pos();
        self.scanner.reset();
        self.folds = Folds::Undecided;
    }

    /// The next poll will enter the idle state, where unsolicited input
    /// and EOF still preclude a new request.
    fn settled(&self) -> bool {
        self.queue.is_empty()
            && matches!(&self.state,
            State::Active(current, ResponsePhase::Complete(_)) if current.permits_next_response())
    }

    fn poll_body(&mut self) -> Result<ClientEvent<'_>, PeerError> {
        // A loop, not a recursive call, so the body path stays inlinable.
        loop {
            let mut framing_bytes = 0;
            let State::Active(_, phase) = &mut self.state else {
                unreachable!()
            };
            let ResponsePhase::Body(info, decoder) = phase else {
                unreachable!()
            };
            let step = decoder.step(
                self.buf.unread(),
                self.buf.is_eof(),
                &self.limits,
                &mut self.trailers,
                self.trailer_mode,
                &mut framing_bytes,
            );
            self.buf.consume(framing_bytes);
            let step = match step {
                Ok(step) => step,
                Err(e) => return Err(self.fail(e)),
            };
            return match step {
                Step::Data(n) => {
                    let start = self.buf.pos();
                    self.buf.consume(n);
                    Ok(ClientEvent::Body(self.buf.range(start, start + n)))
                }
                Step::Trailers => {
                    drop_forbidden_trailers(self.buf.unread(), &mut self.trailers.fields);
                    if self.trailers.fields.is_empty() {
                        // Nothing left to report: the next step ends the body.
                        continue;
                    }
                    Ok(ClientEvent::Trailers(Headers::new(
                        self.buf.unread(),
                        &self.trailers.fields,
                    )))
                }
                Step::Done => {
                    *phase = ResponsePhase::Complete(*info);
                    Ok(ClientEvent::ResponseEnd)
                }
                Step::NeedMore => Ok(self.need_input()),
            };
        }
    }

    fn fail(&mut self, e: PeerError) -> PeerError {
        self.state = State::Failed;
        e
    }

    fn view(&self) -> ResponseHead<'_> {
        let info = match &self.state {
            State::Active(
                _,
                ResponsePhase::Interim(_, info)
                | ResponsePhase::Body(info, _)
                | ResponsePhase::Complete(info),
            )
            | State::Upgraded(info) => info,
            _ => unreachable!("a head is pinned in this phase"),
        };
        ResponseHead::new(self.buf.from(self.buf.pin()), &self.scanner.fields, info)
    }

    /// The current response's head, from its arrival until the connection
    /// moves on from it: the next `poll` after `ResponseEnd` or the next
    /// [`send_request`](Self::send_request) (still available after an
    /// upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
            State::Active(_, ResponsePhase::Body(..) | ResponsePhase::Complete(_))
            | State::Upgraded(_) => Some(self.view()),
            _ => None,
        }
    }

    /// Whether the server switched protocols and the connection now belongs
    /// to another protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_http_core::ClientConn::new().is_upgraded());
    /// ```
    #[must_use]
    pub fn is_upgraded(&self) -> bool {
        matches!(self.state, State::Upgraded(_))
    }

    /// Input that arrived after the last message parsed: after
    /// [`ClientEvent::Upgraded`], the first bytes of the new protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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

    /// When `true`, each interim response other than `101` (for example
    /// `103 Early Hints`) is reported as [`ClientEvent::Informational`]
    /// before the final response; when `false` (the default) they are
    /// skipped. A `100` that ends a wait is always reported as
    /// [`ClientEvent::Continue`] instead. Interim responses count against
    /// [`Limits::max_interim`](crate::Limits::max_interim) either way.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.set_report_informational(true);
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = conn.feed(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n");
    /// let ClientEvent::Informational(hints) = conn.poll()? else { panic!() };
    /// assert_eq!(hints.status(), 103);
    /// assert_eq!(hints.header("link"), Some(&b"</a.css>; rel=preload"[..]));
    /// assert!(matches!(conn.poll()?, ClientEvent::Response(r) if r.status() == 204));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_report_informational(&mut self, report: bool) {
        self.report_interim = report;
    }

    /// When `true`, a response's trailer fields are kept (bounded by the
    /// trailer budgets of [`Limits`]) and reported as
    /// [`ClientEvent::Trailers`] just before [`ClientEvent::ResponseEnd`];
    /// when `false` (the default) they are validated and discarded.
    ///
    /// The setting when the section completes applies to every field in it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// conn.set_report_trailers(true);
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
    pub fn set_report_trailers(&mut self, report: bool) {
        self.trailer_mode = TrailerMode::reporting(report);
    }

    /// When `true`, the bytes of every finished response (head, body, and
    /// framing) are zeroed before the buffer is reused, stale copies left by
    /// compaction and growth are zeroed, and the whole buffer is zeroed on
    /// [`reset`](Self::reset), [`into_buffer`](Self::into_buffer), and drop,
    /// so `set-cookie` values and tokens in bodies do not linger in memory.
    /// Costs another pass over each response's bytes. Off by default; the same
    /// as [`ServerConn::set_wipe`](crate::ServerConn::set_wipe).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ClientConn::new();
    /// conn.set_wipe(true);
    /// ```
    pub fn set_wipe(&mut self, wipe: bool) {
        self.buf.set_wipe(wipe);
    }

    /// Sets the opt-in tolerances for responses (see [`ClientLeniency`]);
    /// the default is strict. A response head is read under the tolerances
    /// set when [`poll`](Self::poll) first sees a byte of it; a later change
    /// applies from the next head on.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientLeniency, PeerError, Request};
    ///
    /// let folded = b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 0\r\n\r\n";
    /// let mut strict = ClientConn::new();
    /// strict.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = strict.feed(folded);
    /// assert_eq!(strict.poll().unwrap_err(), PeerError::ObsFold);
    ///
    /// let mut lenient = ClientConn::new();
    /// lenient.set_leniency(ClientLeniency::new().with_obs_fold_in_responses(true));
    /// lenient.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// let _ = lenient.feed(folded);
    /// assert!(lenient.poll().is_ok());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_leniency(&mut self, leniency: ClientLeniency) {
        self.leniency = leniency;
    }

    /// Whether a request built with
    /// [`Request::expect_continue`](crate::Request::expect_continue) is
    /// still waiting: no `100 Continue`, no final response, and no body
    /// bytes sent yet. A client may stop waiting on its own timer and send
    /// the body anyway (RFC 9110 section 10.1.1).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
        matches!(&self.state, State::Active(current, _) if matches!(current.upload, ReqWrite::WaitingContinue(..)))
    }

    /// Whether the connection can carry another request now: no request
    /// is outstanding (or the last response completed) and both sides allow
    /// keep-alive. With pipelining, [`can_send`](Self::can_send) says
    /// whether another request can be sent while some are outstanding.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, ClientEvent, Request};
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
        matches!(self.admission(), Ok(Admission::Idle))
    }

    /// The connection's phase, for response deadlines: [`Progress::Idle`]
    /// with no request outstanding, [`Progress::WritingBody`] while a
    /// request body is streamed, [`Progress::AwaitingResponse`] until the
    /// first byte of the response, then [`Progress::Head`] and
    /// [`Progress::Body`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ClientConn, Progress, Request};
    ///
    /// let mut conn = ClientConn::new();
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())?;
    /// assert_eq!(conn.progress(), Progress::AwaitingResponse);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn progress(&self) -> Progress {
        match &self.state {
            State::Idle => Progress::Idle,
            State::Active(current, _)
                if matches!(
                    current.upload,
                    ReqWrite::WaitingContinue(..) | ReqWrite::Streaming(..)
                ) =>
            {
                Progress::WritingBody
            }
            State::Active(_, ResponsePhase::Body(..)) => Progress::Body,
            State::Active(_, ResponsePhase::Complete(_)) if self.settled() => Progress::Idle,
            State::Active(current, ResponsePhase::Complete(_))
                if !current.permits_next_response() =>
            {
                Progress::Closed
            }
            State::Active(..) => {
                // A reported interim or completed head can still be pinned.
                // Only unread bytes belong to the response we await.
                if self.buf.unread().is_empty() {
                    Progress::AwaitingResponse
                } else {
                    Progress::Head
                }
            }
            State::ReadClosed(_) | State::Closed | State::Failed => Progress::Closed,
            State::Upgraded(_) => Progress::Upgraded,
        }
    }
}

#[cfg(test)]
mod tests {
    /// With wiping on, the bytes of a finished response are zeroed when the
    /// next request starts, so they do not wait in the buffer for the
    /// connection to end (0.10).
    #[test]
    fn test_set_wipe_zeroes_a_finished_response_at_the_next_request() {
        use crate::{Limits, Request};
        for wipe in [true, false] {
            let mut conn = ClientConn::with_limits(Limits::new());
            conn.set_wipe(wipe);
            let get = Request::get("/").header("host", "a");
            conn.send_request(&get, &mut Vec::new()).unwrap();
            let _taken = conn
                .feed(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=SECRET\r\nContent-Length: 2\r\n\r\nok");
            while !matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)) {}
            conn.send_request(&get, &mut Vec::new()).unwrap();
            let held = conn.buf.range(0, 128).windows(6).any(|w| w == b"SECRET");
            assert_eq!(held, !wipe, "wipe {wipe}");
        }
    }

    use super::*;
    use crate::BodyFraming;

    fn get() -> Request {
        Request::get("/").header("host", "a")
    }

    #[test]
    fn test_terminal_phases_retire_upload_tokens() {
        for (handoff, complete) in [(false, false), (true, false), (true, true)] {
            let mut conn = ClientConn::new();
            let mut out = Vec::new();
            let request = Request::post("/")
                .header("host", "a")
                .upgrade("x")
                .chunked()
                .expect_continue();
            let token = conn.send_request(&request, &mut out).unwrap().unwrap();
            if handoff {
                if complete {
                    let _taken = conn.feed(b"HTTP/1.1 100 Continue\r\n\r\n");
                    assert!(matches!(conn.poll(), Ok(ClientEvent::Continue)));
                    conn.end_body(token, &mut out).unwrap();
                }
                let _taken = conn.feed(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n");
                if complete {
                    assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
                    assert!(conn.is_upgraded());
                    assert_eq!(conn.outstanding(), 0);
                } else {
                    assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedUpgrade);
                    assert!(!conn.is_upgraded());
                }
            } else {
                conn.feed_eof();
                assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedEof);
                assert_eq!(conn.outstanding(), 1);
            }
            assert!(!conn.is_waiting_for_continue());
            out.clear();
            assert!(matches!(
                conn.send_body(token, b"x", &mut out),
                Err(UsageError::InvalidState(_))
            ));
            assert!(matches!(
                conn.end_body(token, &mut out),
                Err(UsageError::InvalidState(_))
            ));
            assert!(out.is_empty());
        }
    }

    /// The direct way to write a CONNECT and the one through a [`Request`]
    /// give the same bytes, the same error of several, and the same
    /// connection afterwards.
    #[test]
    fn a_connect_without_a_request_is_the_same_connect() {
        type Fields<'a> = &'a [(&'a str, &'a [u8])];
        const CASES: &[(&str, Fields<'static>)] = &[
            ("a.example:443", &[]),
            ("[::1]:8443", &[("Proxy-Authorization", b"Basic dTpw")]),
            ("a:1", &[("x-a", b"1"), ("x-a", b""), ("x-b", b"\xff")]),
            ("a:1", &[("Expect", b"something-else")]),
            ("a.example", &[]),
            ("a:", &[("x\n", b"")]),
            ("a:1", &[("host", b"b:1")]),
            ("a:1", &[("host", b"not a host"), ("x\n", b"")]),
            ("a:1", &[("x y", b"1"), ("host", b"b")]),
            ("a:1", &[("x", b"a\r\nb"), ("x y", b"1")]),
            ("a:1", &[("x", b" padded")]),
            ("a:1", &[("content-length", b"0")]),
            ("a:1", &[("connection", b"close")]),
            ("a:1", &[("expect", b"100-continue"), ("x y", b"")]),
            ("a:1", &[("Expect", b"other, 100-Continue"), ("x", b"1")]),
        ];
        let limits = Limits::new().try_with_pipeline_depth(2).unwrap();
        let states: [fn(&mut ClientConn); 6] = [
            |_| {},
            |conn| assert_eq!(conn.feed(b"junk"), 4),
            ClientConn::feed_eof,
            |conn| {
                conn.send_request(&get(), &mut Vec::new()).unwrap();
            },
            |conn| {
                conn.send_request(&get(), &mut Vec::new()).unwrap();
                conn.send_request(&get(), &mut Vec::new()).unwrap();
            },
            |conn| {
                conn.send_request(&get().close(), &mut Vec::new()).unwrap();
            },
        ];
        for (index, prepare) in states.iter().enumerate() {
            for &(authority, fields) in CASES {
                let Some(authority) = crate::Authority::parse(authority) else {
                    panic!("{authority}")
                };
                let mut conns = [
                    ClientConn::with_limits(limits),
                    ClientConn::with_limits(limits),
                ];
                conns.iter_mut().for_each(prepare);
                let [direct, built] = &mut conns;
                let mut outs = [b"before".to_vec(), b"before".to_vec()];
                let request = fields
                    .iter()
                    .fold(Request::connect(authority), |request, (name, value)| {
                        request.header(name, value)
                    });
                let results = [
                    direct.send_connect(authority, fields, &mut outs[0]),
                    built.send_request(&request, &mut outs[1]).map(|token| {
                        // What the direct call does by itself.
                        if let Some(token) = token {
                            built.end_body(token, &mut Vec::new()).unwrap();
                        }
                    }),
                ];
                let case = format!("state {index}, {fields:?}");
                assert_eq!(results[0], results[1], "{case}");
                assert_eq!(outs[0], outs[1], "{case}");
                if results[0].is_err() {
                    assert_eq!(outs[0], b"before", "{case}");
                    continue;
                }
                for (answer, upgraded, reusable) in [
                    (
                        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi",
                        true,
                        false,
                    ),
                    ("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n", false, true),
                    (
                        "HTTP/1.1 407 No\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                        false,
                        false,
                    ),
                ] {
                    for request in [true, false] {
                        let mut conn = ClientConn::with_limits(limits);
                        let mut out = Vec::new();
                        if request {
                            let connect = Request::connect(authority);
                            let token = conn.send_request(&connect, &mut out).unwrap();
                            if let Some(token) = token {
                                conn.end_body(token, &mut out).unwrap();
                            }
                        } else {
                            conn.send_connect(authority, &[], &mut out).unwrap();
                        }
                        assert!(!conn.can_send());
                        assert_eq!(conn.feed(answer.as_bytes()), answer.len());
                        assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
                        assert_eq!(conn.is_upgraded(), upgraded, "{answer}");
                        if upgraded {
                            assert_eq!(conn.remaining_input(), b"hi");
                        } else {
                            assert!(matches!(conn.poll(), Ok(ClientEvent::ResponseEnd)));
                        }
                        assert_eq!(conn.is_reusable(), reusable, "{answer}");
                    }
                }
            }
        }
    }

    #[test]
    fn test_interim_responses_are_skipped() {
        let mut conn = ClientConn::new();
        conn.send_request(&get(), &mut Vec::new()).unwrap();
        let _taken = conn.feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let ClientEvent::Response(r) = conn.poll().unwrap() else {
            panic!("expected response");
        };
        assert_eq!(r.status(), 200);
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Body(b"ok")));
        assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
    }

    #[test]
    fn test_unrequested_upgrade_and_unsolicited_data_are_errors() {
        let mut conn = ClientConn::new();
        conn.send_request(&get(), &mut Vec::new()).unwrap();
        let _taken = conn
            .feed(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n");
        assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedUpgrade);

        let mut conn = ClientConn::new();
        let _taken = conn.feed(b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedData);
    }

    #[test]
    fn switching_protocols_requires_a_complete_message_and_connection_option() {
        for (connection, sent, switches) in [
            ("", 2, false),
            ("Connection: keep-alive\r\n", 2, false),
            ("Connection: upgrade\r\n", 1, false),
            ("Connection: keep-alive, UpGrade\r\n", 2, true),
        ] {
            let mut conn = ClientConn::new();
            let mut out = Vec::new();
            let request = Request::post("/")
                .header("host", "a")
                .upgrade("x")
                .content_length(2);
            let token = conn.send_request(&request, &mut out).unwrap().unwrap();
            conn.send_body(token, &b"ab"[..sent], &mut out).unwrap();
            let response = format!("HTTP/1.1 101 Switch\r\n{connection}Upgrade: x\r\n\r\n");
            assert_eq!(conn.feed(response.as_bytes()), response.len());
            if switches {
                assert!(matches!(conn.poll(), Ok(ClientEvent::Response(_))));
            } else {
                assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedUpgrade);
            }
            assert_eq!(conn.is_upgraded(), switches);
        }
    }

    /// A `101` switches only to a protocol the request offered (RFC
    /// 9110 section 7.8); a back end answering an upgrade to something else
    /// must not take over the connection.
    #[test]
    fn test_switching_protocols_must_name_an_offered_protocol() {
        let answer = |offers: &[&str], upgrade: &str| {
            let mut request = Request::get("/").header("host", "a");
            for offer in offers {
                request = request.upgrade(offer);
            }
            let mut conn = ClientConn::new();
            conn.send_request(&request, &mut Vec::new()).unwrap();
            let response =
                format!("HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n{upgrade}\r\n");
            let _taken = conn.feed(response.as_bytes());
            match conn.poll() {
                Ok(ClientEvent::Response(r)) => {
                    assert_eq!(r.status(), 101);
                    matches!(conn.poll(), Ok(ClientEvent::Upgraded))
                }
                Err(e) => {
                    assert_eq!(e, PeerError::UnexpectedUpgrade);
                    false
                }
                other => panic!("unexpected {other:?}"),
            }
        };
        // The protocol offered, in any case, with or without a version.
        assert!(answer(&["websocket"], "Upgrade: websocket\r\n"));
        assert!(answer(&["websocket"], "Upgrade: WebSocket\r\n"));
        assert!(answer(&["websocket/13"], "Upgrade: websocket\r\n"));
        assert!(answer(&["websocket"], "Upgrade: websocket/13\r\n"));
        // One of several offers.
        assert!(answer(&["foo", "websocket"], "Upgrade: websocket\r\n"));
        // Anything not offered, h2c above all, or no protocol at all.
        assert!(!answer(&["websocket"], "Upgrade: websocket/\r\n"));
        assert!(!answer(&["websocket"], "Upgrade: websocket/1/2\r\n"));
        assert!(!answer(&["websocket"], "Upgrade: h2c\r\n"));
        assert!(!answer(&["websocket"], "Upgrade: foo\r\n"));
        assert!(!answer(&["websocket"], "Upgrade: websocket, foo\r\n"));
        assert!(!answer(
            &["websocket"],
            "Upgrade: websocket\r\nUpgrade: foo\r\n"
        ));
        assert!(!answer(&["websocket/13"], "Upgrade: websocket/14\r\n"));
        assert!(!answer(&["websocket"], "Upgrade:\r\n"));
        assert!(!answer(&["websocket"], ""));
    }

    #[test]
    fn test_head_response_has_no_body_and_connection_is_reused() {
        let mut conn = ClientConn::new();
        conn.send_request(
            &Request::new(crate::Method::HEAD, "/").header("host", "a"),
            &mut Vec::new(),
        )
        .unwrap();
        let _taken = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
        let ClientEvent::Response(r) = conn.poll().unwrap() else {
            panic!("expected response");
        };
        assert_eq!(r.framing(), BodyFraming::None);
        assert!(matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd));
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Idle));
        conn.send_request(&get(), &mut Vec::new()).unwrap();
        assert!(matches!(
            conn.send_request(&get(), &mut Vec::new()),
            Err(UsageError::InvalidState(_))
        ));
    }

    #[test]
    fn test_close_and_streaming_request_prevent_reuse() {
        let mut conn = ClientConn::new();
        conn.send_request(&get().close(), &mut Vec::new()).unwrap();
        let _taken = conn.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Closed));
        assert!(conn.send_request(&get(), &mut Vec::new()).is_err());

        let mut conn = ClientConn::new();
        let mut out = Vec::new();
        let token = conn
            .send_request(&Request::post("/").header("host", "a").chunked(), &mut out)
            .unwrap()
            .unwrap();
        let _taken = conn.feed(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
        while !matches!(conn.poll().unwrap(), ClientEvent::ResponseEnd) {}
        assert!(matches!(conn.poll().unwrap(), ClientEvent::Closed));
        assert!(matches!(conn.send_body(token, b"x", &mut out), Ok(())));
        assert!(matches!(conn.end_body(token, &mut out), Ok(())));
        assert!(matches!(
            conn.end_body(token, &mut out),
            Err(UsageError::InvalidState(_))
        ));
    }

    #[test]
    fn test_eof_before_response_is_an_error() {
        let mut conn = ClientConn::new();
        conn.send_request(&get(), &mut Vec::new()).unwrap();
        conn.feed_eof();
        assert_eq!(conn.poll().unwrap_err(), PeerError::UnexpectedEof);
    }
}
