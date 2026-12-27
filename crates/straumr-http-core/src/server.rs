//! The server side of an HTTP/1.1 connection, without I/O.

use crate::{
    CloseReason, Headers, HttpDate, Limits, PeerError, Persistence, RequestHead, Response, Span,
    UsageError, Version,
    body::{BodyLength, BodyToken, Decoder, Encoder, Step, TrailerMode},
    buffer::Buffer,
    fields::{
        check_advertised_protocols, check_response_field, check_trailers, check_upgrade_protocol,
    },
    memchr::find_byte,
    method::Kind,
    out::OutBody,
    parse::{
        interpret::{RequestInfo, interpret_request},
        scanner::{HeadKind, HeadScanner, Scan, drop_forbidden_trailers},
    },
    preface::is_h2_preface,
    status::{HandOff, ResponseKind, response_kind, write_status_line},
    wire::{push_framing, push_last_chunk_with_trailers, write_field},
    write::{Announced, BodyPlan, OutgoingBody, Output, ResponseHeadRef},
};

/// What a [`ServerConn`] has for the caller after [`poll`](ServerConn::poll).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Response, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let mut out = Vec::new();
/// let _ = conn.feed(b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi");
/// let mut body = Vec::new();
/// loop {
///     match conn.poll().unwrap() {
///         ServerEvent::Request(req) => assert_eq!(req.path(), "/echo"),
///         ServerEvent::Body(chunk) => body.extend_from_slice(chunk),
///         ServerEvent::RequestEnd => {
///             conn.respond(&Response::new(straumr_http_core::FinalStatus::OK).body(body.clone()), &mut out).unwrap();
///         }
///         ServerEvent::NeedInput => break,
///         other => panic!("{other:?}"),
///     }
/// }
/// assert!(out.ends_with(b"\r\n\r\nhi"));
/// ```
#[non_exhaustive]
pub enum ServerEvent<'a> {
    /// A request head arrived. Its body (if any) follows as
    /// [`Body`](ServerEvent::Body) events, then
    /// [`RequestEnd`](ServerEvent::RequestEnd). A response may be sent from
    /// this point on; starting it while body bytes are still unread abandons
    /// the body (no more of it is reported) and closes the connection
    /// afterwards (a request without a body stays keep-alive). If the head
    /// [`expects_continue`](RequestHead::expects_continue), answer with
    /// [`send_continue`](ServerConn::send_continue) or a final response
    /// before waiting for the body.
    Request(RequestHead<'a>),
    /// A run of body bytes, after chunked decoding.
    Body(&'a [u8]),
    /// The request's trailer fields, just before
    /// [`RequestEnd`](ServerEvent::RequestEnd): only with
    /// [`set_report_trailers(true)`](ServerConn::set_report_trailers) and a
    /// non-empty trailer section. They never change how the request was
    /// framed. `Debug` shows the names of its fields and no values.
    ///
    /// Fields that trailers may not hold are dropped, so there is no event
    /// for a section without others
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// Keep the rest apart from the head: only the definition of a field can
    /// allow it to be merged. To forward them, also leave out those that
    /// [`RequestHead::hop_by_hop`] names.
    Trailers(Headers<'a>),
    /// The request is complete. Send the response if it has not been sent.
    RequestEnd,
    /// More input is needed: read from the socket, then
    /// [`feed`](ServerConn::feed) (or [`read_buf`](ServerConn::read_buf) and
    /// [`commit`](ServerConn::commit)), or [`feed_eof`](ServerConn::feed_eof)
    /// if the peer closed.
    NeedInput,
    /// No input can advance the exchange until its response is finished, so
    /// do not read from the socket: start the response, or go on with
    /// [`send_body`](ServerConn::send_body) and
    /// [`end_body`](ServerConn::end_body) if it is streamed
    /// ([`progress`](ServerConn::progress) tells which). Either the request
    /// is complete, and pipelined ones wait in the buffer, or a streamed
    /// response was started before the body was read or after a parse error,
    /// and [`Closed`](ServerEvent::Closed) follows it. In that case the
    /// client may never send the rest of the body.
    AwaitingResponse,
    /// A `101 Switching Protocols` (or a 2xx to `CONNECT`) was sent: the
    /// connection now belongs to the new protocol. Bytes that already arrived
    /// for it are in [`remaining_input`](ServerConn::remaining_input).
    Upgraded,
    /// The connection is finished: flush any output, then close the socket.
    Closed,
}

/// Body bytes print as their length: a body can carry credentials that no
/// field redaction sees (a form login, a token).
impl std::fmt::Debug for ServerEvent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(head) => f.debug_tuple("Request").field(head).finish(),
            Self::Body(bytes) => f.debug_tuple("Body").field(&crate::Hidden(bytes)).finish(),
            Self::Trailers(fields) => f.debug_tuple("Trailers").field(fields).finish(),
            Self::RequestEnd => f.write_str("RequestEnd"),
            Self::NeedInput => f.write_str("NeedInput"),
            Self::AwaitingResponse => f.write_str("AwaitingResponse"),
            Self::Upgraded => f.write_str("Upgraded"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

enum RequestPhase {
    Preface,
    Head,
    Active(Exchange),
    /// The method decides what the client makes of the answer, so it outlives
    /// the head.
    Failed {
        method: Kind,
    },
    Upgraded(RequestInfo, HandOff),
    Closed(Persistence),
}

struct Exchange {
    info: RequestInfo,
    persistence: Persistence,
    body: BodyRead,
}

enum BodyRead {
    Reading {
        decoder: Decoder,
        interim: ContinueState,
    },
    Complete,
}

#[derive(PartialEq, Eq)]
enum ContinueState {
    Available,
    Sent,
    BodyStarted,
}

impl Exchange {
    fn new(info: RequestInfo) -> Self {
        let mut decoder = Decoder::new();
        decoder.start(info.framing);
        Self {
            info,
            persistence: info.persistence,
            body: BodyRead::Reading {
                decoder,
                interim: ContinueState::Available,
            },
        }
    }

    // A body can be fully received before RequestEnd has been delivered.
    fn read(&self) -> bool {
        match &self.body {
            BodyRead::Reading { decoder, .. } => decoder.is_read(),
            BodyRead::Complete => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponsePhase {
    Idle,
    Streaming { token: BodyToken, encoder: Encoder },
    Sent,
}

/// The phase of a connection, for drivers that run header-read, request,
/// and response deadlines, as reported by [`ServerConn::progress`] (and
/// `ClientConn::progress`, with the `client` feature).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Progress, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// assert_eq!(conn.progress(), Progress::Idle);
/// let _ = conn.feed(b"GET / HTTP/1.1\r\n");
/// assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
/// assert_eq!(conn.progress(), Progress::Head);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Progress {
    /// Between messages: no byte of the next one has been seen. Idle
    /// keep-alive time belongs to this phase, so a request deadline should
    /// not start here. On a server, the empty lines a client may send before
    /// a request (RFC 9112 section 2.2) are not part of it, though they use
    /// up its start-line budget.
    Idle,
    /// Some bytes of a head have arrived, and the head has not been reported
    /// yet.
    Head,
    /// The head is complete and body bytes are still to come.
    Body,
    /// Server: the request is complete (or has no body left to read), or it
    /// was refused with a parse error, and its response is not finished.
    /// Client: the request was sent and nothing of its response has arrived.
    AwaitingResponse,
    /// A streamed body is being written: the response on a server, the
    /// request on a client.
    WritingBody,
    /// The connection belongs to another protocol.
    Upgraded,
    /// The connection is finished (or will be once the last response is
    /// written).
    Closed,
}

/// The server side of one HTTP/1.1 connection: a sans-IO state machine.
///
/// The connection owns a bounded input buffer. The caller moves bytes
/// between it and the socket: input in through [`feed`](Self::feed) (or
/// [`read_buf`](Self::read_buf) + [`commit`](Self::commit) to read straight
/// into the buffer), events out through [`poll`](Self::poll), responses out
/// through [`respond`](Self::respond) into a caller-owned `Vec<u8>`.
///
/// Requests are handled one at a time, in order. Keep-alive is automatic:
/// after a response is finished the next request (possibly already buffered,
/// when the client pipelines) is parsed on the next `poll`. A connection
/// that must close (the client asked, HTTP/1.0 without keep-alive, the
/// response was sent before the request body was read, or a parse error)
/// reports [`ServerEvent::Closed`] once its last response is written.
///
/// Steady state allocates nothing: the input buffer and the field index are
/// reused across requests.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Response, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let mut out = Vec::new();
/// // Two pipelined requests in one read.
/// let _ = conn.feed(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
/// let mut paths = Vec::new();
/// loop {
///     match conn.poll().unwrap() {
///         ServerEvent::Request(req) => paths.push(req.path().to_string()),
///         ServerEvent::RequestEnd => {
///             conn.respond(&Response::text(straumr_http_core::FinalStatus::OK, "ok"), &mut out).unwrap();
///         }
///         ServerEvent::NeedInput => break,
///         other => panic!("{other:?}"),
///     }
/// }
/// assert_eq!(paths, ["/a", "/b"]);
/// ```
pub struct ServerConn {
    buf: Buffer,
    limits: Limits,
    scanner: HeadScanner,
    trailers: HeadScanner,
    state: RequestPhase,
    resp: ResponsePhase,
    /// Cleared by `set_keep_alive(false)`: every later response closes.
    allow_keep_alive: bool,
    trailer_mode: TrailerMode,
    requests_served: u64,
}

impl Default for ServerConn {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ServerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConn")
            .field("progress", &self.progress())
            .field("response", &self.resp)
            .field("buffered", &self.buf.unread().len())
            .field("limits", &self.limits)
            .finish()
    }
}

impl ServerConn {
    /// Whether a streamed response declared with
    /// [`Response::content_length`] has had every byte of its body sent, so
    /// that only [`end_body`](Self::end_body) is left.
    #[must_use]
    pub fn length_reached(&self) -> bool {
        self.response_body_length()
            .is_some_and(|length| length.remaining() == 0)
    }

    /// Snapshot of the counter for an active fixed-length response stream.
    /// Drivers can check buffered bytes against the snapshot before sending
    /// them. Only [`Self::send_body`] advances the connection's counter.
    /// Returns `None` outside such a stream.
    #[must_use]
    pub fn response_body_length(&self) -> Option<BodyLength> {
        match self.resp {
            ResponsePhase::Streaming {
                encoder: Encoder::Length(length),
                ..
            } => Some(length),
            _ => None,
        }
    }

    /// A connection with the default [`Limits`].
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_http_core::ServerConn::new();
    /// assert!(conn.request().is_none());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Limits::new())
    }

    /// A connection enforcing `limits`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyLimit, Limits, ServerConn};
    ///
    /// let mut conn = ServerConn::with_limits(Limits::new().with_max_body(BodyLimit(4)));
    /// let _ = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n");
    /// assert_eq!(conn.poll().unwrap_err(), BodyLimit(4).exceeded());
    /// ```
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self::from_buffer(Buffer::new(limits.buffer_capacity()), limits)
    }

    /// A connection enforcing `limits` that reads into `storage`, for
    /// drivers that pool buffers: its capacity is used up to
    /// [`Limits::buffer_capacity`], its contents are ignored. Give it back
    /// with [`into_buffer`](Self::into_buffer).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, ServerConn, ServerEvent};
    ///
    /// let pooled: Vec<u8> = Vec::with_capacity(8192);
    /// let mut conn = ServerConn::with_buffer(pooled, Limits::new());
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// let back = conn.into_buffer();
    /// assert!(back.capacity() >= 8192);
    /// ```
    #[must_use]
    pub fn with_buffer(storage: Vec<u8>, limits: Limits) -> Self {
        Self::from_buffer(
            Buffer::with_storage(storage, limits.buffer_capacity()),
            limits,
        )
    }

    fn from_buffer(mut buf: Buffer, limits: Limits) -> Self {
        buf.pin_at_pos();
        Self {
            buf,
            limits,
            scanner: HeadScanner::new(),
            trailers: HeadScanner::new(),
            state: RequestPhase::Preface,
            resp: ResponsePhase::Idle,
            allow_keep_alive: true,
            trailer_mode: TrailerMode::Discard,
            requests_served: 0,
        }
    }

    /// The limits this connection enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::ServerConn::new().limits(), &straumr_http_core::Limits::new());
    /// ```
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Copies as much of `bytes` into the input buffer as fits and returns
    /// how many bytes were taken. Fewer than `bytes.len()` (possibly none)
    /// means the buffer is full: [`poll`](Self::poll) until it asks for
    /// input, then feed the rest.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ServerConn::new();
    /// assert_eq!(conn.feed(b"GET / HTTP/1.1\r\n"), 16);
    /// ```
    #[must_use = "bytes beyond the returned count were not taken"]
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        self.buf.feed(bytes)
    }

    /// Spare space at the end of the input buffer, for reading from a
    /// socket without an intermediate copy. Follow with
    /// [`commit`](Self::commit).
    ///
    /// It is never empty after [`ServerEvent::NeedInput`]. At any other time
    /// it can be, while input waits to be processed, even if a few bytes of
    /// the buffer have been consumed: making room for those would copy the
    /// whole window. Then [`poll`](Self::poll) until `NeedInput`. A socket
    /// read into an empty slice returns 0, which is not the end of the
    /// input.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ServerConn::new();
    /// let spare = conn.read_buf();
    /// let msg = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    /// spare[..msg.len()].copy_from_slice(msg);
    /// conn.commit(msg.len());
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::ServerEvent::Request(_))));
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
    /// let mut conn = straumr_http_core::ServerConn::new();
    /// conn.read_buf()[0] = b'G';
    /// conn.commit(1);
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::ServerEvent::NeedInput)));
    /// ```
    pub fn commit(&mut self, n: usize) {
        self.buf.commit(n);
    }

    /// Records that the peer closed its sending side. A connection idle
    /// between requests then reports [`ServerEvent::Closed`], also behind empty
    /// lines within the start-line budget or half of one; one in the
    /// middle of a request reports [`PeerError::UnexpectedEof`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ServerConn::new();
    /// conn.feed_eof();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::ServerEvent::Closed)));
    /// ```
    pub fn feed_eof(&mut self) {
        self.buf.set_eof();
    }

    /// Advances the parser and reports what happened. Call it until it
    /// returns [`ServerEvent::NeedInput`], [`ServerEvent::AwaitingResponse`],
    /// [`ServerEvent::Upgraded`], or [`ServerEvent::Closed`].
    ///
    /// # Errors
    ///
    /// Any [`PeerError`] parse error. The connection is then finished: send
    /// one error response (see [`PeerError::status`]) with
    /// [`respond`](Self::respond), flush, and close. It is written as an
    /// answer to the method of the request line, or to a `GET` if that has not
    /// been read: to a `HEAD` without content, and to a `CONNECT` never with a
    /// 2xx, which would tell the client that its tunnel is open.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{PeerError, ServerConn};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n");
    /// assert_eq!(conn.poll().unwrap_err(), PeerError::ObsFold);
    /// ```
    pub fn poll(&mut self) -> Result<ServerEvent<'_>, PeerError> {
        loop {
            match (&self.state, self.resp) {
                (RequestPhase::Preface | RequestPhase::Head, _) => return self.poll_head(),
                (RequestPhase::Active(exchange), response) => {
                    // A final response can stop the sender mid-body. Never
                    // frame the next request from the abandoned bytes.
                    if matches!(exchange.body, BodyRead::Reading { .. })
                        && (response == ResponsePhase::Idle || exchange.read())
                    {
                        return self.poll_body();
                    }
                    if response != ResponsePhase::Sent {
                        return Ok(ServerEvent::AwaitingResponse);
                    }
                    let persistence = self.persistence();
                    if !persistence.is_keep_alive() {
                        self.state = RequestPhase::Closed(persistence);
                        return Ok(ServerEvent::Closed);
                    }
                    self.next_exchange();
                }
                (RequestPhase::Upgraded(..), _) => return Ok(ServerEvent::Upgraded),
                (RequestPhase::Closed(_), ResponsePhase::Streaming { .. }) => {
                    return Ok(ServerEvent::AwaitingResponse);
                }
                (RequestPhase::Failed { .. } | RequestPhase::Closed(_), _) => {
                    return Ok(ServerEvent::Closed);
                }
            }
        }
    }

    /// The parser has used every complete byte: the buffer makes room.
    fn need_input(&mut self) -> ServerEvent<'_> {
        self.buf.await_input();
        ServerEvent::NeedInput
    }

    fn poll_head(&mut self) -> Result<ServerEvent<'_>, PeerError> {
        let start = self.buf.pin();
        if matches!(self.state, RequestPhase::Preface) {
            // RFC 9113 section 3.4: prior-knowledge HTTP/2 starts the
            // connection with a fixed preface. Decide before the head is
            // scanned (its first 18 bytes are a complete HTTP/1.1-shaped
            // head), and wait while the input could still be the preface, so
            // the answer does not depend on how the bytes arrived.
            match is_h2_preface(self.buf.from(start)) {
                Some(true) => return Err(self.fail(PeerError::Http2Preface)),
                Some(false) => self.state = RequestPhase::Head,
                None if self.buf.is_eof() => self.state = RequestPhase::Head,
                None => return Ok(self.need_input()),
            }
        }
        // Empty lines before a request belong to no request. They are let go
        // of here, so the head and its pin start with the request line.
        let msg = self.buf.from(start);
        let empty = self.scanner.skip_empty_lines(msg, &self.limits);
        if empty > 0 {
            self.buf.consume(empty);
            self.buf.wipe_consumed();
            self.buf.pin_at_pos();
        }
        let start = self.buf.pin();
        let msg = self.buf.from(start);
        let progress = self
            .scanner
            .advance(msg, &self.limits, HeadKind::Head, true)
            .map_err(|e| self.fail(e))?;
        let len = match progress {
            Scan::Partial if self.buf.is_eof() => {
                // Empty lines ask for nothing, so nothing was cut off.
                if !self.scanner.begun(self.buf.from(start)) {
                    self.state = RequestPhase::Closed(Persistence::CloseAfter(CloseReason::Eof));
                    return Ok(ServerEvent::Closed);
                }
                return Err(self.fail(PeerError::UnexpectedEof));
            }
            Scan::Partial => return Ok(self.need_input()),
            Scan::Done(len) => len,
        };
        let info = interpret_request(
            self.buf.from(start),
            self.scanner.start_line(),
            &self.scanner.fields,
            &self.limits,
        )
        .map_err(|e| self.fail(e))?;
        self.buf.consume(len);
        self.buf.extend_pin_to_pos();
        self.state = RequestPhase::Active(Exchange::new(info));
        Ok(ServerEvent::Request(
            self.request().expect("just entered active exchange"),
        ))
    }

    fn poll_body(&mut self) -> Result<ServerEvent<'_>, PeerError> {
        // A loop, not a recursive call, so the body path stays inlinable.
        loop {
            let mut framing_bytes = 0;
            let RequestPhase::Active(exchange) = &mut self.state else {
                unreachable!()
            };
            let BodyRead::Reading { decoder, interim } = &mut exchange.body else {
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
                    *interim = ContinueState::BodyStarted;
                    Ok(ServerEvent::Body(self.buf.range(start, start + n)))
                }
                Step::Trailers => {
                    drop_forbidden_trailers(self.buf.unread(), &mut self.trailers.fields);
                    if self.trailers.fields.is_empty() {
                        // Nothing left to report: the next step ends the body.
                        continue;
                    }
                    Ok(ServerEvent::Trailers(Headers::new(
                        self.buf.unread(),
                        &self.trailers.fields,
                    )))
                }
                Step::Done => {
                    exchange.body = BodyRead::Complete;
                    Ok(ServerEvent::RequestEnd)
                }
                Step::NeedMore => Ok(self.need_input()),
            };
        }
    }

    fn fail(&mut self, e: PeerError) -> PeerError {
        // Read the method while the failed head is pinned.
        let method = match &self.state {
            RequestPhase::Active(exchange) => exchange.info.method,
            _ => {
                let line = Span::new(0, self.scanner.start_line());
                let line = line.get(self.buf.from(self.buf.pin()));
                find_byte(b' ', line).map_or(Kind::Get, |sp| Kind::from_bytes(&line[..sp]))
            }
        };
        self.state = RequestPhase::Failed { method };
        e
    }

    fn next_exchange(&mut self) {
        self.buf.wipe_consumed();
        self.buf.unpin();
        self.buf.pin_at_pos();
        self.scanner.reset();
        self.resp = ResponsePhase::Idle;
        self.state = RequestPhase::Head;
    }

    /// The current request's head, from its arrival until the `poll` after
    /// its response is finished (still available after an upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"PUT /f HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nz");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// assert_eq!(conn.request().unwrap().path(), "/f");
    /// ```
    #[must_use]
    pub fn request(&self) -> Option<RequestHead<'_>> {
        let info = match &self.state {
            RequestPhase::Active(exchange) => &exchange.info,
            RequestPhase::Upgraded(info, _) => info,
            _ => return None,
        };
        Some(RequestHead::new(
            self.buf.from(self.buf.pin()),
            &self.scanner.fields,
            info,
        ))
    }

    /// Whether a `101 Switching Protocols` (or a 2xx to `CONNECT`) was sent
    /// and the connection now belongs to another protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!straumr_http_core::ServerConn::new().is_upgraded());
    /// ```
    #[must_use]
    pub fn is_upgraded(&self) -> bool {
        matches!(self.state, RequestPhase::Upgraded(..))
    }

    /// Whether a response with this status would give the connection to another protocol, if it
    /// may be sent at all: a 101, or a 2xx to a `CONNECT`, also to one that was refused with a
    /// parse error. Ask before the response is written if there may be nobody to take the
    /// connection over. Whether it may be sent is for [`prepare_response`](Self::prepare_response)
    /// to say.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, ServerConn};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n");
    /// conn.poll().unwrap();
    /// assert!(conn.would_hand_off(FinalStatus::OK));
    /// assert!(!conn.would_hand_off(FinalStatus::FORBIDDEN));
    /// ```
    #[must_use]
    pub fn would_hand_off(&self, status: crate::FinalStatus) -> bool {
        let kind = response_kind(self.answer_method(), status.as_status());
        matches!(kind, ResponseKind::HandOff(_))
    }

    /// Input that has arrived and that the connection has not taken yet: after
    /// [`ServerEvent::Upgraded`], the first bytes of the new protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n\x81\x00");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::RequestEnd));
    /// conn.respond(&Response::switching_protocols("x"), &mut Vec::new()).unwrap();
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Upgraded));
    /// assert_eq!(conn.remaining_input(), b"\x81\x00");
    /// ```
    #[must_use]
    pub fn remaining_input(&self) -> &[u8] {
        self.buf.unread()
    }

    /// Writes `response` for the current request into `out`.
    ///
    /// The returned [`BodyPlan`] says what is left: [`BodyPlan::None`] when
    /// `out` holds the whole response (a full body, or any answer without
    /// content: `HEAD`, 1xx, 204, 304, an upgrade), and [`BodyPlan::Stream`]
    /// for a streamed body ([`Response::chunked`],
    /// [`Response::content_length`]) that still has content to send. Pass
    /// its token to [`send_body`](Self::send_body) and [`end_body`](Self::end_body).
    /// For `HEAD` the framing fields of the body are written but the plan is
    /// `None`, and body calls are refused. A response that says nothing of a
    /// body has none to write there, see [`Response::new`].
    /// Started before the request body was read, either kind is the last
    /// thing on the connection: to use the body, read it first.
    /// After a parse error, one response may still be sent; it is marked
    /// `connection: close`.
    ///
    /// # Errors
    ///
    /// - the first error recorded by the [`Response`] builder;
    /// - [`UsageError::BodyNotAllowed`] for a body on 1xx, 204, 304, 101, or a
    ///   2xx to `CONNECT`, and for a 205 declared as anything but empty (a
    ///   [`Response::content_length`] of zero is), chunked included;
    /// - [`UsageError::UpgradeNotOffered`] for a 101 whose protocol the
    ///   request's `Upgrade` field did not offer;
    /// - [`UsageError::InvalidState`] when there is no request to answer, a
    ///   response was already started, a 101 does not answer a complete
    ///   upgrade request, or a 2xx answers a `CONNECT` that was refused with a
    ///   parse error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// conn.respond(&Response::text(straumr_http_core::FinalStatus::OK, "hello"), &mut out).unwrap();
    /// // HEAD: the length is announced, the body is not sent.
    /// assert!(out.windows(17).any(|w| w == b"content-length: 5"));
    /// assert!(out.ends_with(b"\r\n\r\n"));
    /// ```
    pub fn respond(
        &mut self,
        response: &Response,
        out: &mut Vec<u8>,
    ) -> Result<BodyPlan, UsageError> {
        self.respond_dated(response, None, out)
    }

    /// As [`respond`](Self::respond), adding `date: <date>` unless the
    /// response set its own `date` field. Keep a
    /// [`DateCache`](crate::DateCache) per driver thread and pass
    /// `cache.update(now)`: the value is reformatted once per second, not
    /// once per response.
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{DateCache, Response, ServerConn, ServerEvent};
    ///
    /// let mut dates = DateCache::new();
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// conn.respond_with_date(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT), dates.update(784_111_777), &mut out)?;
    /// assert!(out.windows(35).any(|w| w == b"date: Sun, 06 Nov 1994 08:49:37 GMT"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn respond_with_date(
        &mut self,
        response: &Response,
        date: &HttpDate,
        out: &mut Vec<u8>,
    ) -> Result<BodyPlan, UsageError> {
        self.respond_dated(response, Some(date.as_bytes()), out)
    }

    /// As [`respond`](Self::respond), but writes only the head: for a
    /// full-body response the caller then sends
    /// [`Response::body_bytes`] itself, so head and body can leave in one
    /// vectored write (`write_vectored`) without the body being copied into
    /// `out`. The returned [`BodyPlan`] says what follows:
    ///
    /// - [`BodyPlan::Raw`]: send the body bytes, exactly as they are, right
    ///   after the head; the response already counts as sent.
    /// - [`BodyPlan::None`]: nothing (an empty body, `HEAD` whatever body
    ///   the response declares, 1xx, 204, 304, a tunnel); the response is
    ///   complete.
    /// - [`BodyPlan::Stream`]: a streamed response; continue with
    ///   [`send_body`](Self::send_body) and [`end_body`](Self::end_body).
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond); nothing is written on error.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let response = Response::new(straumr_http_core::FinalStatus::OK).body(vec![b'x'; 64 * 1024]);
    /// let mut head = Vec::new();
    /// let plan = conn.respond_head_only(&response, &mut head)?;
    /// assert_eq!(plan, BodyPlan::Raw);
    /// assert!(head.ends_with(b"content-length: 65536\r\n\r\n"));
    /// // Send `head` and `response.body_bytes()` together, e.g. with
    /// // `std::io::Write::write_vectored`.
    /// assert_eq!(response.body_bytes().map(<[u8]>::len), Some(64 * 1024));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn respond_head_only(
        &mut self,
        response: &Response,
        out: &mut Vec<u8>,
    ) -> Result<BodyPlan, UsageError> {
        self.start_response(response, None, out)
    }

    /// Checks everything about `response` that could refuse it, and holds the
    /// connection until the head is [committed](PreparedResponse::commit) or
    /// the preparation is dropped. Nothing is written and the connection does
    /// not change before the commit, which cannot fail. For a driver that has
    /// something to do only if the response will go out, and that may then
    /// still decide on another one: reserve a worker, say, or run a producer.
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, FinalStatus, Response, ServerConn, ServerEvent, UsageError};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let bad = Response::new(FinalStatus::OK).header("a b", "x").chunked();
    /// assert_eq!(conn.prepare_response(&bad).err(), Some(UsageError::InvalidHeaderName));
    ///
    /// let stream = Response::new(FinalStatus::OK).chunked();
    /// assert!(conn.prepare_response(&stream)?.streams());
    /// // Nobody can write that body after all, so say so instead.
    /// let busy = Response::new(FinalStatus::SERVICE_UNAVAILABLE);
    /// let mut out = Vec::new();
    /// assert_eq!(conn.prepare_response(&busy)?.commit(None, &mut out), BodyPlan::None);
    /// assert!(out.starts_with(b"HTTP/1.1 503 "));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn prepare_response<'a>(
        &'a mut self,
        response: &'a Response,
    ) -> Result<PreparedResponse<'a>, UsageError> {
        let plan = self.plan_response(response)?;
        Ok(PreparedResponse {
            conn: self,
            response,
            plan,
        })
    }

    /// Writes an interim (1xx) response other than `100` and `101`, for
    /// example `103 Early Hints` with `link` fields, before the final
    /// response. It may be sent more than once, for any request method,
    /// at any point before the final response starts (RFC 9110 section
    /// 15.2), but never to an HTTP/1.0 client. Only the status and the
    /// fields are written; an interim response has no body and does not
    /// change the connection.
    ///
    /// # Errors
    ///
    /// The first builder error, or [`UsageError::BodyNotAllowed`]
    /// for a body; [`UsageError::InterimNotAllowed`] for an HTTP/1.0 request
    /// or once the final response has started; [`UsageError::InvalidState`]
    /// when there is no request (or after a parse error, an upgrade, or the
    /// end of the connection).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let hints = Response::informational(straumr_http_core::InterimStatus::EARLY_HINTS).header("link", "</style.css>; rel=preload; as=style");
    /// conn.send_informational(&hints, &mut out)?;
    /// conn.respond(&Response::text(straumr_http_core::FinalStatus::OK, "page"), &mut out)?;
    /// assert!(out.starts_with(b"HTTP/1.1 103 Early Hints\r\nlink: </style.css>"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn send_informational(
        &mut self,
        interim: &Response<crate::InterimStatus>,
        out: &mut Vec<u8>,
    ) -> Result<(), UsageError> {
        if let Some(e) = interim.error() {
            return Err(e);
        }
        let status = interim.status();
        if !interim.body.bytes().is_some_and(<[u8]>::is_empty) {
            return Err(UsageError::BodyNotAllowed);
        }
        let RequestPhase::Active(exchange) = &mut self.state else {
            return Err(UsageError::InvalidState(
                crate::InvalidState::InterimNeedsRequest,
            ));
        };
        if exchange.info.version != Version::Http11 || self.resp != ResponsePhase::Idle {
            return Err(UsageError::InterimNotAllowed);
        }
        write_status_line(out, status.as_status());
        out.extend_from_slice(interim.fields());
        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// Stops (`false`) or allows (`true`) keep-alive. With `false` the
    /// current response, or the next one if it has not started, carries
    /// `connection: close`, and the connection ends after it: the gentlest
    /// way to shed load or to cap requests per connection. If the current
    /// response has already been written, the connection ends after it.
    /// `true` cannot keep open a connection the protocol requires to close
    /// (the client asked, or body bytes were left unread). A `101` or a 2xx
    /// to `CONNECT` hands the connection over regardless.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// conn.set_keep_alive(false);
    /// let mut out = Vec::new();
    /// conn.respond(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT), &mut out).unwrap();
    /// assert!(out.windows(17).any(|w| w == b"connection: close"));
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Closed));
    /// ```
    pub fn set_keep_alive(&mut self, keep: bool) {
        self.allow_keep_alive = keep;
        if !keep
            && self.resp != ResponsePhase::Idle
            && let RequestPhase::Active(exchange) = &mut self.state
        {
            exchange.persistence = exchange.persistence.restrict(CloseReason::Disabled);
        }
    }

    /// The current exchange's disposition, including local restrictions
    /// from [`set_keep_alive`](Self::set_keep_alive). The request sets the
    /// initial policy. An error or the response may still change it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// assert!(conn.persistence().is_keep_alive());
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// assert!(!conn.persistence().is_keep_alive());
    /// ```
    #[must_use]
    pub fn persistence(&self) -> Persistence {
        let persistence = match &self.state {
            RequestPhase::Preface | RequestPhase::Head => Persistence::KeepAlive,
            RequestPhase::Active(exchange) => exchange.persistence,
            RequestPhase::Failed { .. } => Persistence::CloseAfter(CloseReason::Failed),
            RequestPhase::Closed(persistence) => *persistence,
            RequestPhase::Upgraded(_, transition) => Persistence::HandOff(*transition),
        };
        if self.allow_keep_alive {
            persistence
        } else {
            persistence.restrict(CloseReason::Disabled)
        }
    }

    /// The number of responses completed on this connection (when the head
    /// is written, unless its plan is [`BodyPlan::Stream`], and then at
    /// `end_body`), so a driver can
    /// cap requests per connection.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// assert_eq!(conn.requests_served(), 0);
    /// conn.respond(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT), &mut Vec::new()).unwrap();
    /// assert_eq!(conn.requests_served(), 1);
    /// ```
    #[must_use]
    pub fn requests_served(&self) -> u64 {
        self.requests_served
    }

    /// The connection's phase, for header-read, request, and response
    /// deadlines. [`Progress::Head`] starts at the first byte of a request,
    /// polled for or not, so a pipelined one follows a finished response at
    /// once, and idle keep-alive time (`Idle`) is never counted against a request.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, Progress, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Body(_)));
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
    /// assert_eq!(conn.progress(), Progress::Body);
    /// let _ = conn.feed(b"cd");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// assert_eq!(conn.progress(), Progress::AwaitingResponse);
    /// let plan = conn.respond(&Response::new(straumr_http_core::FinalStatus::OK).chunked(), &mut Vec::new()).unwrap();
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// assert_eq!(conn.progress(), Progress::WritingBody);
    /// conn.end_body(token, &mut Vec::new()).unwrap();
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// ```
    #[must_use]
    pub fn progress(&self) -> Progress {
        match (&self.state, self.resp) {
            (_, ResponsePhase::Streaming { .. }) => Progress::WritingBody,
            (RequestPhase::Preface | RequestPhase::Head, _) => {
                if self.scanner.begun(self.buf.from(self.buf.pin())) {
                    Progress::Head
                } else {
                    Progress::Idle
                }
            }
            (RequestPhase::Active(exchange), ResponsePhase::Sent) => {
                if !self.persistence().is_keep_alive() {
                    return Progress::Closed;
                }
                // The scanner still has the finished request.
                if HeadScanner::new().begun(self.behind(exchange)) {
                    Progress::Head
                } else {
                    Progress::Idle
                }
            }
            (RequestPhase::Active(exchange), _) if !exchange.read() => Progress::Body,
            (RequestPhase::Active(_) | RequestPhase::Failed { .. }, _) => {
                Progress::AwaitingResponse
            }
            (RequestPhase::Upgraded(..), _) => Progress::Upgraded,
            (RequestPhase::Closed(_), _) => Progress::Closed,
        }
    }

    /// What has arrived behind the request of `exchange`, and behind a trailer
    /// section of its that is still to be reported.
    fn behind(&self, exchange: &Exchange) -> &[u8] {
        let trailers = match &exchange.body {
            BodyRead::Reading { decoder, .. } => decoder.trailer_len(),
            BodyRead::Complete => 0,
        };
        self.buf.unread().get(trailers..).unwrap_or(&[])
    }

    /// The [`progress`](Self::progress) there would be if `more` had been fed
    /// as well. For a driver that has read ahead what the input buffer has no
    /// room for, and must not take the connection for idle over it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Progress, ServerConn};
    ///
    /// let mut conn = ServerConn::new();
    /// // Half an empty line asks for nothing yet.
    /// let _ = conn.feed(b"\r");
    /// assert_eq!(conn.progress_with(b"\n\r\n"), Progress::Idle);
    /// assert_eq!(conn.progress_with(b"\nGET"), Progress::Head);
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// ```
    #[must_use]
    pub fn progress_with(&self, more: &[u8]) -> Progress {
        let progress = self.progress();
        if progress != Progress::Idle {
            return progress;
        }
        // Whole empty lines, and then maybe the CR of another.
        let input = match &self.state {
            RequestPhase::Active(exchange) => self.behind(exchange),
            _ => self.buf.from(self.buf.pin()),
        };
        let rest = match (input.last(), more) {
            (_, []) => return progress,
            (Some(b'\r'), [b'\n', rest @ ..]) => rest,
            (Some(b'\r'), _) => return Progress::Head,
            _ => more,
        };
        if HeadScanner::new().begun(rest) {
            Progress::Head
        } else {
            progress
        }
    }

    /// When `true`, a request's trailer fields are kept (bounded by
    /// [`Limits::max_trailer_fields`] and [`Limits::max_trailer_bytes`]) and
    /// reported as [`ServerEvent::Trailers`] just before
    /// [`ServerEvent::RequestEnd`]. When `false` (the default) they are
    /// validated and discarded. Trailers never change how a message is
    /// framed either way.
    ///
    /// The setting when the section completes applies to every field in it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// conn.set_report_trailers(true);
    /// let _ = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nDigest: sha-256=x\r\n\r\n");
    /// let mut digest = None;
    /// loop {
    ///     match conn.poll().unwrap() {
    ///         ServerEvent::Trailers(t) => digest = t.clone().find(|(n, _)| n.eq_ignore_ascii_case("digest")).map(|(_, v)| v.to_vec()),
    ///         ServerEvent::RequestEnd => break,
    ///         _ => {}
    ///     }
    /// }
    /// assert_eq!(digest.as_deref(), Some(&b"sha-256=x"[..]));
    /// ```
    pub fn set_report_trailers(&mut self, report: bool) {
        self.trailer_mode = TrailerMode::reporting(report);
    }

    /// Returns the connection to its initial state for a new socket,
    /// keeping the buffer and field-index allocations (and the limits,
    /// [`set_report_trailers`](Self::set_report_trailers), and
    /// [`set_wipe`](Self::set_wipe) settings). Everything per connection
    /// starts over: buffered input, the request in progress, keep-alive
    /// (allowed again), and the request count. With wiping on, the whole
    /// buffer is zeroed first.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Progress, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /next");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// conn.reset(); // the socket closed; reuse the object for the next one
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// assert!(conn.remaining_input().is_empty());
    /// ```
    pub fn reset(&mut self) {
        self.buf.reset();
        self.buf.pin_at_pos();
        self.scanner.reset();
        self.trailers.reset();
        self.state = RequestPhase::Preface;
        self.resp = ResponsePhase::Idle;
        self.allow_keep_alive = true;
        self.requests_served = 0;
    }

    /// Gives the input buffer's storage back (for a pool), wiped first when
    /// [`set_wipe`](Self::set_wipe) is on.
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_http_core::ServerConn::new();
    /// assert_eq!(conn.into_buffer().capacity(), 0); // nothing was ever buffered
    /// ```
    #[must_use]
    pub fn into_buffer(mut self) -> Vec<u8> {
        self.buf.take_storage()
    }

    /// Frees the input buffer and the field indexes while the connection is
    /// idle between requests with nothing buffered, so thousands of idle
    /// keep-alive connections cost only their struct size. Returns whether
    /// memory was released; the next input allocates again. Empty lines that
    /// [`poll`](Self::poll) has seen do not stand in the way. Half of one costs
    /// an allocation of one byte.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
    /// assert!(!conn.shrink_idle()); // a request is in progress
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::RequestEnd));
    /// conn.respond(&Response::new(straumr_http_core::FinalStatus::NO_CONTENT), &mut Vec::new()).unwrap();
    /// assert!(matches!(conn.poll().unwrap(), ServerEvent::NeedInput));
    /// assert!(conn.shrink_idle());
    /// ```
    pub fn shrink_idle(&mut self) -> bool {
        self.shrink_idle_above(0)
    }

    /// Release idle storage if the input allocation exceeds `retained_bytes`.
    /// Buffered requests, and input that has not been polled for, are kept
    /// regardless of their size.
    pub fn shrink_idle_above(&mut self, retained_bytes: usize) -> bool {
        // The start of an empty line is all that polling leaves of an idle
        // connection's input.
        if !matches!(self.buf.unread(), [] | [b'\r'])
            || self.progress() != Progress::Idle
            || !matches!(self.state, RequestPhase::Head | RequestPhase::Preface)
        {
            return false;
        }
        if self.buf.storage_capacity() <= retained_bytes {
            return false;
        }
        self.buf.unpin();
        let freed = self.buf.shrink();
        self.buf.pin_at_pos();
        if freed {
            self.scanner.fields = Vec::new();
            self.trailers.fields = Vec::new();
        }
        freed
    }

    /// When `true`, the bytes of every finished request (head, body, and
    /// framing) are zeroed before the buffer is reused, stale copies left by
    /// compaction and the old block left by growth are zeroed, and the whole
    /// buffer is zeroed on
    /// [`reset`](Self::reset), [`into_buffer`](Self::into_buffer), and drop,
    /// so credentials do not linger in memory between requests. Costs
    /// another pass over each request's bytes. Off by default.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::ServerConn::new();
    /// conn.set_wipe(true);
    /// ```
    pub fn set_wipe(&mut self, wipe: bool) {
        self.buf.set_wipe(wipe);
    }

    #[inline]
    pub(crate) fn respond_dated<O: Output + ?Sized>(
        &mut self,
        response: &Response,
        date: Option<&[u8]>,
        out: &mut O,
    ) -> Result<BodyPlan, UsageError> {
        let plan = self.start_response(response, date, out)?;
        if plan == BodyPlan::Raw {
            if let OutBody::Full(body) = &response.body {
                out.put(body);
            }
            // The body is in `out`: nothing is left for the caller.
            return Ok(BodyPlan::None);
        }
        Ok(plan)
    }

    /// The method a response answers: the request's, for a failed head that of
    /// its request line, and `GET` if there was none.
    fn answer_method(&self) -> Kind {
        match &self.state {
            RequestPhase::Active(exchange) => exchange.info.method,
            RequestPhase::Upgraded(info, _) => info.method,
            RequestPhase::Failed { method } => *method,
            _ => Kind::Get,
        }
    }

    fn response_version(&self) -> Result<Version, UsageError> {
        match (&self.state, self.resp) {
            (RequestPhase::Active(exchange), ResponsePhase::Idle) => Ok(exchange.info.version),
            (RequestPhase::Failed { .. }, ResponsePhase::Idle) => Ok(Version::Http11),
            (RequestPhase::Head | RequestPhase::Preface, _) => {
                Err(UsageError::InvalidState(crate::InvalidState::NoRequest))
            }
            (RequestPhase::Upgraded(..) | RequestPhase::Closed(_), _) => Err(
                UsageError::InvalidState(crate::InvalidState::ConnectionGone),
            ),
            _ => Err(UsageError::InvalidState(
                crate::InvalidState::AlreadyResponding,
            )),
        }
    }

    fn response_persistence(
        &self,
        kind: ResponseKind,
        upgrade: Option<&[u8]>,
        close: bool,
    ) -> Result<Persistence, UsageError> {
        if let ResponseKind::HandOff(transition) = kind {
            let complete = matches!(&self.state, RequestPhase::Active(exchange)
                if exchange.read() && (exchange.info.upgrade || exchange.info.method == Kind::Connect));
            if !complete || (transition == HandOff::Upgrade && upgrade.is_none()) {
                return Err(UsageError::InvalidState(
                    crate::InvalidState::IncompleteUpgrade,
                ));
            }
            if transition == HandOff::Upgrade
                && !upgrade.is_some_and(|p| self.request().is_some_and(|r| r.offers(p)))
            {
                return Err(UsageError::UpgradeNotOffered);
            }
            Ok(Persistence::HandOff(transition))
        } else if close {
            Ok(self.persistence().restrict(CloseReason::Connection))
        } else if matches!(&self.state, RequestPhase::Active(exchange) if !exchange.read()) {
            Ok(self.persistence().restrict(CloseReason::UnreadBody))
        } else {
            Ok(self.persistence())
        }
    }

    /// Validates and writes a response head, and moves the connection to
    /// the state it implies: the one code path behind `respond`,
    /// `respond_into`, and `write_head`. Nothing is written on error.
    // Forced inline, with both its halves: with several entry points it
    // otherwise stays out of line, which measurably slows `respond`.
    #[inline(always)]
    pub(crate) fn start_response<S: HeadSource + ?Sized, O: Output + ?Sized>(
        &mut self,
        spec: &S,
        date: Option<&[u8]>,
        out: &mut O,
    ) -> Result<BodyPlan, UsageError> {
        let plan = self.plan_response(spec)?;
        Ok(self.commit_response(spec, plan, date, out))
    }

    /// Everything that can refuse a response, without touching the
    /// connection. The plan holds for as long as neither changes.
    #[inline(always)]
    fn plan_response<S: HeadSource + ?Sized>(&self, spec: &S) -> Result<HeadPlan, UsageError> {
        // Builder errors (a Response) or field errors (a borrowed head)
        // come first, as when a Response is written.
        let has_date = spec.check()?;
        let version = self.response_version()?;
        let (status, body, upgrade) = (spec.status(), spec.body(), spec.upgrade());
        // A 101 switches to the protocol. A 426 only names what the client
        // could ask for, and is an ordinary response otherwise.
        if upgrade.is_some() && status != 101 && status != 426 {
            return Err(UsageError::InvalidState(
                crate::InvalidState::UpgradeNeeds101Or426,
            ));
        }
        let kind = response_kind(self.answer_method(), status.as_status());
        let announced = body.announce(kind, status.as_status())?;
        let mut persistence = self.response_persistence(kind, upgrade, spec.close())?;
        let framing = match announced {
            Announced::Nothing => None,
            Announced::Length(n) => Some(Encoder::Length(BodyLength::new(n))),
            Announced::Unmeasured if version == Version::Http10 => {
                // HEAD ends at the blank line even without a known length.
                // Whatever else ends the connection, the driver has to know
                // that its end is still part of this reply.
                if kind == ResponseKind::Body {
                    persistence = Persistence::CloseAfter(CloseReason::UntilClose);
                }
                Some(Encoder::CloseDelimited)
            }
            Announced::Unmeasured => Some(Encoder::Chunked),
        };

        // The engine alone decides whether content follows the head. An
        // answer without content (HEAD, 1xx, 204, 304, a tunnel) keeps the
        // framing fields it declared and is complete here, so no driver runs
        // a body producer for it, and body calls after it are refused like
        // after any finished response.
        let body = match body {
            _ if kind != ResponseKind::Body => BodyPlan::None,
            OutgoingBody::Empty | OutgoingBody::Full(0) => BodyPlan::None,
            OutgoingBody::Full(_) => BodyPlan::Raw,
            OutgoingBody::Length(_) | OutgoingBody::Chunked => BodyPlan::Stream(BodyToken::issue()),
        };
        Ok(HeadPlan {
            version,
            has_date,
            framing,
            persistence,
            body,
        })
    }

    /// Writes the head `plan` was made for and moves the connection on.
    #[inline(always)]
    fn commit_response<S: HeadSource + ?Sized, O: Output + ?Sized>(
        &mut self,
        spec: &S,
        plan: HeadPlan,
        date: Option<&[u8]>,
        out: &mut O,
    ) -> BodyPlan {
        let HeadPlan {
            version,
            has_date,
            framing,
            persistence,
            body,
        } = plan;
        write_status_line(out, spec.status().as_status());
        if let Some(encoder) = framing {
            push_framing(out, encoder);
        }
        match persistence {
            Persistence::CloseAfter(_) => out.put(b"connection: close\r\n"),
            Persistence::KeepAlive if version == Version::Http10 => {
                out.put(b"connection: keep-alive\r\n");
            }
            _ => {}
        }
        if let Some(date) = date.filter(|_| !has_date) {
            write_field(out, "date", date);
        }
        spec.write_fields(out);
        out.put(b"\r\n");

        match &mut self.state {
            RequestPhase::Active(exchange) => {
                if let Some(transition) = persistence.hand_off() {
                    // A trailer section that was reported is passed over by
                    // the next poll, which will not come. It is still the
                    // request's, not input of the new protocol.
                    if let BodyRead::Reading { decoder, .. } = &exchange.body {
                        self.buf.consume(decoder.trailer_len());
                    }
                    self.state = RequestPhase::Upgraded(exchange.info, transition);
                } else {
                    exchange.persistence = persistence;
                }
            }
            RequestPhase::Failed { .. } => self.state = RequestPhase::Closed(persistence),
            _ => unreachable!("response_version checked the phase"),
        }
        if let (BodyPlan::Stream(token), Some(encoder)) = (body, framing) {
            self.resp = ResponsePhase::Streaming { token, encoder };
        } else {
            self.resp = ResponsePhase::Sent;
            self.requests_served += 1;
        }
        body
    }

    fn encoder(&mut self, token: BodyToken) -> Result<&mut Encoder, UsageError> {
        match &mut self.resp {
            ResponsePhase::Streaming {
                token: active,
                encoder,
            } if *active == token => Ok(encoder),
            _ => Err(UsageError::InvalidState(
                crate::InvalidState::InactiveResponse,
            )),
        }
    }

    /// Writes `HTTP/1.1 100 Continue` into `out`: the answer to
    /// [`RequestHead::expects_continue`](crate::RequestHead::expects_continue)
    /// that tells the client to send the body.
    ///
    /// RFC 9110 section 10.1.1 requires a server that receives
    /// `Expect: 100-continue` to send either this or a final response before
    /// waiting for the body; clients otherwise stall (curl for one second,
    /// some indefinitely). Call it after [`ServerEvent::Request`], once the
    /// head has been judged acceptable.
    ///
    /// # Errors
    ///
    /// [`UsageError::InterimNotAllowed`] for an HTTP/1.0 request (RFC 9110
    /// section 15.2 forbids any 1xx to an HTTP/1.0 client), once a body byte
    /// has been read or the whole body has arrived, once a response has
    /// started, or when `100 Continue` was already sent for this request;
    /// [`UsageError::InvalidState`] when no request is waiting for its body
    /// (none has arrived, or the connection failed, closed, or upgraded).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"PUT /f HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll()? else { unreachable!() };
    /// assert!(req.expects_continue());
    /// let mut out = Vec::new();
    /// conn.send_continue(&mut out)?;
    /// assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn send_continue(&mut self, out: &mut Vec<u8>) -> Result<(), UsageError> {
        let RequestPhase::Active(exchange) = &mut self.state else {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ContinueNeedsBody,
            ));
        };
        let BodyRead::Reading { decoder, interim } = &mut exchange.body else {
            return Err(UsageError::InterimNotAllowed);
        };
        if decoder.is_read()
            || *interim != ContinueState::Available
            || self.resp != ResponsePhase::Idle
            || exchange.info.version != Version::Http11
        {
            return Err(UsageError::InterimNotAllowed);
        }
        *interim = ContinueState::Sent;
        out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        Ok(())
    }

    /// Writes body bytes of a streamed response into `out`: only after a
    /// [`BodyPlan::Stream`] (never for `HEAD`).
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyLengthMismatch`] past the declared
    /// [`Response::content_length`], or [`UsageError::InvalidState`] when
    /// `token` does not identify the active stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /log HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&Response::new(straumr_http_core::FinalStatus::OK).chunked(), &mut out).unwrap();
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// conn.send_body(token, b"line 1\n", &mut out).unwrap();
    /// conn.end_body(token, &mut out).unwrap();
    /// assert!(out.ends_with(b"7\r\nline 1\n\r\n0\r\n\r\n"));
    /// ```
    pub fn send_body<O: Output + ?Sized>(
        &mut self,
        token: BodyToken,
        data: &[u8],
        out: &mut O,
    ) -> Result<(), UsageError> {
        self.encoder(token)?.write(data, out)
    }

    /// Ends a streamed response body (the last chunk for chunked encoding).
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyLengthMismatch`] when fewer bytes than the declared
    /// length were sent, or [`UsageError::InvalidState`] when `token` does
    /// not identify the active stream. A failed end leaves it active.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, UsageError, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&Response::new(straumr_http_core::FinalStatus::OK).content_length(3), &mut out).unwrap();
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// conn.send_body(token, b"ab", &mut out).unwrap();
    /// assert_eq!(conn.end_body(token, &mut out), Err(UsageError::BodyLengthMismatch));
    /// ```
    pub fn end_body<O: Output + ?Sized>(
        &mut self,
        token: BodyToken,
        out: &mut O,
    ) -> Result<(), UsageError> {
        self.end_body_with_trailers(token, &[], out)
    }

    /// Ends a streamed chunked body with a trailer section: the last chunk,
    /// then `trailers` as fields. Every field is validated before anything
    /// is written.
    ///
    /// Trailers are optional metadata a recipient may discard (RFC 9110
    /// section 6.5), so when the body could not be chunked (an HTTP/1.0
    /// client forced a close-delimited body), they are dropped with it and
    /// the call still succeeds: the handler
    /// does not need to know which framing the client forced.
    ///
    /// # Errors
    ///
    /// [`UsageError::TrailerNotAllowed`] for a field RFC 9110 section 6.5.1
    /// keeps out of trailers (framing, routing, authentication, request
    /// modifiers, response control, content handling: `content-length`,
    /// `host`, `authorization`, `set-cookie`, `content-type`, `date`, and
    /// others of those kinds) or for a body declared with
    /// [`Response::content_length`]; the field errors of
    /// [`Response::header`]; [`UsageError::BodyLengthMismatch`] and
    /// [`UsageError::InvalidState`] as for [`end_body`](Self::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, UsageError, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /data HTTP/1.1\r\nHost: a\r\nTE: trailers\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&Response::new(straumr_http_core::FinalStatus::OK).chunked(), &mut out)?;
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// conn.send_body(token, b"rows", &mut out)?;
    /// assert_eq!(
    ///     conn.end_body_with_trailers(token, &[("content-type", b"text/csv")], &mut out),
    ///     Err(UsageError::TrailerNotAllowed)
    /// );
    /// conn.end_body_with_trailers(token, &[("server-timing", b"db;dur=53")], &mut out)?;
    /// assert!(out.ends_with(b"4\r\nrows\r\n0\r\nserver-timing: db;dur=53\r\n\r\n"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn end_body_with_trailers<O: Output + ?Sized>(
        &mut self,
        token: BodyToken,
        trailers: &[(&str, &[u8])],
        out: &mut O,
    ) -> Result<(), UsageError> {
        let encoder = self.encoder(token)?;
        if !trailers.is_empty() && !matches!(encoder, Encoder::Chunked | Encoder::CloseDelimited) {
            return Err(UsageError::TrailerNotAllowed);
        }
        match encoder {
            Encoder::Chunked => push_last_chunk_with_trailers(out, trailers)?,
            _ => {
                check_trailers(trailers)?;
                encoder.finish(out)?;
            }
        }
        self.resp = ResponsePhase::Sent;
        self.requests_served += 1;
        Ok(())
    }
}

/// What a response turned out to mean on its connection.
#[derive(Clone, Copy)]
struct HeadPlan {
    version: Version,
    /// The response brings its own `date`.
    has_date: bool,
    /// How the content is framed, if the head says so. Content that follows
    /// is always framed.
    framing: Option<Encoder>,
    persistence: Persistence,
    body: BodyPlan,
}

/// A response that will be accepted, from
/// [`ServerConn::prepare_response`]. Dropping it leaves the connection as it
/// was, still waiting for a response.
#[must_use]
pub struct PreparedResponse<'a> {
    conn: &'a mut ServerConn,
    response: &'a Response,
    plan: HeadPlan,
}

impl PreparedResponse<'_> {
    /// Whether the caller has a body to produce after the head: the commit
    /// will return [`BodyPlan::Stream`].
    #[must_use]
    pub fn streams(&self) -> bool {
        matches!(self.plan.body, BodyPlan::Stream(_))
    }

    /// Makes this the last response of the connection, for a driver that has
    /// learned so since it was prepared. The head says so, and the connection
    /// itself knows from the commit on. A handoff to another protocol stays.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let response = Response::new(FinalStatus::NO_CONTENT);
    /// let mut out = Vec::new();
    /// let mut prepared = conn.prepare_response(&response)?;
    /// prepared.close();
    /// prepared.commit(None, &mut out);
    /// assert!(out.ends_with(b"connection: close\r\n\r\n"));
    /// assert!(!conn.persistence().is_keep_alive());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn close(&mut self) {
        self.plan.persistence = self.plan.persistence.restrict(CloseReason::Disabled);
    }

    /// Writes the head, as [`ServerConn::respond_head_only`] does, with
    /// `date`, if given, as its `date` field unless the response has its own.
    pub fn commit(self, date: Option<&HttpDate>, out: &mut Vec<u8>) -> BodyPlan {
        let date = date.map(|d| &d.as_bytes()[..]);
        self.conn
            .commit_response(self.response, self.plan, date, out)
    }
}

/// A response head to write: a [`Response`], whose fields its builder
/// already serialized and checked, or a
/// [`ResponseHeadRef`](crate::ResponseHeadRef), whose borrowed fields are
/// checked here. `start_response` is generic over it, so each source gets
/// its own compiled path with no runtime dispatch.
pub(crate) trait HeadSource {
    fn status(&self) -> crate::FinalStatus;
    fn body(&self) -> OutgoingBody;
    fn close(&self) -> bool;
    /// The protocol of a 101, or those a 426 names.
    fn upgrade(&self) -> Option<&[u8]>;
    /// Validates what the builder did not: returns whether a `date` field
    /// is set.
    fn check(&self) -> Result<bool, UsageError>;
    fn write_fields<O: Output + ?Sized>(&self, out: &mut O);
}

impl HeadSource for Response {
    #[inline]
    fn status(&self) -> crate::FinalStatus {
        Response::status(self)
    }

    #[inline]
    fn body(&self) -> OutgoingBody {
        self.outgoing_body()
    }

    #[inline]
    fn close(&self) -> bool {
        self.close
    }

    #[inline]
    fn upgrade(&self) -> Option<&[u8]> {
        self.upgrade_protocol()
    }

    #[inline]
    fn check(&self) -> Result<bool, UsageError> {
        match self.error() {
            Some(e) => Err(e),
            None => Ok(self.has_date),
        }
    }

    #[inline]
    fn write_fields<O: Output + ?Sized>(&self, out: &mut O) {
        out.put(self.fields());
    }
}

impl HeadSource for ResponseHeadRef<'_> {
    #[inline]
    fn status(&self) -> crate::FinalStatus {
        self.status
    }

    #[inline]
    fn body(&self) -> OutgoingBody {
        self.body
    }

    #[inline]
    fn close(&self) -> bool {
        self.close
    }

    #[inline]
    fn upgrade(&self) -> Option<&[u8]> {
        self.upgrade.map(str::as_bytes)
    }

    fn check(&self) -> Result<bool, UsageError> {
        if let Some(protocol) = self.upgrade {
            if self.status == 426 {
                check_advertised_protocols(protocol.as_bytes())?;
            } else {
                check_upgrade_protocol(protocol.as_bytes())?;
            }
        }
        let mut has_date = false;
        for &(name, value) in self.fields {
            has_date |= check_response_field(name, value)?;
        }
        Ok(has_date)
    }

    fn write_fields<O: Output + ?Sized>(&self, out: &mut O) {
        if let Some(protocol) = self.upgrade {
            // The same lines, in the same place, as
            // Response::switching_protocols and upgrade_required write.
            write_field(out, "connection", b"upgrade");
            write_field(out, "upgrade", protocol.as_bytes());
        }
        for &(name, value) in self.fields {
            write_field(out, name, value);
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn events(conn: &mut ServerConn) -> Vec<String> {
        let mut log = Vec::new();
        loop {
            match conn.poll() {
                Ok(ServerEvent::Request(r)) => log.push(format!("req {}", r.target())),
                Ok(ServerEvent::Body(b)) => log.push(format!("body {}", b.len())),
                Ok(ServerEvent::RequestEnd) => {
                    log.push("end".into());
                    return log;
                }
                Ok(other) => {
                    log.push(format!("{other:?}"));
                    return log;
                }
                Err(e) => {
                    log.push(format!("err {e:?}"));
                    return log;
                }
            }
        }
    }

    #[test]
    fn test_early_response_closes_connection() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nab");
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        let mut out = Vec::new();
        conn.respond(
            &Response::new(crate::FinalStatus::CONTENT_TOO_LARGE),
            &mut out,
        )
        .unwrap();
        assert!(out.windows(17).any(|w| w == b"connection: close"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }

    /// A streamed response started before the body was read ends the reading:
    /// whatever has arrived since, the next thing to do is finish it.
    #[test]
    fn test_early_streamed_response_asks_for_no_input() {
        for (framing, rest) in [
            ("Expect: 100-continue\r\nContent-Length: 1", ""),
            ("Content-Length: 1", "x"),
            ("Content-Length: 1", "eof"),
            ("Transfer-Encoding: chunked", "not a chunk\r\n"),
        ] {
            let mut conn = ServerConn::new();
            let head = format!("POST /up HTTP/1.1\r\nHost: a\r\n{framing}\r\n\r\n");
            let _taken = conn.feed(head.as_bytes());
            assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
            let mut out = Vec::new();
            let BodyPlan::Stream(token) = conn
                .respond(
                    &Response::new(crate::FinalStatus::CONTENT_TOO_LARGE).content_length(2),
                    &mut out,
                )
                .unwrap()
            else {
                panic!("expected stream")
            };
            assert!(out.windows(17).any(|w| w == b"connection: close"));
            if rest == "eof" {
                conn.feed_eof();
            } else {
                let _taken = conn.feed(rest.as_bytes());
            }
            assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
            assert_eq!(conn.progress(), Progress::WritingBody);
            assert_eq!(conn.request().map(|r| r.path()), Some("/up"));
            conn.send_body(token, b"n", &mut out).unwrap();
            // A refused end leaves the response unfinished.
            assert_eq!(
                conn.end_body(token, &mut out),
                Err(UsageError::BodyLengthMismatch)
            );
            assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
            conn.send_body(token, b"o", &mut out).unwrap();
            conn.end_body(token, &mut out).unwrap();
            assert!(out.ends_with(b"\r\n\r\nno"));
            assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
            assert_eq!(conn.progress(), Progress::Closed);
        }
    }

    /// The last chunk's data is not the end of the body: its terminator may
    /// be buffered, but it has not been read.
    #[test]
    fn test_streamed_response_before_the_last_chunk_abandons_the_body() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
        );
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        assert!(matches!(conn.poll(), Ok(ServerEvent::Body(b"x"))));
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn
            .respond(&Response::new(crate::FinalStatus::OK).chunked(), &mut out)
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        conn.end_body(token, &mut out).unwrap();
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }

    /// With the body read (or absent), a stream does not hide the end of the
    /// request, and the connection stays open.
    #[test]
    fn test_streamed_response_after_the_body_still_reports_the_request_end() {
        for wire in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx",
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nT: 1\r\n\r\n",
        ] {
            let mut conn = ServerConn::new();
            conn.set_report_trailers(true);
            let _taken = conn.feed(wire);
            while !matches!(&conn.state, RequestPhase::Active(exchange) if exchange.read()) {
                let _ = conn.poll().unwrap();
            }
            let mut out = Vec::new();
            let BodyPlan::Stream(token) = conn
                .respond(&Response::new(crate::FinalStatus::OK).chunked(), &mut out)
                .unwrap()
            else {
                panic!("expected stream")
            };
            assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
            assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
            conn.end_body(token, &mut out).unwrap();
            assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
        }
    }

    #[test]
    fn test_streamed_error_response_is_awaited_before_closing() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n");
        assert_eq!(conn.poll().unwrap_err(), PeerError::ObsFold);
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn
            .respond(
                &Response::new(crate::FinalStatus::BAD_REQUEST).chunked(),
                &mut out,
            )
            .unwrap()
        else {
            panic!("expected stream")
        };
        assert!(matches!(conn.poll(), Ok(ServerEvent::AwaitingResponse)));
        conn.end_body(token, &mut out).unwrap();
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }

    /// Empty lines are let go of when they are read: they hold no memory of an
    /// idle connection, are wiped like any request, and are not in the head.
    #[test]
    fn test_empty_lines_are_let_go_of() {
        for wipe in [false, true] {
            let mut conn = ServerConn::new();
            conn.set_wipe(wipe);
            let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            assert_eq!(conn.feed(head), head.len());
            assert_eq!(events(&mut conn), vec!["req /", "end"]);
            conn.respond(
                &Response::new(crate::FinalStatus::NO_CONTENT),
                &mut Vec::new(),
            )
            .unwrap();
            for (line, unread) in [(&b"\r\n"[..], 0), (b"\r", 1)] {
                assert_eq!(conn.feed(line), line.len());
                assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
                assert_eq!(conn.remaining_input().len(), unread);
                assert_eq!(conn.buf.pin(), conn.buf.pos());
                conn.scanner.fields.reserve(1);
                conn.trailers.fields.reserve(1);
                assert!(conn.shrink_idle());
                assert_eq!(conn.buf.storage_capacity(), unread);
                assert_eq!(conn.scanner.fields.capacity(), 0);
                assert_eq!(conn.trailers.fields.capacity(), 0);
            }
            assert_eq!(conn.feed(b"\n"), 1);
            assert_eq!(conn.feed(head), head.len());
            let Ok(ServerEvent::Request(request)) = conn.poll() else {
                panic!("a request");
            };
            assert_eq!(request.raw().bytes(), head);
            let gone = if wipe { b"\0\0" } else { b"\r\n" };
            assert_eq!(conn.buf.range(0, 2), gone);
        }
    }

    /// Serves `wire`, checking that a parser asking for input has room for
    /// it; with `eager`, also reads whatever fits after every event.
    /// Returns the number of requests and of body bytes.
    fn serve(conn: &mut ServerConn, mut wire: &[u8], eager: bool) -> (usize, usize) {
        let (mut requests, mut body) = (0, 0);
        loop {
            let waiting = match conn.poll().unwrap() {
                ServerEvent::RequestEnd => {
                    requests += 1;
                    conn.respond(
                        &Response::new(crate::FinalStatus::NO_CONTENT),
                        &mut Vec::new(),
                    )
                    .unwrap();
                    false
                }
                ServerEvent::Body(b) => {
                    body += b.len();
                    false
                }
                ServerEvent::NeedInput => true,
                _ => false,
            };
            if waiting && wire.is_empty() {
                return (requests, body);
            }
            if waiting || eager {
                let spare = conn.read_buf();
                assert!(!waiting || !spare.is_empty(), "no room for input");
                let n = spare.len().min(wire.len());
                spare[..n].copy_from_slice(&wire[..n]);
                conn.commit(n);
                wire = &wire[n..];
            }
        }
    }

    /// Reading after every event must not move the window once per event:
    /// compaction copies at most what has been consumed.
    #[test]
    fn test_eager_reads_copy_no_more_than_the_input() {
        let mut chunks =
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        chunks.extend(b"1\r\nx\r\n".repeat(50_000));
        chunks.extend_from_slice(b"0\r\n\r\n");
        let requests = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(10_000);
        for wipe in [false, true] {
            for (wire, served) in [(&chunks, (1, 50_000)), (&requests, (10_000, 0))] {
                let mut conn = ServerConn::new();
                conn.set_wipe(wipe);
                assert_eq!(serve(&mut conn, wire, true), served);
                let cap = conn.limits.buffer_capacity();
                assert!(conn.buf.compacted > 0, "the buffer never filled");
                assert!(conn.buf.compacted <= wire.len(), "{}", conn.buf.compacted);
                assert!(conn.buf.regrown < cap, "{}", conn.buf.regrown);
            }
        }
    }

    /// The compaction that frees less than it moves: a 22 KiB head and 11 KiB
    /// of an unfinished trailer section behind 31 KiB of finished requests.
    /// Both are copied once.
    #[test]
    fn test_waiting_parser_gets_room_for_one_copy_of_head_and_partial_trailers() {
        const KIB: usize = 1024;
        let padded = |start: &str, end: &str, len: usize| {
            let pad = len - start.len() - end.len();
            format!("{start}{}{end}", "p".repeat(pad))
        };
        let mut wire = padded("GET /", " HTTP/1.1\r\nHost: a\r\n\r\n", KIB).repeat(31);
        wire.push_str(&padded("POST /", " HTTP/1.1\r\n", 7 * KIB));
        wire.push_str(&padded("A: ", "\r\n", 7 * KIB));
        wire.push_str(&padded("B: ", "\r\n", 7 * KIB));
        wire.push_str(&padded(
            "Host: a\r\nTransfer-Encoding: chunked\r\nC: ",
            "\r\n\r\n",
            KIB,
        ));
        wire.push_str("0\r\n");
        assert_eq!(wire.len(), 53 * KIB + 3);
        let unfinished = 11 * KIB - 3;
        for _ in 0..15 {
            wire.push_str(&padded("T: ", "\r\n", KIB));
        }
        wire.push_str("\r\n");
        wire.push_str("GET / HTTP/1.1\r\nHost: a\r\n\r\n");

        // Storage of full size, so the first read ends inside the trailers.
        let mut conn = ServerConn::with_buffer(Vec::with_capacity(64 * KIB), Limits::new());
        let (first, rest) = wire.as_bytes().split_at(64 * KIB);
        assert_eq!(conn.feed(first), first.len());
        for _ in 0..31 {
            assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
            assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
            conn.respond(
                &Response::new(crate::FinalStatus::NO_CONTENT),
                &mut Vec::new(),
            )
            .unwrap();
        }
        // It does not pay yet, and nobody is waiting.
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
        assert!(conn.read_buf().is_empty());
        assert_eq!(conn.buf.compacted, 0);
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
        assert_eq!(conn.read_buf().len(), 31 * KIB + 3);
        assert_eq!(conn.buf.compacted, 22 * KIB + unfinished);
        assert_eq!(serve(&mut conn, rest, true), (2, 0));
        assert_eq!(conn.buf.compacted, 22 * KIB + unfinished);
    }

    /// A parser asking for input finds room under every shape of limits, from
    /// any storage, and the same requests come out.
    #[test]
    fn test_need_input_always_has_room() {
        let minimal = b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n".repeat(2_000);
        let long_target = format!(
            "GET /{} HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
            "p".repeat(900_000)
        )
        .repeat(5);
        let mut long_trailers = Vec::new();
        for _ in 0..20 {
            long_trailers.extend_from_slice(
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n0\r\n",
            );
            for _ in 0..30 {
                long_trailers.extend_from_slice(b"T: ");
                long_trailers.extend(std::iter::repeat_n(b't', 1000));
                long_trailers.extend_from_slice(b"\r\n");
            }
            long_trailers.extend_from_slice(b"\r\n");
        }
        let tiny = Limits::new()
            .try_with_max_start_line(16)
            .unwrap()
            .try_with_max_header_bytes(26)
            .unwrap();
        let cases = [
            (&minimal[..], tiny, (2_000, 0)),
            (
                &minimal[..],
                Limits::new().try_with_max_head_bytes(42).unwrap(),
                (2_000, 0),
            ),
            (
                long_target.as_bytes(),
                Limits::new()
                    .try_with_max_start_line(1 << 20)
                    .unwrap()
                    .try_with_max_header_bytes(26)
                    .unwrap()
                    .try_with_max_trailer_bytes(2)
                    .unwrap(),
                (5, 0),
            ),
            (
                &long_trailers[..],
                Limits::new()
                    .try_with_max_start_line(32)
                    .unwrap()
                    .try_with_max_header_bytes(64)
                    .unwrap()
                    .try_with_max_trailer_bytes(32 * 1024)
                    .unwrap(),
                (20, 60),
            ),
        ];
        for (wire, limits, served) in cases {
            for eager in [false, true] {
                for capacity in [0, 1, 5_000, 1 << 23] {
                    let mut conn = ServerConn::with_buffer(Vec::with_capacity(capacity), limits);
                    assert_eq!(serve(&mut conn, wire, eager), served);
                }
            }
        }
    }

    #[test]
    fn test_respond_after_failure_is_once_and_closes() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(conn.poll().unwrap_err(), PeerError::MissingHost);
        let mut out = Vec::new();
        conn.respond(&Response::new(crate::FinalStatus::BAD_REQUEST), &mut out)
            .unwrap();
        assert!(out.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        assert!(
            conn.respond(&Response::new(crate::FinalStatus::BAD_REQUEST), &mut out)
                .is_err()
        );
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }

    #[test]
    fn test_state_errors() {
        let mut conn = ServerConn::new();
        let token = BodyToken::issue();
        let mut out = Vec::new();
        assert!(matches!(
            conn.respond(&Response::new(crate::FinalStatus::OK), &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.send_body(token, b"x", &mut out),
            Err(UsageError::InvalidState(_))
        ));
        assert!(matches!(
            conn.end_body(token, &mut out),
            Err(UsageError::InvalidState(_))
        ));
        let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(events(&mut conn), vec!["req /", "end"]);
        assert!(crate::FinalStatus::new(99).is_none());
        assert!(crate::FinalStatus::new(100).is_none());
        assert_eq!(
            conn.respond(
                &Response::new(crate::FinalStatus::NO_CONTENT).body(&b"x"[..]),
                &mut out
            ),
            Err(UsageError::BodyNotAllowed)
        );
        assert!(matches!(
            conn.respond(&Response::switching_protocols("x"), &mut out),
            Err(UsageError::InvalidState(_))
        ));
        conn.respond(&Response::new(crate::FinalStatus::NO_CONTENT), &mut out)
            .unwrap();
        assert!(matches!(
            conn.respond(&Response::new(crate::FinalStatus::OK), &mut out),
            Err(UsageError::InvalidState(_))
        ));
    }

    #[test]
    fn test_http10_keep_alive_and_chunked_fallback() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
        assert_eq!(events(&mut conn), vec!["req /", "end"]);
        let mut out = Vec::new();
        conn.respond(&Response::text(crate::FinalStatus::OK, "x"), &mut out)
            .unwrap();
        assert!(out.windows(22).any(|w| w == b"connection: keep-alive"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));

        let _taken = conn.feed(b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(events(&mut conn), vec!["req /", "end"]);
        let mut out = Vec::new();
        let BodyPlan::Stream(token) = conn
            .respond(&Response::new(crate::FinalStatus::OK).chunked(), &mut out)
            .unwrap()
        else {
            panic!("expected stream")
        };
        conn.send_body(token, b"abc", &mut out).unwrap();
        conn.end_body(token, &mut out).unwrap();
        assert!(out.ends_with(b"\r\n\r\nabc"));
        assert!(!out.windows(17).any(|w| w == b"transfer-encoding"));
        assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
    }

    fn upgrade_request(conn: &mut ServerConn, offer: &str) {
        let msg =
            format!("GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: {offer}\r\n\r\n");
        let _taken = conn.feed(msg.as_bytes());
        assert_eq!(events(conn), vec!["req /", "end"]);
    }

    #[test]
    fn test_rewritten_upgrade_requires_both_fields_and_can_be_retried() {
        let mut conn = ServerConn::new();
        upgrade_request(&mut conn, "x");
        let mut out = Vec::new();
        for name in ["connection", "upgrade"] {
            let response = Response::switching_protocols("x").without_header(name);
            assert!(matches!(
                conn.respond(&response, &mut out),
                Err(UsageError::InvalidState(_))
            ));
            assert!(!conn.is_upgraded());
            assert!(out.is_empty());
        }
        let response = Response::new(crate::FinalStatus::NO_CONTENT)
            .header("Date", "old")
            .without_header("date");
        conn.respond_dated(&response, Some(b"replacement"), &mut out)
            .unwrap();
        assert_eq!(out, b"HTTP/1.1 204 No Content\r\ndate: replacement\r\n\r\n");
    }

    #[test]
    fn test_switching_protocols_must_name_an_offered_protocol() {
        let mut conn = ServerConn::new();
        upgrade_request(&mut conn, "websocket/13, foo/2");
        let mut out = Vec::new();
        // `foo` alone would match `foo/2`: a name without a version
        // answers an offer of that name with any version.
        for (refused, error) in [
            ("ftp", UsageError::UpgradeNotOffered),
            ("foo/3", UsageError::UpgradeNotOffered),
            ("websocket/12", UsageError::UpgradeNotOffered),
            ("h2c", UsageError::DeprecatedProtocol),
        ] {
            assert_eq!(
                conn.respond(&Response::switching_protocols(refused), &mut out),
                Err(error),
                "{refused}"
            );
            assert!(out.is_empty());
            assert!(!conn.is_upgraded());
        }
        conn.respond(&Response::switching_protocols("WebSocket"), &mut out)
            .unwrap();
        assert!(conn.is_upgraded());
        assert!(out.windows(18).any(|w| w == b"upgrade: WebSocket"));
    }

    #[test]
    fn test_refused_switch_leaves_a_normal_response_possible() {
        let mut conn = ServerConn::new();
        upgrade_request(&mut conn, "websocket");
        let mut out = Vec::new();
        assert_eq!(
            conn.respond(&Response::switching_protocols("irc"), &mut out),
            Err(UsageError::UpgradeNotOffered)
        );
        conn.respond(&Response::upgrade_required("irc"), &mut out)
            .unwrap();
        assert_eq!(
            out,
            b"HTTP/1.1 426 Upgrade Required\r\ncontent-length: 0\r\nconnection: upgrade\r\nupgrade: irc\r\n\r\n"
        );
        assert!(!conn.is_upgraded());
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    }

    /// The client goes by the method it sent, whatever was wrong with the rest:
    /// a 2xx to its `CONNECT` is a tunnel.
    #[test]
    fn test_a_refused_connect_is_never_answered_with_a_tunnel() {
        for (rest, error) in [
            (
                "Host: a:1\r\nContent-Length: 2\r\n\r\nzz",
                PeerError::ConnectBody,
            ),
            ("\r\n", PeerError::MissingHost),
            ("Host : a:1\r\n\r\n", PeerError::WhitespaceBeforeColon),
        ] {
            let wire = format!("CONNECT a:1 HTTP/1.1\r\n{rest}");
            let mut conn = ServerConn::new();
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            assert_eq!(conn.poll().unwrap_err(), error);
            let mut out = Vec::new();
            assert!(!conn.would_hand_off(crate::FinalStatus::BAD_REQUEST));
            for status in [crate::FinalStatus::OK, crate::FinalStatus::NO_CONTENT] {
                assert!(conn.would_hand_off(status));
                assert_eq!(
                    conn.respond(&Response::new(status), &mut out),
                    Err(UsageError::InvalidState(
                        crate::InvalidState::IncompleteUpgrade
                    ))
                );
            }
            assert!(out.is_empty() && !conn.is_upgraded());
            conn.respond(&Response::from_error(&error), &mut out)
                .unwrap();
            assert!(out.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
            assert!(out.windows(17).any(|w| w == b"connection: close"));
            assert!(matches!(conn.poll(), Ok(ServerEvent::Closed)));
        }
    }

    #[test]
    fn test_h2c_only_offer_is_served_as_http11() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAA\r\n\r\n",
        );
        assert!(matches!(conn.poll(), Ok(ServerEvent::Request(r)) if !r.is_upgrade()));
        assert!(matches!(conn.poll(), Ok(ServerEvent::RequestEnd)));
        let mut out = Vec::new();
        assert!(matches!(
            conn.respond(&Response::switching_protocols("websocket"), &mut out),
            Err(UsageError::InvalidState(_))
        ));
        conn.respond(&Response::new(crate::FinalStatus::OK), &mut out)
            .unwrap();
        assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
    }

    #[test]
    fn test_unregistered_status_keeps_the_space_before_an_empty_reason() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(events(&mut conn), vec!["req /", "end"]);
        let mut out = Vec::new();
        conn.respond(
            &Response::new(crate::FinalStatus::new(299).unwrap()),
            &mut out,
        )
        .unwrap();
        assert!(out.starts_with(b"HTTP/1.1 299 \r\n"));
    }

    #[test]
    fn test_connect_tunnel() {
        let mut conn = ServerConn::new();
        let _taken =
            conn.feed(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nTLS");
        assert_eq!(events(&mut conn), vec!["req example.com:443", "end"]);
        let mut out = Vec::new();
        conn.respond(&Response::new(crate::FinalStatus::OK), &mut out)
            .unwrap();
        assert_eq!(out, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(matches!(conn.poll(), Ok(ServerEvent::Upgraded)));
        assert_eq!(conn.remaining_input(), b"TLS");
        assert!(conn.request().is_some());
    }
}
