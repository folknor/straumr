//! The server side of an HTTP/1.1 connection, without I/O.

use super::{
    BodyPlan, BodyToken, CloseReason, Persistence, RequestHead, ResponseSource, Version,
    buffer::Buffer,
    decoder::{Decoder, Received, TrailerMode},
    encoder::Encoder,
    interpret::{RequestInfo, interpret_request},
    lines::write_status_line,
    plan::{Answering, Delivery, HeadPlan},
    scanner::HeadScanner,
    version::parse_version,
};
use crate::{
    FieldSpan, HandOff, Headers, HttpDate, HttpRule, Limits, Output, Response, Span, UsageError,
    memchr::find_byte, method::Kind, preface::h2_preface,
};

/// What a [`ServerConn`] has for the caller after [`poll`](ServerConn::poll).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
pub enum ServerEvent<'a> {
    /// A request head arrived. Its body (if any) follows as
    /// [`Body`](ServerEvent::Body) events, then
    /// [`RequestEnd`](ServerEvent::RequestEnd). A response may be sent from
    /// this point on; starting it while body bytes are still unread abandons
    /// the body (no more of it is reported) and closes the connection
    /// afterwards (a request without a body stays keep-alive). If the head
    /// [`expects_continue`](crate::RequestMessage::expects_continue), answer with
    /// [`send_continue`](ServerConn::send_continue) or a final response
    /// before waiting for the body.
    Request(RequestHead<'a>),
    /// A run of body bytes, after chunked decoding.
    Body(&'a [u8]),
    /// The request's trailer fields, just before
    /// [`RequestEnd`](ServerEvent::RequestEnd): only with
    /// [`set_trailers(Trailers::Report)`](ServerConn::set_trailers) and a
    /// non-empty trailer section. They never change how the request was
    /// framed. `Debug` shows the names of its fields and no values.
    ///
    /// Fields that trailers may not hold are dropped, so there is no event
    /// for a section without others
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// Keep the rest apart from the head: only the definition of a field can
    /// allow it to be merged. To forward them, also leave out those that
    /// [`crate::RequestMessage::hop_by_hop`] names.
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
    /// The method and version still govern the framing of an error response.
    Failed {
        method: Option<Kind>,
        version: Option<Version>,
    },
    Upgraded(RequestInfo, HandOff),
    /// An error response can continue writing after the reader has stopped.
    Finishing(Persistence, BodyToken, Encoder),
    Closed(Persistence),
}

impl RequestPhase {
    fn exchange(&mut self) -> Result<&mut Exchange, UsageError> {
        use crate::InvalidState;
        match self {
            Self::Active(exchange) => Ok(exchange),
            Self::Closed(_) | Self::Upgraded(..) => {
                Err(UsageError::InvalidState(InvalidState::ConnectionGone))
            }
            Self::Finishing(..) => Err(UsageError::InvalidState(InvalidState::AlreadyResponding)),
            Self::Head | Self::Preface | Self::Failed { .. } => {
                Err(UsageError::InvalidState(InvalidState::NoRequest))
            }
        }
    }

    fn response(&self) -> ReplyPhase {
        match self {
            Self::Active(exchange) => exchange.response,
            Self::Finishing(_, token, encoder) => ReplyPhase::Streaming {
                token: *token,
                encoder: *encoder,
            },
            Self::Closed(_) | Self::Upgraded(..) => ReplyPhase::Sent,
            Self::Failed { .. } | Self::Preface | Self::Head => ReplyPhase::Idle,
        }
    }
}

struct Exchange {
    response: ReplyPhase,
    info: RequestInfo,
    persistence: Persistence,
    body: BodyRead,
    abandoned: bool,
}

enum BodyRead {
    Reading {
        decoder: Decoder,
        interim: ContinuePermission,
    },
    Complete,
}

#[derive(PartialEq, Eq)]
enum ContinuePermission {
    Available,
    Sent,
    BodyStarted,
}

impl Exchange {
    fn new(info: RequestInfo) -> Self {
        let mut decoder = Decoder::new();
        decoder.start(info.wire.framing);
        Self {
            info,
            response: ReplyPhase::Idle,
            persistence: info.wire.persistence,
            abandoned: false,
            body: BodyRead::Reading {
                decoder,
                interim: ContinuePermission::Available,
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
enum ReplyPhase {
    Idle,
    Streaming { token: BodyToken, encoder: Encoder },
    Sent,
}

/// The phase of a connection, for drivers that run header-read, request,
/// and response deadlines, as reported by [`ServerConn::progress`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::{Progress, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// assert_eq!(conn.progress(), Progress::Idle);
/// let _ = conn.feed(b"GET / HTTP/1.1\r\n");
/// assert!(matches!(conn.poll(), Ok(ServerEvent::NeedInput)));
/// assert_eq!(conn.progress(), Progress::Head);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Progress {
    /// Between messages: no byte of the next one has been seen. Idle
    /// keep-alive time belongs to this phase, so a request deadline should
    /// not start here. The empty lines a client may send before
    /// a request (RFC 9112 section 2.2) are not part of it, though they use
    /// up its start-line budget.
    Idle,
    /// Some bytes of a head have arrived, and the head has not been reported
    /// yet.
    Head,
    /// The head is complete and body bytes are still to come.
    Body,
    /// The request is complete (or has no body left to read), or it
    /// was refused with a parse error, and its response is not finished.
    AwaitingResponse,
    /// A streamed response is being written.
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
/// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
    /// Cleared by `set_keep_alive(false)`: every later response closes.
    allow_keep_alive: bool,
    trailer_mode: TrailerMode,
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
            .field("response", &self.state.response())
            .field("buffered", &self.buf.unread().len())
            .field("limits", &self.limits)
            .finish()
    }
}

fn check_interim(version: Version, phase: ReplyPhase) -> Result<(), UsageError> {
    if version != Version::Http11 {
        Err(UsageError::InterimNotAllowed(crate::InterimRefusal::Http10))
    } else if phase != ReplyPhase::Idle {
        Err(UsageError::InterimNotAllowed(
            crate::InterimRefusal::FinalStarted,
        ))
    } else {
        Ok(())
    }
}

impl ServerConn {
    /// A connection with the default [`Limits`].
    ///
    /// # Examples
    ///
    /// ```
    /// let conn = straumr_http_core::h1::ServerConn::new();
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
    /// use straumr_http_core::{BodyLimit, Limits, h1::ServerConn};
    ///
    /// let mut conn = ServerConn::with_limits(Limits::new().with_max_body(BodyLimit(4)));
    /// let _ = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n");
    /// assert_eq!(conn.poll().unwrap_err(), BodyLimit(4).exceeded());
    /// ```
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self {
            buf: Buffer::new(limits.buffer_capacity()),
            limits,
            scanner: HeadScanner::new(),
            trailers: HeadScanner::new(),
            state: RequestPhase::Preface,
            allow_keep_alive: true,
            trailer_mode: TrailerMode::Discard,
        }
    }

    /// The limits this connection enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_http_core::h1::ServerConn::new().limits(), &straumr_http_core::Limits::new());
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
    /// let mut conn = straumr_http_core::h1::ServerConn::new();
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
    /// The slice is initialized, and can hold bytes of earlier input, also of that
    /// before a [`reset`](Self::reset).
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ServerConn::new();
    /// let spare = conn.read_buf();
    /// let msg = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    /// spare[..msg.len()].copy_from_slice(msg);
    /// conn.commit(msg.len()).unwrap();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::h1::ServerEvent::Request(_))));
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
    /// let mut conn = straumr_http_core::h1::ServerConn::new();
    /// conn.read_buf()[0] = b'G';
    /// conn.commit(1).unwrap();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::h1::ServerEvent::NeedInput)));
    /// ```
    pub fn commit(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        self.buf.commit(n)
    }

    /// Records that the peer closed its sending side. A connection idle
    /// between requests then reports [`ServerEvent::Closed`], also behind empty
    /// lines within the start-line budget or half of one; one in the
    /// middle of a request reports [`HttpRule::UnexpectedEof`].
    ///
    /// # Examples
    ///
    /// ```
    /// let mut conn = straumr_http_core::h1::ServerConn::new();
    /// conn.feed_eof();
    /// assert!(matches!(conn.poll(), Ok(straumr_http_core::h1::ServerEvent::Closed)));
    /// ```
    pub fn feed_eof(&mut self) {
        self.buf.set_eof();
    }

    /// Gives up on a request head that has begun and is not complete, because its
    /// time is over, say. The connection is then as after a parse error: one answer
    /// can still be sent, to the method of the request line if that has arrived, and
    /// it is the last one. What comes behind it is not read any more.
    ///
    /// Without a head that has begun this does nothing. Nobody has asked for
    /// anything then, and there is nothing to answer.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, Response, h1::{ServerConn, ServerEvent}};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: slo");
    /// assert!(matches!(conn.poll()?, ServerEvent::NeedInput));
    /// conn.give_up_on_head();
    /// let mut out = Vec::new();
    /// conn.respond(&Response::new(FinalStatus::REQUEST_TIMEOUT), &mut out)?;
    /// assert!(out.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
    /// assert!(matches!(conn.poll()?, ServerEvent::Closed));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn give_up_on_head(&mut self) {
        if self.progress() != Progress::Head {
            return;
        }
        if let RequestPhase::Active(exchange) = &self.state {
            // It is behind a request that has been answered.
            if let BodyRead::Reading { decoder, .. } = &exchange.body {
                decoder.release(&mut self.buf);
            }
            self.next_exchange();
        }
        // The answer goes by the request line, which may not have been looked at.
        let empty = self
            .scanner
            .skip_empty_lines(self.buf.unread(), &self.limits);
        self.buf.consume(empty);
        let _given_up = self
            .scanner
            .read_head(self.buf.unread(), &self.limits)
            .is_ok();
        self.fail(HttpRule::UnexpectedEof);
    }

    /// Advances the parser and reports what happened. Call it until it
    /// returns [`ServerEvent::NeedInput`], [`ServerEvent::AwaitingResponse`],
    /// [`ServerEvent::Upgraded`], or [`ServerEvent::Closed`].
    ///
    /// # Errors
    ///
    /// Any [`HttpRule`] parse error. The connection is then finished: send
    /// one error response (see [`crate::RefusalStatus::for_request`]) with
    /// [`respond`](Self::respond), flush, and close. It is written as an
    /// answer to the method of the request line, or to a `GET` if that has not
    /// been read: to a `HEAD` without content, and to a `CONNECT` never with a
    /// 2xx, which would tell the client that its tunnel is open.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{HttpRule, h1::ServerConn};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n");
    /// assert_eq!(conn.poll().unwrap_err(), HttpRule::ObsFold);
    /// ```
    pub fn poll(&mut self) -> Result<ServerEvent<'_>, HttpRule> {
        loop {
            match (&self.state, self.state.response()) {
                (RequestPhase::Preface | RequestPhase::Head, _) => return self.poll_head(),
                (RequestPhase::Active(exchange), response) => {
                    // A final response can stop the sender mid-body. Never
                    // frame the next request from the abandoned bytes.
                    if matches!(exchange.body, BodyRead::Reading { .. })
                        && (response == ReplyPhase::Idle || exchange.read())
                    {
                        return self.poll_body();
                    }
                    if response != ReplyPhase::Sent {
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
                (RequestPhase::Finishing(..), _) => {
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

    fn poll_head(&mut self) -> Result<ServerEvent<'_>, HttpRule> {
        if matches!(self.state, RequestPhase::Preface) {
            // RFC 9113 section 3.4: prior-knowledge HTTP/2 starts the
            // connection with a fixed preface. Decide before the head is
            // scanned (its first 18 bytes are a complete HTTP/1.1-shaped
            // head), and wait while the input could still be the preface, so
            // the answer does not depend on how the bytes arrived.
            match h2_preface(self.buf.unread()) {
                crate::PrefaceMatch::Matches => return Err(self.fail(HttpRule::Http2Preface)),
                crate::PrefaceMatch::Differs => self.state = RequestPhase::Head,
                crate::PrefaceMatch::Undecided if self.buf.is_eof() => {
                    self.state = RequestPhase::Head;
                }
                crate::PrefaceMatch::Undecided => return Ok(self.need_input()),
            }
        }
        // Empty lines before a request belong to no request. They are let go
        // of here, so the head starts with the request line.
        let empty = self
            .scanner
            .skip_empty_lines(self.buf.unread(), &self.limits);
        self.buf.consume(empty);
        let head = match self.scanner.read_head(self.buf.unread(), &self.limits) {
            Ok(Some(head)) => head,
            Ok(None) if self.buf.is_eof() => {
                // Empty lines ask for nothing, so nothing was cut off.
                if !self.scanner.begun(self.buf.unread()) {
                    self.state = RequestPhase::Closed(Persistence::CloseAfter(CloseReason::Eof));
                    return Ok(ServerEvent::Closed);
                }
                return Err(self.fail(HttpRule::UnexpectedEof));
            }
            Ok(None) => return Ok(self.need_input()),
            Err(e) => return Err(self.fail(e)),
        };
        let len = head.bytes().len();
        let info = match interpret_request(head, &self.limits) {
            Ok(info) => info,
            Err(e) => return Err(self.fail(e)),
        };
        self.buf.accept_head(len);
        self.state = RequestPhase::Active(Exchange::new(info));
        Ok(ServerEvent::Request(
            self.request().expect("just entered active exchange"),
        ))
    }

    fn poll_body(&mut self) -> Result<ServerEvent<'_>, HttpRule> {
        let RequestPhase::Active(exchange) = &mut self.state else {
            unreachable!()
        };
        let BodyRead::Reading { decoder, interim } = &mut exchange.body else {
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
            Received::Data(range) => {
                *interim = ContinuePermission::BodyStarted;
                Ok(ServerEvent::Body(self.buf.range(range)))
            }
            Received::Trailers(section) => Ok(ServerEvent::Trailers(Headers::new(
                self.buf.range(section),
                &self.trailers.fields,
            ))),
            Received::Done => {
                exchange.body = BodyRead::Complete;
                Ok(ServerEvent::RequestEnd)
            }
            Received::NeedMore => Ok(ServerEvent::NeedInput),
        }
    }

    fn fail(&mut self, e: HttpRule) -> HttpRule {
        let (method, version) = match &self.state {
            RequestPhase::Active(exchange) => {
                (Some(exchange.info.method), Some(exchange.info.wire.version))
            }
            _ => {
                let line = Span::new(0, self.scanner.start_line());
                let line = line.of(self.buf.unread());
                let method = find_byte(b' ', line)
                    .filter(|&sp| crate::grammar::is_token(&line[..sp]))
                    .map(|sp| Kind::from_bytes(&line[..sp]));
                // Without a recognized version, do not assume the client
                // knows how to read a chunked error response.
                let version = line
                    .iter()
                    .rposition(|&b| b == b' ')
                    .and_then(|sp| parse_version(&line[sp + 1..]).ok());
                (method, version)
            }
        };
        self.state = RequestPhase::Failed { method, version };
        e
    }

    fn next_exchange(&mut self) {
        self.buf.unpin();
        self.scanner.reset();
        self.state = RequestPhase::Head;
    }

    /// The current request's head, from its arrival until the `poll` after
    /// its response is finished (still available after an upgrade).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
            self.buf.head(),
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
    /// assert!(!straumr_http_core::h1::ServerConn::new().is_upgraded());
    /// ```
    #[must_use]
    pub fn is_upgraded(&self) -> bool {
        matches!(self.state, RequestPhase::Upgraded(..))
    }

    /// Input that has arrived and that the connection has not taken yet: after
    /// [`ServerEvent::Upgraded`], the first bytes of the new protocol.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
    /// for a streamed body ([`crate::Head::chunked`],
    /// [`crate::Head::content_length`]) that still has content to send. Pass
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
    ///   [`crate::Head::content_length`] of zero is), chunked included;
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
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
        response: &Response<impl crate::Payload>,
        out: &mut (impl Output + ?Sized),
    ) -> Result<BodyPlan, UsageError> {
        let plan = self.prepare_response(response)?.commit(None, out);
        if let BodyPlan::Raw(_) = plan {
            out.put(response.body_bytes().expect("a raw body is buffered"));
            return Ok(BodyPlan::None);
        }
        Ok(plan)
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
    /// use straumr_http_core::{FinalStatus, Response, UsageError, h1::{BodyPlan, ServerConn, ServerEvent}};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let bad = straumr_http_core::Head::new(FinalStatus::OK).header("a b", "x").chunked();
    /// assert_eq!(conn.prepare_response(&bad).err(), Some(straumr_http_core::FieldRule::InvalidHeaderName.at(straumr_http_core::FieldSection::Response.field(0))));
    ///
    /// let stream = straumr_http_core::Head::new(FinalStatus::OK).chunked();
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
        response: impl Into<ResponseSource<'a>>,
    ) -> Result<PreparedResponse<'a>, UsageError> {
        let response = response.into();
        // Errors of a builder or of a borrowed field come first, as they do
        // without a connection.
        let has_date = response.check()?;
        let plan = HeadPlan::new(&response, has_date, &self.answering()?)?;
        Ok(PreparedResponse {
            conn: self,
            response,
            plan,
        })
    }

    /// What a response would answer now, or why none can be sent.
    fn answering(&self) -> Result<Answering<'_>, UsageError> {
        use crate::InvalidState;
        let (method, version, read) = match (&self.state, self.state.response()) {
            (RequestPhase::Active(exchange), ReplyPhase::Idle) => (
                exchange.info.method,
                exchange.info.wire.version,
                exchange.read() && !exchange.abandoned,
            ),
            (RequestPhase::Failed { method, version }, _) => (
                method.unwrap_or(Kind::Get),
                version.unwrap_or(Version::Http10),
                true,
            ),
            (RequestPhase::Head | RequestPhase::Preface, _) => {
                return Err(UsageError::InvalidState(InvalidState::NoRequest));
            }
            (RequestPhase::Upgraded(..) | RequestPhase::Closed(_), _) => {
                return Err(UsageError::InvalidState(InvalidState::ConnectionGone));
            }
            (RequestPhase::Active(_) | RequestPhase::Finishing(..), _) => {
                return Err(UsageError::InvalidState(InvalidState::AlreadyResponding));
            }
        };
        Ok(Answering {
            method,
            version,
            persistence: self.persistence(),
            read,
            request: self.request(),
        })
    }

    /// Moves the connection on behind the head of `plan`, which was made from what
    /// [`answering`](Self::answering) said of it.
    fn answered(&mut self, plan: HeadPlan) -> BodyPlan {
        match &mut self.state {
            RequestPhase::Active(exchange) => {
                if let Some(transition) = plan.persistence.hand_off() {
                    // A trailer section that was reported is passed over by
                    // the next poll, which will not come. It is still the
                    // request's, not input of the new protocol.
                    if let BodyRead::Reading { decoder, .. } = &exchange.body {
                        decoder.release(&mut self.buf);
                    }
                    self.state = RequestPhase::Upgraded(exchange.info, transition);
                    return BodyPlan::None;
                }
                exchange.persistence = plan.persistence;
                exchange.response = match plan.delivery {
                    Delivery::Stream(token, framing) => ReplyPhase::Streaming {
                        token,
                        encoder: framing.start(),
                    },
                    Delivery::Raw(_) | Delivery::Suppressed(_) => ReplyPhase::Sent,
                };
            }
            RequestPhase::Failed { .. } => {
                self.state = match plan.delivery {
                    Delivery::Stream(token, framing) => {
                        RequestPhase::Finishing(plan.persistence, token, framing.start())
                    }
                    Delivery::Raw(_) | Delivery::Suppressed(_) => {
                        RequestPhase::Closed(plan.persistence)
                    }
                };
            }
            _ => unreachable!("a plan is made for a request that waits for its response"),
        }
        match plan.delivery {
            Delivery::Stream(token, _) => BodyPlan::Stream(token),
            Delivery::Raw(n) => BodyPlan::Raw(n),
            Delivery::Suppressed(_) => BodyPlan::None,
        }
    }

    /// Writes an interim (1xx) response other than `100` and `101`, for
    /// example `103 Early Hints` with `link` fields, before the final
    /// response. It may be sent more than once, for any request method,
    /// at any point before the final response starts (RFC 9110 section
    /// 15.2), but never to an HTTP/1.0 client. Only the status and the
    /// fields are written; an interim response has no body and does not
    /// change the connection. This is the only way to send one: the writers of responses
    /// take final statuses.
    ///
    /// # Errors
    ///
    /// The first builder error, or [`UsageError::InterimNotAllowed`] for an HTTP/1.0 request
    /// or once the final response has started; [`UsageError::InvalidState`]
    /// when there is no request (or after a parse error, an upgrade, or the
    /// end of the connection).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
        interim: &crate::Head<crate::InterimStatus>,
        out: &mut (impl Output + ?Sized),
    ) -> Result<(), UsageError> {
        if let Some(e) = interim.error() {
            return Err(e);
        }
        let status = interim.status();
        let exchange = self.state.exchange()?;
        check_interim(exchange.info.wire.version, exchange.response)?;
        write_status_line(out, status.as_status());
        out.put(interim.fields());
        out.put(b"\r\n");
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
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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
            && self.state.response() != ReplyPhase::Idle
            && let RequestPhase::Active(exchange) = &mut self.state
        {
            exchange.persistence = exchange.persistence.restrict(CloseReason::Disabled);
        }
    }

    /// The application gave up reading the current request, even if the
    /// decoder already reached its end. This prevents reuse and handoff
    /// without changing parser progress or the connection configuration.
    pub fn abandon_body(&mut self) {
        if let RequestPhase::Active(exchange) = &mut self.state
            && exchange.response == ReplyPhase::Idle
        {
            exchange.abandoned = true;
        }
    }

    /// The current exchange's disposition, including local restrictions
    /// from [`set_keep_alive`](Self::set_keep_alive). The request sets the
    /// initial policy. An error or the response may still change it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
            RequestPhase::Closed(persistence) | RequestPhase::Finishing(persistence, ..) => {
                *persistence
            }
            RequestPhase::Upgraded(_, transition) => Persistence::HandOff(*transition),
        };
        if self.allow_keep_alive {
            persistence
        } else {
            persistence.restrict(CloseReason::Disabled)
        }
    }

    /// The connection's phase, for header-read, request, and response
    /// deadlines. [`Progress::Head`] starts at the first byte of a request,
    /// polled for or not, so a pipelined one follows a finished response at
    /// once, and idle keep-alive time (`Idle`) is never counted against a request.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{BodyPlan, Progress, ServerConn, ServerEvent}};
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
    /// let plan = conn.respond(&straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(), &mut Vec::new()).unwrap();
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// assert_eq!(conn.progress(), Progress::WritingBody);
    /// conn.end_body(token, &mut Vec::new()).unwrap();
    /// assert_eq!(conn.progress(), Progress::Idle);
    /// ```
    #[must_use]
    pub fn progress(&self) -> Progress {
        match (&self.state, self.state.response()) {
            (RequestPhase::Finishing(..), _) | (_, ReplyPhase::Streaming { .. }) => {
                Progress::WritingBody
            }
            (RequestPhase::Preface | RequestPhase::Head, _) => {
                if self.scanner.begun(self.buf.unread()) {
                    Progress::Head
                } else {
                    Progress::Idle
                }
            }
            (RequestPhase::Active(exchange), ReplyPhase::Sent) => {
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
        match &exchange.body {
            BodyRead::Reading { decoder, .. } => decoder.behind(&self.buf),
            BodyRead::Complete => self.buf.unread(),
        }
    }

    /// The [`progress`](Self::progress) there would be if `more` had been fed
    /// as well. For a driver that has read ahead what the input buffer has no
    /// room for, and must not take the connection for idle over it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{Progress, ServerConn};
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
            _ => self.buf.unread(),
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

    /// With `Report`, a request's trailer fields are kept (bounded by
    /// [`Limits::max_trailer_fields`] and [`Limits::max_trailer_bytes`]) and
    /// reported as [`ServerEvent::Trailers`] just before
    /// [`ServerEvent::RequestEnd`]. When `Discard` (the default) they are
    /// validated and discarded. Trailers never change how a message is
    /// framed either way.
    ///
    /// The setting when the section completes applies to every field in it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// conn.set_trailers(straumr_http_core::h1::Trailers::Report);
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
    pub fn set_trailers(&mut self, report: super::Trailers) {
        self.trailer_mode = TrailerMode::reporting(report);
    }

    /// Returns the connection to its initial state for a new socket,
    /// keeping the buffer and field-index allocations (and the limits and
    /// the [`set_trailers`](Self::set_trailers) setting).
    /// Everything per connection starts over: buffered input, the request in
    /// progress, and keep-alive (allowed again). The parser
    /// reads nothing of the old input again, but its bytes stay in the
    /// buffer, and [`read_buf`](Self::read_buf) can show them.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::h1::{Progress, ServerConn, ServerEvent};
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
        self.scanner.reset();
        self.trailers.reset();
        self.state = RequestPhase::Preface;
        self.allow_keep_alive = true;
    }

    /// Frees the input buffer and the field indexes while the connection is
    /// idle between requests with nothing buffered, so that all it takes up is this
    /// struct. Returns whether
    /// memory was released; the next input allocates again. Empty lines that
    /// [`poll`](Self::poll) has seen do not stand in the way. Half of one costs
    /// an allocation of one byte.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{ServerConn, ServerEvent}};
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

    /// The same for each of these allocations with room for more than
    /// `retained_bytes`. Buffered requests, and input that has not been polled for, are
    /// kept regardless of their size.
    pub fn shrink_idle_above(&mut self, retained_bytes: usize) -> bool {
        // The start of an empty line is all that polling leaves of an idle
        // connection's input.
        if !matches!(self.buf.unread(), [] | [b'\r'])
            || self.progress() != Progress::Idle
            || !matches!(self.state, RequestPhase::Head | RequestPhase::Preface)
        {
            return false;
        }
        let mut freed = false;
        if self.buf.storage_capacity() > retained_bytes {
            freed = self.buf.shrink();
        }
        for fields in [&mut self.scanner.fields, &mut self.trailers.fields] {
            if fields.capacity() * size_of::<FieldSpan>() > retained_bytes {
                drop(std::mem::take(fields));
                freed = true;
            }
        }
        freed
    }

    fn encoder(&mut self, token: BodyToken) -> Result<&mut Encoder, UsageError> {
        match &mut self.state {
            RequestPhase::Active(Exchange {
                response:
                    ReplyPhase::Streaming {
                        token: active,
                        encoder,
                    },
                ..
            })
            | RequestPhase::Finishing(_, active, encoder)
                if *active == token =>
            {
                Ok(encoder)
            }
            _ => Err(UsageError::InvalidState(
                crate::InvalidState::InactiveResponse,
            )),
        }
    }

    /// Whether the driver owes a 100 before waiting for request bytes.
    /// Receiving body data or sending a final head ends the obligation.
    #[must_use]
    pub fn continue_due(&self) -> bool {
        matches!(&self.state, RequestPhase::Active(Exchange {
            info, response:ReplyPhase::Idle,
            body: BodyRead::Reading {decoder,interim:ContinuePermission::Available}, ..
        }) if info.expect_continue && !decoder.is_read())
    }

    /// Writes `HTTP/1.1 100 Continue` into `out`: the answer to
    /// [`crate::RequestMessage::expects_continue`](crate::RequestMessage::expects_continue)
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
    /// use straumr_http_core::h1::{ServerConn, ServerEvent};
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
    pub fn send_continue(&mut self, out: &mut (impl Output + ?Sized)) -> Result<(), UsageError> {
        let exchange = self.state.exchange()?;
        check_interim(exchange.info.wire.version, exchange.response)?;
        let BodyRead::Reading { decoder, interim } = &mut exchange.body else {
            return Err(UsageError::InterimNotAllowed(
                crate::InterimRefusal::BodyFinished,
            ));
        };
        if decoder.is_read() {
            return Err(UsageError::InterimNotAllowed(
                crate::InterimRefusal::BodyFinished,
            ));
        }
        match interim {
            ContinuePermission::Available => {}
            ContinuePermission::Sent => {
                return Err(UsageError::InterimNotAllowed(
                    crate::InterimRefusal::AlreadyContinued,
                ));
            }
            ContinuePermission::BodyStarted => {
                return Err(UsageError::InterimNotAllowed(
                    crate::InterimRefusal::BodyStarted,
                ));
            }
        }
        *interim = ContinuePermission::Sent;
        write_status_line(out, crate::status::CONTINUE);
        out.put(b"\r\n");
        Ok(())
    }

    /// Writes body bytes of a streamed response into `out`: only after a
    /// [`BodyPlan::Stream`] (never for `HEAD`).
    ///
    /// # Errors
    ///
    /// [`UsageError::BodyOverrun`] past the declared
    /// [`crate::Head::content_length`], or [`UsageError::InvalidState`] when
    /// `token` does not identify the active stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::{BodyPlan, ServerConn, ServerEvent}};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /log HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(), &mut out).unwrap();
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
    /// [`UsageError::BodyIncomplete`] when fewer bytes than the declared
    /// length were sent, or [`UsageError::InvalidState`] when `token` does
    /// not identify the active stream. A failed end leaves it active.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, Response, h1::{BodyPlan, ServerConn, ServerEvent}};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).content_length(3), &mut out).unwrap();
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// conn.send_body(token, b"ab", &mut out).unwrap();
    /// assert_eq!(conn.end_body(token, &mut out), Err(UsageError::BodyIncomplete{remaining:1}));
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
    /// [`crate::FieldRule::ForbiddenTrailer`] as the cause of a field error for a field RFC 9110 section 6.5.1
    /// keeps out of trailers (framing, routing, authentication, request
    /// modifiers, response control, content handling: `content-length`,
    /// `host`, `authorization`, `set-cookie`, `content-type`, `date`, and
    /// others of those kinds). [`UsageError::TrailerNotAllowed`] for a body declared with
    /// [`crate::Head::content_length`]; the field errors of
    /// [`Response::header`]; [`UsageError::BodyIncomplete`] and
    /// [`UsageError::InvalidState`] as for [`end_body`](Self::end_body).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{UsageError, Response, h1::{BodyPlan, ServerConn, ServerEvent}};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /data HTTP/1.1\r\nHost: a\r\nTE: trailers\r\n\r\n");
    /// while !matches!(conn.poll().unwrap(), ServerEvent::RequestEnd) {}
    /// let mut out = Vec::new();
    /// let plan = conn.respond(&straumr_http_core::Head::new(straumr_http_core::FinalStatus::OK).chunked(), &mut out)?;
    /// let BodyPlan::Stream(token) = plan else { panic!("expected stream") };
    /// conn.send_body(token, b"rows", &mut out)?;
    /// assert_eq!(
    ///     conn.end_body_with_trailers(token, &[("content-type", b"text/csv")], &mut out),
    ///     Err(straumr_http_core::FieldRule::ForbiddenTrailer.at(straumr_http_core::FieldSection::Trailers.field(0)))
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
        encoder.finish_with_trailers(trailers, out)?;
        match &mut self.state {
            RequestPhase::Active(exchange) => exchange.response = ReplyPhase::Sent,
            RequestPhase::Finishing(close, ..) => self.state = RequestPhase::Closed(*close),
            _ => unreachable!("encoder checked the response phase"),
        }
        Ok(())
    }
}

/// A response that will be accepted, from
/// [`ServerConn::prepare_response`]. Dropping it leaves the connection as it
/// was, still waiting for a response.
#[must_use]
pub struct PreparedResponse<'a> {
    conn: &'a mut ServerConn,
    response: ResponseSource<'a>,
    plan: HeadPlan,
}

impl PreparedResponse<'_> {
    /// Whether the caller has a body to produce after the head: the commit
    /// will return [`BodyPlan::Stream`].
    #[must_use]
    pub fn streams(&self) -> bool {
        matches!(self.plan.delivery, Delivery::Stream(..))
    }

    /// Whether the commit gives the connection to another protocol: a 101 does, and a 2xx
    /// to a `CONNECT`. A driver that has nobody to take it over drops the preparation and
    /// answers something else.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, HandOff, Response, h1::ServerConn};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n");
    /// conn.poll()?;
    /// let (open, refused) = (Response::new(FinalStatus::OK), Response::new(FinalStatus::FORBIDDEN));
    /// assert_eq!(conn.prepare_response(&open)?.hand_off(), Some(HandOff::Tunnel));
    /// assert_eq!(conn.prepare_response(&refused)?.hand_off(), None);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn hand_off(&self) -> Option<HandOff> {
        self.plan.persistence.hand_off()
    }

    /// Independent of [the request's TE field](crate::RequestMessage::declares_trailers).
    /// Only a chunked stream can put trailers on this connection. An
    /// HTTP/1.0 request turns the same source into a close-delimited stream.
    #[must_use]
    pub fn can_write_trailers(&self) -> bool {
        matches!(
            self.plan.delivery,
            Delivery::Stream(_, super::encoder::StreamFraming::Chunked)
        )
    }

    /// Makes this the last response of the connection, for a driver that has
    /// learned so since it was prepared. The head says so, and the connection
    /// itself knows from the commit on. A handoff to another protocol stays.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, Response, h1::{ServerConn, ServerEvent}};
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

    /// Writes the head with
    /// `date`, if given, as its `date` field unless the response has its own.
    pub fn commit(self, date: Option<&HttpDate>, out: &mut (impl Output + ?Sized)) -> BodyPlan {
        let date = date.map(|d| &d.as_bytes()[..]);
        self.plan.write(&self.response, date, out);
        self.conn.answered(self.plan)
    }
}

#[cfg(test)]
mod tests;
