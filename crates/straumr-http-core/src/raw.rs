//! The bytes and offsets behind a parsed head, copying a head out
//! (reusing buffers), owned heads, and the stateless parsers.
//!
//! A head is its bytes plus `u32` spans into them, so it can be moved or
//! copied into reusable storage without re-parsing. The stateless
//! parsers run the connections' own scanner and interpretation over a
//! caller's slice, with the field records written into a caller's array:
//! they allocate nothing.

#[cfg(feature = "client")]
use crate::{ResponseContext, ResponseHead, parse::interpret::ResponseInfo};
use std::fmt;
mod upgrade;
pub use upgrade::UpgradeHeadScan;

use crate::{
    FieldSpan, Limits, ParseError, PeerError, RequestHead, Span, UsageError,
    fields::validate_field,
    forward::cmp_ignore_case,
    memchr::find_byte,
    method::Kind,
    parse::{
        interpret::{RequestInfo, check_target, interpret_request},
        parts,
        scanner::{HeadKind, LineScan, Scan, SliceSink},
    },
    wire::{field_line_len, write_field},
};

/// Spans in a validated start line. The reason can be empty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartLine {
    Request {
        method: Span,
        target: Span,
        version: Span,
    },
    Response {
        version: Span,
        status: Span,
        reason: Span,
    },
}

/// The bytes of a head and the spans of its parts, all relative to
/// [`bytes`](Self::bytes), as returned by [`RequestHead::raw`].
///
/// The bytes run from the first byte of the start line to the end of the blank
/// line that ends the head. Empty lines a client sent before a request, which
/// RFC 9112 section 2.2 lets a server skip, are not part of it.
///
/// `Debug` shows lengths and spans only, never the bytes, so a raw head in
/// a log cannot leak a credential.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nbody bytes are not part of it");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// let raw = req.raw();
/// assert_eq!(raw.bytes(), b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
/// let straumr_http_core::StartLine::Request {method,target,..}=raw.line() else {panic!()};
/// assert_eq!(method.get(raw.bytes()), b"GET");
/// assert_eq!(target.get(raw.bytes()), b"/a");
/// assert_eq!(raw.version().get(raw.bytes()), b"HTTP/1.1");
/// assert_eq!(raw.fields().len(), 1);
/// ```
#[derive(Clone, Copy)]
pub struct RawHead<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) start_line: Span,
    pub(crate) line: StartLine,
    pub(crate) fields: &'a [FieldSpan],
}

impl<'a> RawHead<'a> {
    /// The head bytes, from its first byte to the end of the blank line.
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The request line or status line, without its CRLF. It is at the start
    /// of the head.
    ///
    /// # Examples
    ///
    /// ```
    /// # use straumr_http_core::{ServerConn, ServerEvent};
    /// # let mut conn = ServerConn::new();
    /// # let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    /// # let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let raw = req.raw();
    /// assert_eq!(raw.start_line().get(raw.bytes()), b"GET / HTTP/1.1");
    /// ```
    #[must_use]
    pub fn start_line(&self) -> Span {
        self.start_line
    }

    /// Direction-specific components of the start line.
    #[must_use]
    pub fn line(&self) -> StartLine {
        self.line
    }

    /// The exact minor digit on the wire, before HTTP/1.1 compatibility rules.
    #[must_use]
    pub fn wire_minor(&self) -> u8 {
        self.version().get(self.bytes)[7] - b'0'
    }

    /// The protocol version as received (`HTTP/1.0`, `HTTP/1.1`, or another
    /// `HTTP/1.x`, which `version()` reports as `Http11`).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn version(&self) -> Span {
        match self.line {
            StartLine::Request { version, .. } | StartLine::Response { version, .. } => version,
        }
    }

    /// Every field line's name and value spans, in arrival order.
    ///
    /// # Examples
    ///
    /// See [`FieldSpan`].
    #[must_use]
    pub fn fields(&self) -> &'a [FieldSpan] {
        self.fields
    }
}

impl fmt::Debug for RawHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawHead")
            .field("len", &self.bytes.len())
            .field("start_line", &self.start_line)
            .field("fields", &self.fields.len())
            .finish_non_exhaustive()
    }
}

/// Empty reusable storage. A copy consumes it until the owned head is recycled.
///
/// ```compile_fail
/// use straumr_http_core::{HeadStorage, RequestHead};
/// fn replace(head:RequestHead<'_>,storage:HeadStorage){
///     let owned=head.copy_into(storage);
///     storage.0.bytes.clear();
/// }
/// ```
#[derive(Default, Debug)]
pub struct HeadStorage(crate::headers::IndexedHead);

impl<'a> RequestHead<'a> {
    /// The head's bytes and the spans of its parts, for code that works on
    /// offsets (buffer pools, proxies, other engines).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn raw(&self) -> RawHead<'a> {
        let (head, fields, info) = self.parts();
        let end = info.start_line;
        let bytes = &head[..info.head_end as usize];
        RawHead {
            bytes,
            start_line: Span { start: 0, end },
            line: StartLine::Request {
                method: info.method_span,
                target: info.target,
                version: Span {
                    start: info.target.end.saturating_add(1),
                    end,
                },
            },
            fields,
        }
    }

    /// Copy bytes and offsets together, reusing both allocations.
    /// Call [`OwnedRequestHead::recycle`] to reclaim them.
    #[must_use]
    pub fn copy_into(&self, storage: HeadStorage) -> OwnedRequestHead {
        let raw = self.raw();
        let mut block = storage.0;
        block.clear();
        block.bytes.extend_from_slice(raw.bytes);
        block.fields.extend_from_slice(raw.fields);
        OwnedRequestHead {
            block,
            info: *self.parts().2,
        }
    }

    /// An owned copy of the head, for keeping it across body events or
    /// sending it to another thread.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /keep HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let owned = req.to_owned();
    /// drop(conn);
    /// assert_eq!(owned.view().path(), "/keep");
    /// ```
    #[must_use]
    #[allow(clippy::wrong_self_convention)]
    pub fn to_owned(&self) -> OwnedRequestHead {
        self.copy_into(HeadStorage::default())
    }
}

/// A request head that owns its bytes and spans: from
/// [`RequestHead::to_owned`], made from a method, a target and fields with
/// [`build`](Self::build). `Debug` shows the head the way
/// [`RequestHead`] does, without its values.
///
/// # Examples
///
/// See [`RequestHead::to_owned`] and [`HeadStorage`].
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedRequestHead {
    block: crate::headers::IndexedHead,
    info: RequestInfo,
}

impl OwnedRequestHead {
    /// The head of an HTTP/1.1 request that did not come over a connection,
    /// from its parts. They are written out as a client would write them, one
    /// `name: value` line for each field in the order given, and the result is
    /// scanned and interpreted by the code that reads a head from the wire, so
    /// `limits` and every other rule apply as they do there. A part that would
    /// end its line early or start another one is refused before that.
    /// A value is given without whitespace around it, which on the wire is no part
    /// of it, and is refused with any.
    ///
    /// Nothing is added: without a `host` field the head is refused, and a
    /// body is what `content-length` or `transfer-encoding` says. Writing stops
    /// with the first byte over [`Limits::max_head_bytes`], and `fields` is
    /// asked for no more then.
    ///
    /// # Errors
    ///
    /// That of [`parse_request_head`] for the same head as text, if the target and
    /// every field are ones that can be written out. Otherwise one that says what is
    /// wrong with a part, or that the head is over a limit. Which one is not specified
    /// then if there is more than one thing wrong with it.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, OwnedRequestHead, PeerError};
    ///
    /// let build = |target, value: &[u8]| {
    ///     let fields = [("host", &b"a"[..]), ("x-id", value)];
    ///     OwnedRequestHead::build(&Method::GET, target, fields, &Limits::new())
    /// };
    /// assert_eq!(build("/a?b", b"1")?.view().path(), "/a");
    /// assert_eq!(build("/a b", b"1"), Err(PeerError::InvalidTarget));
    /// assert_eq!(build("/", b"1\r\nx: 2"), Err(PeerError::BareCr));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build<'f>(
        method: &crate::Method,
        target: &str,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        limits: &Limits,
    ) -> Result<Self, PeerError> {
        check_target(Kind::from(method), target.as_bytes())?;
        let line = crate::wire::request_line(method.as_str().as_bytes(), target.as_bytes());
        let (block, start_line) = parts::build(&line, fields, limits)?;
        Self::indexed(block, start_line, limits)
    }

    pub(crate) fn indexed(
        block: crate::headers::IndexedHead,
        start_line: usize,
        limits: &Limits,
    ) -> Result<Self, PeerError> {
        let info = interpret_request(&block.bytes, start_line, &block.fields, limits)?;
        Ok(Self { block, info })
    }

    /// A view of the owned head, with every accessor of a borrowed one.
    ///
    /// # Examples
    ///
    /// See [`RequestHead::to_owned`].
    #[must_use]
    pub fn view(&self) -> RequestHead<'_> {
        RequestHead::new(&self.block.bytes, &self.block.fields, &self.info)
    }

    /// Puts another path in the place of [`RequestHead::path`], for a server that
    /// takes one path for another. It is percent-encoded as in a target, and
    /// everything else stays: the query, the authority of an absolute-form
    /// target, the version and the fields. The [`Limits`] that the head was read
    /// under do not count here, only [`Limits::ceilings`]. The path that the head has
    /// already changes nothing, also where a target has none and it is read as a slash.
    ///
    /// # Errors
    ///
    /// [`UsageError::InvalidTarget`] for a path that does not start with a slash,
    /// or has a `?` or a byte that no target may have, and for a target that has
    /// no path: `*` and that of `CONNECT`. [`UsageError::InvalidRequest`] for a
    /// request line over the ceiling. The head stays as it was then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, Method, OwnedRequestHead, UsageError};
    ///
    /// let fields = [("host", &b"a"[..])];
    /// let mut head = OwnedRequestHead::build(&Method::GET, "/news/?page=2", fields, &Limits::new())?;
    /// head.set_path("/news")?;
    /// assert_eq!(head.view().target(), "/news?page=2");
    /// assert_eq!(head.set_path("/a?b"), Err(UsageError::InvalidTarget));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_path(&mut self, path: &str) -> Result<(), UsageError> {
        let view = self.view();
        if !view.target_form().has_path() || crate::grammar::RequestPath::parse(path).is_none() {
            return Err(UsageError::InvalidTarget);
        }
        if view.path() == path {
            return Ok(());
        }
        let (bytes, info) = (&self.block.bytes, &self.info);
        // Not the length of the view's path: that is a slash where an
        // absolute-form target has none.
        let origin = info.origin.get(bytes);
        let old = find_byte(b'?', origin).unwrap_or(origin.len());
        let start = info.origin.start as usize;
        let end = start + old;
        let ceilings = Limits::ceilings();
        let line = info.start_line as usize - old + path.len() + b"\r\n".len();
        if line > ceilings.max_start_line() {
            return Err(UsageError::InvalidRequest(
                ceilings.over_start_line().into(),
            ));
        }
        if u32::try_from(bytes.len() - old + path.len()).is_err() {
            return Err(UsageError::HeadersTooLarge);
        }
        let mut edited = Vec::with_capacity(bytes.len() - old + path.len());
        edited.extend_from_slice(&bytes[..start]);
        edited.extend_from_slice(path.as_bytes());
        edited.extend_from_slice(&bytes[end..]);
        self.replace_head(edited, &ceilings)
    }

    /// Takes fields away and puts others in their place, all at once or not at all.
    /// First every field goes that has a name in `changes`, in any case. Then each
    /// value that is given is added behind the fields that are left, in the order of
    /// `changes`. So `None` takes a field away, `Some` replaces it, and a name with
    /// two values leaves two fields. The request line and the lines of all other
    /// fields stay as they were received.
    ///
    /// The result is the head that a client would have sent with these fields, read by
    /// the code that reads one from the wire. What the head says of the body, the
    /// connection and the host follows from them: without `content-length` and
    /// `transfer-encoding` there is no body, whatever a connection has brought. Whoever
    /// replaces a body changes both in the same call. The [`Limits`] that the head was
    /// read under do not count here, only [`Limits::ceilings`].
    ///
    /// # Errors
    ///
    /// [`UsageError::InvalidHeaderName`], [`UsageError::InvalidHeaderValue`] or
    /// [`UsageError::BareCr`] for a name or a value that no field can have.
    /// [`UsageError::InvalidRequest`] if the parser refuses the result, such as
    /// one of HTTP/1.1 without `host`, one of HTTP/1.0 with `transfer-encoding`, or one with
    /// that and a `content-length`. The head stays as it was then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyFraming, Limits, Method, OwnedRequestHead, UsageError};
    ///
    /// let fields = [
    ///     ("host", &b"a"[..]),
    ///     ("content-encoding", b"gzip"),
    ///     ("transfer-encoding", b"chunked"),
    /// ];
    /// let mut head = OwnedRequestHead::build(&Method::POST, "/", fields, &Limits::new())?;
    /// head.set_headers(&[
    ///     ("content-encoding", None),
    ///     ("transfer-encoding", None),
    ///     ("content-length", Some(b"9")),
    /// ])?;
    /// assert_eq!(head.view().header("content-encoding"), None);
    /// assert_eq!(head.view().framing(), BodyFraming::Length(9));
    /// assert!(matches!(
    ///     head.set_headers(&[("host", None)]),
    ///     Err(UsageError::InvalidRequest(_))
    /// ));
    /// assert_eq!(head.view().host(), Some("a"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_headers(&mut self, changes: &[(&str, Option<&[u8]>)]) -> Result<(), UsageError> {
        for &(name, value) in changes {
            validate_field(name, value.unwrap_or_default())?;
        }
        // Both lists can be long, and a client can have a say in both.
        let mut names: Vec<&[u8]> = changes.iter().map(|(name, _)| name.as_bytes()).collect();
        names.sort_unstable_by(|a, b| cmp_ignore_case(a, b));
        let old = &self.block.bytes;
        let fields = &self.block.fields;
        // The lines are back to back, up to the empty one.
        let end = old.len() - b"\r\n".len();
        let kept: Vec<&[u8]> = (fields.iter().enumerate())
            .filter(|(_, field)| {
                let name = field.name.get(old);
                names
                    .binary_search_by(|n| cmp_ignore_case(n, name))
                    .is_err()
            })
            .map(|(at, field)| {
                let next = fields.get(at + 1);
                &old[field.name.start as usize..next.map_or(end, |next| next.name.start as usize)]
            })
            .collect();
        let added = || {
            changes
                .iter()
                .filter_map(|&(name, value)| Some((name, value?)))
        };
        if kept.len() == fields.len() && added().next().is_none() {
            return Ok(());
        }

        let limits = Limits::ceilings();
        let lines = kept.iter().map(|line| line.len());
        let section = lines
            .chain(added().map(|(name, value)| field_line_len(name.as_bytes(), value)))
            .fold(b"\r\n".len(), usize::saturating_add);
        if section > limits.max_header_bytes() {
            return Err(UsageError::InvalidRequest(
                limits.over_header_bytes().into(),
            ));
        }
        let start = &old[..self.info.start_line as usize + b"\r\n".len()];
        let mut bytes = Vec::with_capacity(start.len() + section);
        bytes.extend_from_slice(start);
        for line in kept {
            bytes.extend_from_slice(line);
        }
        for (name, value) in added() {
            write_field(&mut bytes, name, value);
        }
        bytes.extend_from_slice(b"\r\n");
        self.replace_head(bytes, &limits)
    }

    fn replace_head(&mut self, bytes: Vec<u8>, limits: &Limits) -> Result<(), UsageError> {
        let (fields, start_line) =
            parts::scan(&bytes, limits).map_err(UsageError::InvalidRequest)?;
        let block = crate::headers::IndexedHead { bytes, fields };
        *self = Self::indexed(block, start_line, limits).map_err(UsageError::InvalidRequest)?;
        Ok(())
    }

    /// Clear the head and return its allocations to the caller.
    #[must_use]
    pub fn recycle(mut self) -> HeadStorage {
        self.block.clear();
        HeadStorage(self.block)
    }
}

#[cfg(feature = "client")]
/// A response head that owns its bytes, made from a status and fields with
/// [`build`](Self::build). `Debug` shows it as it does [`ResponseHead`], without
/// its values.
///
/// # Examples
///
/// See [`build`](Self::build).
#[derive(Clone)]
pub struct OwnedResponseHead {
    block: crate::headers::IndexedHead,
    info: ResponseInfo,
}

#[cfg(feature = "client")]
impl OwnedResponseHead {
    /// The head of an HTTP/1.1 response that did not come over a connection, or
    /// that another HTTP layer has read, from its parts: what
    /// [`OwnedRequestHead::build`](crate::OwnedRequestHead::build) is for a
    /// request. The rules and `limits` are those of [`crate::parse_response_head`], with
    /// `request_method` for how the body is framed. A name or value that would end
    /// its line early is refused, and so is whitespace around a value.
    ///
    /// Nothing is added, and the reason phrase is empty. `fields` is asked for no
    /// more once the head is over [`Limits::max_head_bytes`].
    ///
    /// # Errors
    ///
    /// As for [`OwnedRequestHead::build`](crate::OwnedRequestHead::build), with those
    /// of [`crate::parse_response_head`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyFraming, Limits, Method, OwnedResponseHead, PeerError, status};
    ///
    /// let build = |value: &[u8]| {
    ///     let fields = [("content-length", value)];
    ///     OwnedResponseHead::build(Method::GET, status::OK, fields, &Limits::new())
    /// };
    /// assert_eq!(build(b"2")?.view().framing(), BodyFraming::Length(2));
    /// assert_eq!(build(b" 2").unwrap_err(), PeerError::InvalidHeaderValue);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build<'f>(
        request_method: impl Into<ResponseContext>,
        status: crate::Status,
        fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
        limits: &Limits,
    ) -> Result<Self, PeerError> {
        let line = format!("HTTP/1.1 {status} ");
        let (block, start_line) = parts::build(&[line.as_bytes()], fields, limits)?;
        let info = crate::parse::interpret::interpret_response(
            &block.bytes,
            start_line,
            &block.fields,
            limits,
            request_method.into(),
        )?;
        Ok(Self { block, info })
    }

    /// A view of the owned head, with every accessor of a borrowed one.
    ///
    /// # Examples
    ///
    /// See [`build`](Self::build).
    #[must_use]
    pub fn view(&self) -> ResponseHead<'_> {
        ResponseHead::new(&self.block.bytes, &self.block.fields, &self.info)
    }
}

#[cfg(feature = "client")]
impl fmt::Debug for OwnedResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

impl fmt::Debug for OwnedRequestHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// The result of a stateless parse: a complete head and how many bytes of
/// input were taken up to its end, or `Partial` when the input ends before the head does.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{FieldSpan, Limits, Parsed, parse_request_head};
///
/// let mut fields = [FieldSpan::default(); 16];
/// let parsed = parse_request_head(b"GET / HTTP/1.1\r\nHo", &Limits::new(), &mut fields)?;
/// assert!(matches!(parsed, Parsed::Partial));
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum Parsed<T> {
    /// A whole head. It ends `len` bytes into the input, where the body (if
    /// any) starts.
    Complete {
        /// The parsed head.
        head: T,
        /// The bytes of input that were taken: the head, and any empty lines
        /// before a request, which are not part of it.
        len: usize,
    },
    /// The input ends before the head does: call again with more input.
    Partial,
}

/// A request head from [`parse_request_head`], borrowing the input and the
/// caller's field array.
///
/// # Examples
///
/// See [`parse_request_head`].
#[derive(Clone, Copy)]
pub struct ParsedRequest<'a> {
    bytes: &'a [u8],
    fields: &'a [FieldSpan],
    info: RequestInfo,
}

impl ParsedRequest<'_> {
    /// The usual view of the head.
    ///
    /// # Examples
    ///
    /// See [`parse_request_head`].
    #[must_use]
    pub fn view(&self) -> RequestHead<'_> {
        RequestHead::new(self.bytes, self.fields, &self.info)
    }
}

impl fmt::Debug for ParsedRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// Parses one request head from the start of `input`, with the rules and
/// budgets of [`ServerConn`](crate::ServerConn) (the same scanner and
/// interpretation code), writing the field records into `fields`. Like it,
/// it skips empty lines before the request; the records count from the
/// request line, which [`RawHead::bytes`] starts with. Allocates nothing. Unlike `ServerConn`, it does not check for the HTTP/2
/// connection preface first; call [`is_h2_preface`](crate::is_h2_preface)
/// for that.
///
/// It is stateless: given more input after `Partial`, it parses again from
/// the start. A caller that receives a head in many small pieces and needs
/// linear total work should use `ServerConn`, which resumes where it
/// stopped.
///
/// # Errors
///
/// [`ParseError::FewSlots`] if `fields` is too short for a head that is within
/// `limits`. Otherwise every request parse error `ServerConn::poll` can return for a head,
/// except `UnexpectedEof` (running out of input is `Partial` here) and
/// `Http2Preface` (the preface is reported as
/// [`PeerError::UnsupportedVersion`]; call
/// [`is_h2_preface`](crate::is_h2_preface) first to tell them apart).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{FieldSpan, Limits, Parsed, parse_request_head};
///
/// let input = b"POST /notes HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
/// let mut fields = [FieldSpan::default(); 32];
/// let Parsed::Complete { head, len } = parse_request_head(input, &Limits::new(), &mut fields)? else {
///     panic!("incomplete");
/// };
/// let req = head.view();
/// assert_eq!(req.path(), "/notes");
/// assert_eq!(req.content_length(), Some(5));
/// assert_eq!(&input[len..], b"hello");
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn parse_request_head<'a>(
    input: &'a [u8],
    limits: &Limits,
    fields: &'a mut [FieldSpan],
) -> Result<Parsed<ParsedRequest<'a>>, ParseError> {
    let mut lines = LineScan::new();
    let mut sink = SliceSink::new(fields);
    let skipped = lines.skip_empty_lines(input, limits);
    let input = &input[skipped..];
    let len = match lines.advance(input, limits, HeadKind::Head, &mut sink)? {
        Scan::Partial => return Ok(Parsed::Partial),
        Scan::Done(len) => len,
    };
    let (slots, count) = sink.into_parts();
    let slots: &'a [FieldSpan] = slots;
    let fields = slots.get(..count).unwrap_or(&[]);
    let bytes = input.get(..len).unwrap_or(input);
    let head = ParsedRequest::interpret(bytes, lines.start_line(), fields, limits)?;
    Ok(Parsed::Complete {
        head,
        len: skipped + len,
    })
}

impl<'a> ParsedRequest<'a> {
    pub(crate) fn interpret(
        bytes: &'a [u8],
        start_line: usize,
        fields: &'a [FieldSpan],
        limits: &Limits,
    ) -> Result<Self, PeerError> {
        let info = interpret_request(bytes, start_line, fields, limits)?;
        Ok(Self {
            bytes,
            fields,
            info,
        })
    }
}

#[cfg(test)]
mod tests;
