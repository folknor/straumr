//! The bytes and offsets behind a parsed head, copying a head out
//! (reusing buffers), owned heads, and the stateless parsers.
//!
//! A head is its bytes plus `u32` spans into them, so it can be moved or
//! copied without re-parsing: [`RequestHead::copy_into`] copies the bytes
//! and spans into a caller's reused vectors and hands back the interpreted
//! [`HeadFacts`], and [`OwnedRequestHead::from_parts`] rebuilds a view from
//! them after checking that their structure is intact. The stateless
//! parsers run the connections' own scanner and interpretation over a
//! caller's slice, with the field records written into a caller's array:
//! they allocate nothing.

use std::fmt;

use crate::{
    FieldSpan, InvalidHead, Limits, PeerError, RequestHead, Span, TargetForm, UsageError,
    grammar::{check_field_value, is_host_value, is_ows, is_target_chars, is_token},
    memchr::find_byte,
    method::Kind,
    parse::{
        interpret::{RequestInfo, check_target, interpret_request, parse_version},
        scanner::{Field, HeadKind, LineScan, Scan, SliceSink},
    },
};

/// The bytes of a head and the spans of its parts, all relative to
/// [`bytes`](Self::bytes), as returned by [`RequestHead::raw`].
///
/// The bytes run from the first byte of the start line to the end of the blank
/// line that ends the head. Empty lines a client sent before a request, which
/// RFC 9112 section 2.2 lets a server skip, are not part of it. Spans for
/// parts a head does not have are empty: `status` on a request, `method` and
/// `target` on a response.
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
/// assert_eq!(raw.method().get(raw.bytes()), b"GET");
/// assert_eq!(raw.target().get(raw.bytes()), b"/a");
/// assert_eq!(raw.version().get(raw.bytes()), b"HTTP/1.1");
/// assert!(raw.status().is_empty());
/// assert_eq!(raw.fields().len(), 1);
/// ```
#[derive(Clone, Copy)]
pub struct RawHead<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) start_line: Span,
    pub(crate) method: Span,
    pub(crate) target: Span,
    pub(crate) version: Span,
    pub(crate) status: Span,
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

    /// The method (requests; empty for a response).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn method(&self) -> Span {
        self.method
    }

    /// The request target (requests; empty for a response).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn target(&self) -> Span {
        self.target
    }

    /// The protocol version as received (`HTTP/1.0`, `HTTP/1.1`, or another
    /// `HTTP/1.x`, which `version()` reports as `Http11`).
    ///
    /// # Examples
    ///
    /// See [`RawHead`].
    #[must_use]
    pub fn version(&self) -> Span {
        self.version
    }

    /// The three status digits (responses; empty for a request).
    ///
    #[must_use]
    pub fn status(&self) -> Span {
        self.status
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

/// The interpreted facts of a request head (method, version, framing,
/// keep-alive, upgrade and expectation flags, target form, and the spans of
/// the host and of the target's parts), so a view can be rebuilt from
/// copied bytes without parsing them again. Returned by
/// [`RequestHead::copy_into`], taken by [`OwnedRequestHead::from_parts`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::{OwnedRequestHead, ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// let (mut bytes, mut fields) = (Vec::new(), Vec::new());
/// let facts = req.copy_into(&mut bytes, &mut fields);
/// let owned = OwnedRequestHead::from_parts(bytes, fields, facts)?;
/// assert_eq!(owned.view().path(), "/x");
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadFacts {
    info: RequestInfo,
}

/// The length of a validated head inside `bytes`: the line that holds the
/// last field value (or the start line) ends at the next LF, and the blank
/// line's CRLF follows it.
pub(crate) fn head_len(bytes: &[u8], start_line: u32, fields: &[Field]) -> usize {
    let after = fields.last().map_or(start_line, |f| f.value.end) as usize;
    match bytes.get(after..).and_then(|rest| find_byte(b'\n', rest)) {
        Some(lf) => (after + lf + 1 + 2).min(bytes.len()),
        None => bytes.len(),
    }
}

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
        let bytes = head.get(..head_len(head, end, fields)).unwrap_or(head);
        RawHead {
            bytes,
            start_line: Span { start: 0, end },
            method: info.method_span,
            target: info.target,
            version: Span {
                start: info.target.end.saturating_add(1),
                end,
            },
            status: Span::default(),
            fields,
        }
    }

    /// Copies the head bytes (one copy) and field spans into `bytes` and
    /// `fields`, which are cleared first, and returns the interpreted facts:
    /// with them, [`OwnedRequestHead::from_parts`] rebuilds a
    /// view without parsing again. Once the vectors have grown to the
    /// largest head seen, the copy allocates nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{OwnedRequestHead, ServerConn, ServerEvent};
    ///
    /// // A pool's buffers, reused for every request.
    /// let (mut bytes, mut fields) = (Vec::with_capacity(4096), Vec::with_capacity(64));
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let facts = req.copy_into(&mut bytes, &mut fields);
    /// assert_eq!(bytes, b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n");
    /// let owned = OwnedRequestHead::from_parts(bytes, fields, facts)?;
    /// assert_eq!(owned.view().content_length(), Some(2));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use = "the facts are needed to rebuild a view from the copied bytes"]
    pub fn copy_into(&self, bytes: &mut Vec<u8>, fields: &mut Vec<FieldSpan>) -> HeadFacts {
        let raw = self.raw();
        bytes.clear();
        bytes.extend_from_slice(raw.bytes);
        fields.clear();
        fields.extend_from_slice(raw.fields);
        HeadFacts {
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
        let raw = self.raw();
        OwnedRequestHead {
            block: crate::headers::FieldBlock {
                bytes: raw.bytes.to_vec(),
                fields: raw.fields.to_vec(),
            },
            facts: HeadFacts {
                info: *self.parts().2,
            },
        }
    }
}

/// A request head that owns its bytes and spans: from
/// [`RequestHead::to_owned`], made from a method, a target and fields with
/// [`build`](Self::build), or rebuilt from saved parts with
/// [`from_parts`](Self::from_parts). `Debug` shows the head the way
/// [`RequestHead`] does, without its values.
///
/// # Examples
///
/// See [`RequestHead::to_owned`] and [`HeadFacts`].
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedRequestHead {
    block: crate::headers::FieldBlock,
    facts: HeadFacts,
}

struct BoundedHead<'a> {
    bytes: &'a mut Vec<u8>,
    room: usize,
}

impl crate::Output for BoundedHead<'_> {
    fn put(&mut self, part: &[u8]) {
        let left = self.room - self.bytes.len();
        self.bytes.extend_from_slice(&part[..part.len().min(left)]);
    }
}

impl OwnedRequestHead {
    /// The head of an HTTP/1.1 request that did not come over a connection,
    /// from its parts. They are written out as a client would write them, one
    /// `name: value` line for each field in the order given, and the result is
    /// scanned and interpreted by the code that reads a head from the wire, so
    /// `limits` and every other rule apply as they do there. A part that would
    /// end its line early or start another one is refused before that.
    /// Whitespace around a value is no part of it, as on the wire.
    ///
    /// Nothing is added: without a `host` field the head is refused, and a
    /// body is what `content-length` or `transfer-encoding` says. Writing stops
    /// with the first byte over [`Limits::max_head_bytes`], and `fields` is
    /// asked for no more then.
    ///
    /// # Errors
    ///
    /// Every error [`parse_request_head`] has for such a head. Which one is
    /// not specified if there is more than one thing wrong with it.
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
        // One byte over the budget is enough for the scanner to refuse it, by
        // the limit that is broken first.
        let room = limits.max_head_bytes() + 1;
        let mut bytes = Vec::new();
        let mut out = BoundedHead {
            bytes: &mut bytes,
            room,
        };
        crate::wire::write_request_line(&mut out, method.as_str().as_bytes(), target.as_bytes());
        let mut fields = fields.into_iter();
        while out.bytes.len() < room
            && let Some((name, value)) = fields.next()
        {
            if !is_token(name.as_bytes()) {
                return Err(PeerError::InvalidHeaderName);
            }
            check_field_value(value)?;
            crate::wire::write_field(&mut out, name, value);
        }
        crate::Output::put(&mut out, b"\r\n");

        let mut lines = LineScan::new();
        let mut fields = Vec::new();
        match lines.advance(&bytes, limits, HeadKind::Bounded, &mut fields)? {
            Scan::Done(len) if len == bytes.len() => {}
            // Only a head that was cut off can be anything else.
            _ => return Err(PeerError::HeadersTooLarge),
        }
        let info = interpret_request(&bytes, lines.start_line(), &fields, limits)?;
        Ok(Self {
            block: crate::headers::FieldBlock { bytes, fields },
            facts: HeadFacts { info },
        })
    }

    /// A view of the owned head, with every accessor of a borrowed one.
    ///
    /// # Examples
    ///
    /// See [`RequestHead::to_owned`].
    #[must_use]
    pub fn view(&self) -> RequestHead<'_> {
        RequestHead::new(&self.block.bytes, &self.block.fields, &self.facts.info)
    }

    /// Puts another path in the place of [`RequestHead::path`], for a server that
    /// takes one path for another. It is percent-encoded as in a target, and
    /// everything else stays: the query, the authority of an absolute-form
    /// target, the version and the fields. The [`Limits`] that the head was read
    /// under do not count here.
    ///
    /// # Errors
    ///
    /// [`UsageError::InvalidTarget`] for a path that does not start with a slash,
    /// or has a `?` or a byte that no target may have, and for a target that has
    /// no path: `*` and that of `CONNECT`. [`UsageError::HeadersTooLarge`] for a
    /// head of more than 4 GiB. The head stays as it was then.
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
        if !matches!(
            view.target_form(),
            TargetForm::Origin | TargetForm::Absolute
        ) || !path.starts_with('/')
            || path.contains('?')
            || !is_target_chars(path.as_bytes())
        {
            return Err(UsageError::InvalidTarget);
        }
        if view.path() == path {
            return Ok(());
        }
        let (bytes, info) = (&mut self.block.bytes, &mut self.facts.info);
        // Not the length of the view's path: that is a slash where an
        // absolute-form target has none.
        let origin = info.origin.get(bytes);
        let old = find_byte(b'?', origin).unwrap_or(origin.len());
        let start = info.origin.start as usize;
        let end = start + old;
        if u32::try_from(bytes.len() - old + path.len()).is_err() {
            return Err(UsageError::HeadersTooLarge);
        }
        bytes.splice(start..end, path.bytes());
        // All of these are behind the path, or end with it.
        let (from, to) = (Span::new(0, end).end, Span::new(0, start + path.len()).end);
        let shift = |at: &mut u32| *at = *at - from + to;
        for end in [
            &mut info.origin.end,
            &mut info.target.end,
            &mut info.start_line,
        ] {
            shift(end);
        }
        let values = self.block.fields.iter_mut().map(|field| &mut field.value);
        for span in values.chain(info.host.as_mut()) {
            shift(&mut span.start);
            shift(&mut span.end);
        }
        for field in &mut self.block.fields {
            shift(&mut field.name.start);
            shift(&mut field.name.end);
        }
        Ok(())
    }

    /// Rebuilds an owned head from copied parts ([`RequestHead::copy_into`]),
    /// checking first that they still describe one head: every span lies
    /// inside `bytes`, which starts with the start line; that and every field
    /// line have the structure the parser accepted (method, target, and version where the
    /// facts say, each field name a token followed by a colon, each value
    /// without control bytes or surrounding whitespace, the lines in order
    /// and back to back, the blank line last). The target form, authority
    /// and origin boundaries must still match. Any Host must be unique,
    /// valid and at its recorded span. A pooled buffer whose
    /// structure was changed is refused, never read. The check is
    /// structural, not an integrity check: a change that keeps every rule (a
    /// different target, `Host`, or field value of valid bytes) is accepted,
    /// so a pooled buffer that crosses a trust boundary needs its own MAC.
    ///
    /// The framing facts themselves (body length, keep-alive) are taken as
    /// given: they come from the same trusted copy, and recomputing them
    /// would be the parse this is meant to avoid.
    ///
    /// # Errors
    ///
    /// [`UsageError::InvalidHead`], naming the first rule that failed.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{InvalidHead, OwnedRequestHead, ServerConn, ServerEvent, UsageError};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let (mut bytes, mut fields) = (Vec::new(), Vec::new());
    /// let facts = req.copy_into(&mut bytes, &mut fields);
    /// bytes[16] = b' '; // the first field name now starts with a space
    /// assert!(matches!(
    ///     OwnedRequestHead::from_parts(bytes, fields, facts),
    ///     Err(UsageError::InvalidHead(InvalidHead::FieldName))
    /// ));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn from_parts(
        bytes: Vec<u8>,
        fields: Vec<FieldSpan>,
        facts: HeadFacts,
    ) -> Result<Self, UsageError> {
        validate(&bytes, &fields, &facts.info).map_err(UsageError::InvalidHead)?;
        Ok(Self {
            block: crate::headers::FieldBlock { bytes, fields },
            facts,
        })
    }

    /// Gives the parts back, so a buffer pool can reuse the vectors for
    /// the next head without allocating.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let (mut bytes, mut fields, _facts) = req.to_owned().into_parts();
    /// let capacity = bytes.capacity();
    /// bytes.clear();
    /// fields.clear();
    /// assert_eq!(bytes.capacity(), capacity);
    /// ```
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, Vec<FieldSpan>, HeadFacts) {
        (self.block.bytes, self.block.fields, self.facts)
    }

    /// Drops the head, zeroing its bytes first, including any spare
    /// capacity (a vector reused through [`RequestHead::copy_into`] can
    /// still hold an earlier, longer head there). A plain drop frees the
    /// bytes as they are, so an `Authorization` or `Cookie` value lingers
    /// in freed memory; call this where
    /// [`ServerConn::set_wipe`](crate::ServerConn::set_wipe) is on. A clone
    /// is a separate copy and needs its own `wipe`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// conn.set_wipe(true);
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer s3cret\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
    /// let head = req.to_owned();
    /// assert_eq!(head.view().path(), "/");
    /// head.wipe();
    /// ```
    pub fn wipe(self) {
        let mut bytes = self.block.bytes;
        let capacity = bytes.capacity();
        bytes.resize(capacity, 0);
        crate::buffer::zero(&mut bytes);
        #[cfg(all(test, feature = "client"))]
        crate::wipe_growth::inspect(&bytes);
    }
}

impl fmt::Debug for OwnedRequestHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.view(), f)
    }
}

/// The checks behind [`OwnedRequestHead::from_parts`].
fn validate(bytes: &[u8], fields: &[Field], info: &RequestInfo) -> Result<(), InvalidHead> {
    let len = bytes.len();
    let sl = Span {
        start: 0,
        end: info.start_line,
    };
    if !sl.fits(len) || sl.is_empty() {
        return Err(InvalidHead::StartLineSpan);
    }
    if bytes.get(sl.end as usize..sl.end as usize + 2) != Some(b"\r\n") {
        return Err(InvalidHead::StartLineEnd);
    }
    // method SP target SP version
    let m = info.method_span;
    let t = info.target;
    if m.start != sl.start || m.is_empty() || !m.fits(len) {
        return Err(InvalidHead::MethodSpan);
    }
    if !is_token(m.get(bytes)) || Kind::from_bytes(m.get(bytes)) != info.method {
        return Err(InvalidHead::MethodMismatch);
    }
    if t.start != m.end + 1
        || t.is_empty()
        || t.end >= sl.end
        || bytes.get(m.end as usize) != Some(&b' ')
    {
        return Err(InvalidHead::TargetSpan);
    }
    if bytes.get(t.end as usize) != Some(&b' ') {
        return Err(InvalidHead::TargetEnd);
    }
    let target = check_target(info.method, t.get(bytes)).map_err(|_| InvalidHead::InvalidTarget)?;
    if target.form != info.target_form {
        return Err(InvalidHead::InvalidTarget);
    }
    let version = Span {
        start: t.end + 1,
        end: sl.end,
    };
    if parse_version(version.get(bytes)) != Ok(info.version) {
        return Err(InvalidHead::VersionMismatch);
    }
    let (authority, origin) = target.spans(t);
    if origin != info.origin {
        return Err(InvalidHead::OriginSpan);
    }
    if authority != info.authority {
        return Err(InvalidHead::AuthoritySpan);
    }
    // Field lines, back to back after the start line.
    let mut pos = sl.end as usize + 2;
    let mut host = None;
    for field in fields {
        let (name, value) = (field.name, field.value);
        if name.start as usize != pos || name.is_empty() || !name.fits(len) {
            return Err(InvalidHead::FieldStart);
        }
        if !is_token(name.get(bytes)) || bytes.get(name.end as usize) != Some(&b':') {
            return Err(InvalidHead::FieldName);
        }
        if !value.fits(len) || value.start < name.end + 1 {
            return Err(InvalidHead::ValueSpan);
        }
        let lead = Span {
            start: name.end + 1,
            end: value.start,
        };
        if !lead.get(bytes).iter().all(|&b| is_ows(b)) {
            return Err(InvalidHead::BeforeValue);
        }
        let v = value.get(bytes);
        if v.first().is_some_and(|&b| is_ows(b)) || v.last().is_some_and(|&b| is_ows(b)) {
            return Err(InvalidHead::ValueWhitespace);
        }
        if check_field_value(v).is_err() {
            return Err(InvalidHead::FieldValue);
        }
        if name.get(bytes).eq_ignore_ascii_case(b"host") {
            if host.is_some() || !is_host_value(v) {
                return Err(InvalidHead::HostSpan);
            }
            host = Some(value);
        }
        let mut end = value.end as usize;
        while bytes.get(end).is_some_and(|&b| is_ows(b)) {
            end += 1;
        }
        if bytes.get(end..end + 2) != Some(b"\r\n") {
            return Err(InvalidHead::FieldEnd);
        }
        pos = end + 2;
    }
    if pos + 2 != len || bytes.get(pos..) != Some(b"\r\n") {
        return Err(InvalidHead::HeadEnd);
    }
    if host != info.host {
        return Err(InvalidHead::HostSpan);
    }
    Ok(())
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

    /// The interpreted facts, as [`RequestHead::copy_into`] returns them.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FieldSpan, Limits, Parsed, parse_request_head};
    ///
    /// let mut fields = [FieldSpan::default(); 4];
    /// let Parsed::Complete { head, .. } = parse_request_head(b"GET / HTTP/1.0\r\n\r\n", &Limits::new(), &mut fields)? else { panic!() };
    /// let _facts = head.facts();
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn facts(&self) -> HeadFacts {
        HeadFacts { info: self.info }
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
/// stopped. A head with more fields than `fields` holds is
/// [`PeerError::TooManyHeaders`] (as is one over
/// [`Limits::max_headers`]).
///
/// # Errors
///
/// Every request parse error `ServerConn::poll` can return for a head,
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
) -> Result<Parsed<ParsedRequest<'a>>, PeerError> {
    let mut lines = LineScan::new();
    let mut sink = SliceSink::new(fields);
    let skipped = lines.skip_empty_lines(input, limits);
    let input = &input[skipped..];
    let len = match lines.advance(input, limits, HeadKind::Bounded, &mut sink)? {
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
mod tests {

    use super::*;
    use crate::{ServerConn, ServerEvent};

    fn owned_parts(input: &[u8]) -> (Vec<u8>, Vec<FieldSpan>, HeadFacts) {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(input);
        let Ok(ServerEvent::Request(req)) = conn.poll() else {
            panic!("no request in {input:?}");
        };
        let (mut bytes, mut fields) = (Vec::new(), Vec::new());
        let facts = req.copy_into(&mut bytes, &mut fields);
        (bytes, fields, facts)
    }

    #[test]
    fn test_span_get_and_len_never_panic() {
        let head = b"abc";
        assert_eq!(Span { start: 0, end: 3 }.get(head), b"abc");
        assert_eq!(Span { start: 2, end: 9 }.get(head), b"");
        assert_eq!(Span { start: 3, end: 1 }.get(head), b"");
        assert_eq!(Span { start: 3, end: 1 }.len(), 0);
        assert_eq!(
            Span {
                start: u32::MAX,
                end: u32::MAX
            }
            .get(head),
            b""
        );
        assert!(Span { start: 1, end: 1 }.is_empty());
    }

    #[test]
    fn test_raw_head_spans_point_at_the_parts() {
        let (bytes, fields, _) =
            owned_parts(b"\r\nPUT /f?q HTTP/1.0\r\nX:  v \r\nHost: h\r\n\r\nbody");
        assert_eq!(bytes, b"PUT /f?q HTTP/1.0\r\nX:  v \r\nHost: h\r\n\r\n");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].value.get(&bytes), b"v");
        let mut conn = ServerConn::new();
        let _taken = conn.feed(&bytes);
        let Ok(ServerEvent::Request(req)) = conn.poll() else {
            panic!()
        };
        let raw = req.raw();
        assert_eq!(raw.bytes(), &bytes[..]);
        assert_eq!(raw.start_line().get(raw.bytes()), b"PUT /f?q HTTP/1.0");
        assert_eq!(raw.version().get(raw.bytes()), b"HTTP/1.0");
        assert!(!format!("{raw:?}").contains("PUT"));
    }

    #[test]
    fn test_owned_head_view_equals_original() {
        let input = b"GET http://a.test/p?q=1 HTTP/1.1\r\nHost: b\r\nCookie: s=1\r\nVia: 1.1 x\r\nVia: 1.1 y\r\n\r\n";
        let mut conn = ServerConn::new();
        let _taken = conn.feed(input);
        let Ok(ServerEvent::Request(req)) = conn.poll() else {
            panic!()
        };
        let owned = req.to_owned();
        let view = owned.view();
        assert_eq!(view.method_str(), req.method_str());
        assert_eq!(view.target(), req.target());
        assert_eq!(view.target_form(), req.target_form());
        assert_eq!(view.path(), req.path());
        assert_eq!(view.query(), req.query());
        assert_eq!(view.host(), req.host());
        assert_eq!(view.version(), req.version());
        assert_eq!(view.framing(), req.framing());
        assert_eq!(view.persistence(), req.persistence());
        assert!(view.headers().eq(req.headers()));
        assert!(view.header_all("via").eq(req.header_all("via")));
        assert_eq!(format!("{owned:?}"), format!("{req:?}"));
        let (b, f, facts) = owned_parts(input);
        let rebuilt = OwnedRequestHead::from_parts(b, f, facts).unwrap();
        assert_eq!(rebuilt, owned);
    }

    #[test]
    fn connect_with_a_star_in_the_host_is_authority_form() {
        let (bytes, fields, facts) =
            owned_parts(b"CONNECT *example:443 HTTP/1.1\r\nHost: proxy\r\n\r\n");
        let owned = OwnedRequestHead::from_parts(bytes, fields, facts).unwrap();
        assert_eq!(owned.view().target_form(), crate::TargetForm::Authority);
        assert_eq!(owned.view().host(), Some("*example:443"));
    }

    #[test]
    fn copied_target_spans_must_still_describe_the_same_parts() {
        let (_, _, facts) = owned_parts(b"GET http://a/b HTTP/1.1\r\nHost: h\r\n\r\n");
        for (target, expected_host) in [
            ("http://a/b", Some("a")),
            ("http://c/d", Some("c")),
            ("http://a?b", Some("a")),
            ("http://ab/", None),
            ("ftp://ab/c", None),
            ("/123456789", None),
        ] {
            let wire = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            let (bytes, fields, _) = owned_parts(wire.as_bytes());
            let rebuilt = OwnedRequestHead::from_parts(bytes, fields, facts);
            if let Some(host) = expected_host {
                assert_eq!(rebuilt.unwrap().view().host(), Some(host));
            } else {
                assert!(
                    matches!(rebuilt, Err(UsageError::InvalidHead(_))),
                    "{target}"
                );
            }
        }
    }

    #[test]
    fn copied_host_must_still_be_unique_valid_and_at_its_recorded_span() {
        for (original, changed) in [
            ("Host: a", "Host: /"),
            ("Host: a\r\nTest: b", "Host: a\r\nHOST: b"),
            ("Test: a", "Host: a"),
        ] {
            let wire = format!("GET / HTTP/1.0\r\n{original}\r\n\r\n");
            let (_, fields, facts) = owned_parts(wire.as_bytes());
            let bytes = wire.replace(original, changed).into_bytes();
            assert_eq!(
                OwnedRequestHead::from_parts(bytes, fields, facts),
                Err(UsageError::InvalidHead(InvalidHead::HostSpan))
            );
        }
    }

    #[test]
    fn test_from_parts_accepts_every_valid_copy() {
        for input in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            b"\r\n\r\nGET / HTTP/1.0\r\n\r\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a\r\nX:\r\nY: \t \r\n\r\n",
            b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: \r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            let (b, f, facts) = owned_parts(input);
            assert!(
                OwnedRequestHead::from_parts(b, f, facts).is_ok(),
                "{input:?}"
            );
        }
    }

    /// Every way a pooled buffer can be changed after the copy is refused.
    #[test]
    fn test_from_parts_refuses_every_tampered_part() {
        let input = b"GET /a HTTP/1.1\r\nHost: h\r\nX-Two: v\r\n\r\n";
        let (bytes, fields, facts) = owned_parts(input);
        let refused = |b: Vec<u8>, f: Vec<FieldSpan>, facts: HeadFacts| {
            matches!(
                OwnedRequestHead::from_parts(b, f, facts),
                Err(UsageError::InvalidHead(_))
            )
        };
        // Bytes changed under the spans.
        let tamper_byte = |i: usize, b: u8| {
            let mut v = bytes.clone();
            v[i] = b;
            v
        };
        assert_eq!(
            OwnedRequestHead::from_parts(tamper_byte(0, b'P'), fields.clone(), facts),
            Err(UsageError::InvalidHead(InvalidHead::MethodMismatch))
        );
        assert!(refused(tamper_byte(3, b'_'), fields.clone(), facts)); // SP after method
        assert!(refused(tamper_byte(5, b'#'), fields.clone(), facts)); // target byte
        assert!(refused(tamper_byte(13, b'2'), fields.clone(), facts)); // version
        assert!(refused(tamper_byte(15, b'X'), fields.clone(), facts)); // start-line CRLF
        assert!(refused(tamper_byte(17, b' '), fields.clone(), facts)); // name
        assert!(refused(tamper_byte(21, b'='), fields.clone(), facts)); // colon
        assert!(refused(tamper_byte(23, 0), fields.clone(), facts)); // value control byte
        assert!(refused(tamper_byte(24, b'x'), fields.clone(), facts)); // field CRLF
        let mut shorter = bytes.clone();
        let _ = shorter.pop();
        assert!(refused(shorter, fields.clone(), facts)); // blank line cut
        let mut longer = bytes.clone();
        longer.push(b'x');
        assert!(refused(longer, fields.clone(), facts)); // bytes past the head
        for before in [&b"x\r\n"[..], b"\r\n"] {
            let leading = [before, &bytes].concat();
            assert!(refused(leading, fields.clone(), facts)); // before the start line
        }
        // Spans moved.
        let tamper_field = |i: usize, change: &dyn Fn(&mut FieldSpan)| {
            let mut f = fields.clone();
            change(&mut f[i]);
            f
        };
        assert!(refused(
            bytes.clone(),
            tamper_field(0, &|f| f.name.end += 1),
            facts
        ));
        assert!(refused(
            bytes.clone(),
            tamper_field(0, &|f| f.name.start += 1),
            facts
        ));
        assert!(refused(
            bytes.clone(),
            tamper_field(0, &|f| f.value.end += 50),
            facts
        ));
        assert!(refused(
            bytes.clone(),
            tamper_field(0, &|f| f.value.start = 0),
            facts
        ));
        assert!(refused(
            bytes.clone(),
            tamper_field(1, &|f| f.value.end -= 1),
            facts
        ));
        assert!(refused(
            bytes.clone(),
            tamper_field(1, &|f| *f = FieldSpan::default()),
            facts
        ));
        let mut swapped = fields.clone();
        swapped.swap(0, 1);
        assert!(refused(bytes.clone(), swapped, facts)); // out of order
        let mut dropped = fields.clone();
        let _ = dropped.pop();
        assert!(refused(bytes.clone(), dropped, facts)); // a line no span covers
        let mut doubled = fields.clone();
        doubled.push(fields[1]);
        assert!(refused(bytes.clone(), doubled, facts)); // overlapping
        // Facts moved.
        let tamper_facts = |change: &dyn Fn(&mut RequestInfo)| {
            let mut info = facts.info;
            change(&mut info);
            HeadFacts { info }
        };
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.start_line += 1)
        ));
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.target.end += 1)
        ));
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.method = Kind::Post)
        ));
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.host = Some(fields[1].value))
        ));
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.origin = Span { start: 0, end: 3 })
        ));
        assert!(refused(
            bytes.clone(),
            fields.clone(),
            tamper_facts(&|i| i.authority = Some(Span { start: 0, end: 3 }))
        ));
        // The untouched parts are still accepted.
        assert!(OwnedRequestHead::from_parts(bytes, fields, facts).is_ok());
    }

    fn build(target: &str, fields: &[(&str, &[u8])]) -> Result<OwnedRequestHead, PeerError> {
        let method = crate::Method::POST;
        OwnedRequestHead::build(&method, target, fields.iter().copied(), &Limits::new())
    }

    #[test]
    fn a_built_head_is_the_one_the_wire_gives() {
        let fields: [(&str, &[u8]); 5] = [
            ("Host", b"a:80"),
            ("Connection", b"upgrade"),
            ("Upgrade", b"websocket"),
            ("X-Obs", b" \t\xff x\t "),
            ("Content-Length", b"3"),
        ];
        let wire = b"POST http://b/p?q HTTP/1.1\r\nHost: a:80\r\nConnection: upgrade\r\nUpgrade: websocket\r\nX-Obs:  \t\xff x\t \r\nContent-Length: 3\r\n\r\n";
        let (bytes, spans, facts) = owned_parts(wire);
        let built = build("http://b/p?q", &fields).unwrap();
        assert_eq!(
            built,
            OwnedRequestHead::from_parts(bytes, spans, facts).unwrap()
        );
        assert_eq!(built.view().header("x-obs"), Some(&b"\xff x"[..]));
    }

    /// It is the head that the wire would have given with the other path.
    #[test]
    fn a_path_is_replaced_and_nothing_else() {
        let head = |method: &str, target: &str, version: &str| {
            let fields = "X-A: 1\r\nHost:  h:80 \r\nX-Empty:\r\nCookie: s=1\r\n\r\n";
            let wire = format!("{method} {target} HTTP/{version}\r\n{fields}");
            let (bytes, fields, facts) = owned_parts(wire.as_bytes());
            OwnedRequestHead::from_parts(bytes, fields, facts).unwrap()
        };
        for version in ["1.0", "1.1"] {
            for (before, path, after) in [
                ("/a/", "/a", "/a"),
                ("/a/?q=/?", "/longer/path", "/longer/path?q=/?"),
                ("/", "//b", "//b"),
                ("/a", "/a", "/a"),
                ("http://x/a/?q", "/a", "http://x/a?q"),
                // There is no path in these.
                ("http://x?q", "/a", "http://x/a?q"),
                ("http://x", "/a", "http://x/a"),
                ("http://x?q", "/", "http://x?q"),
            ] {
                let mut changed = head("GET", before, version);
                changed.set_path(path).unwrap();
                assert_eq!(changed, head("GET", after, version), "{before}");
                assert_eq!(changed.view().path(), path);
                let (bytes, fields, facts) = changed.into_parts();
                assert!(OwnedRequestHead::from_parts(bytes, fields, facts).is_ok());
            }
            for (method, target, path) in [
                ("GET", "/a", ""),
                ("GET", "/a", "b"),
                ("GET", "/a", "/b?c"),
                ("GET", "/a", "/b c"),
                ("GET", "/a", "/b\r\nx: y"),
                ("GET", "/a", "/b#c"),
                ("GET", "/a", "http://x/"),
                ("GET", "/a", "/\u{e5}"),
                ("OPTIONS", "*", "/"),
                ("CONNECT", "x:1", "/"),
            ] {
                let mut kept = head(method, target, version);
                assert_eq!(kept.set_path(path), Err(UsageError::InvalidTarget));
                assert_eq!(kept, head(method, target, version));
            }
        }
    }

    /// For each byte, wherever it is: a part stays within its place, or the
    /// head is refused.
    #[test]
    fn no_part_of_a_built_head_can_become_another() {
        for b in 0..=u8::MAX {
            let value = [b'x', b, b'y'];
            match build("/", &[("host", b"a"), ("v", &value)]) {
                Ok(head) => {
                    assert_eq!(head.view().header("v"), Some(&value[..]));
                    assert_eq!(head.view().headers().len(), 2);
                }
                Err(_) => assert!(b < 0x20 || b == 0x7f, "{b}"),
            }
            let text = format!("x{}y", char::from(b));
            if let Ok(head) = build("/", &[("host", b"a"), (&text, b"v")]) {
                assert!(crate::grammar::is_tchar(b));
                assert_eq!(head.view().header(&text), Some(&b"v"[..]));
            }
            let target = format!("/{text}");
            if let Ok(head) = build(&target, &[("host", b"a")]) {
                assert_eq!(head.view().target(), target);
                assert_eq!(head.view().headers().len(), 1);
            }
        }
        for target in [
            "/a HTTP/1.1\r\nx: y\r\n\r\n",
            "/a HTTP/1.1\r\nx: y",
            "a",
            "",
        ] {
            assert_eq!(
                build(target, &[("host", b"a")]),
                Err(PeerError::InvalidTarget)
            );
        }
        for value in [&b"\r\n"[..], b"1\r\nx: 2", b"1\r\n\r\n", b"\n"] {
            assert!(build("/", &[("host", b"a"), ("v", value)]).is_err());
        }
        assert_eq!(
            build("/", &[("host", b"a"), ("", b"")]),
            Err(PeerError::InvalidHeaderName)
        );
    }

    #[test]
    fn a_built_head_is_refused_for_what_the_parser_refuses() {
        let length = ("content-length", &b"1"[..]);
        let host = ("host", &b"a"[..]);
        for (fields, error) in [
            (&[][..], PeerError::MissingHost),
            (&[host, host], PeerError::InvalidHost),
            (&[("host", b"a b")], PeerError::InvalidHost),
            (&[host, length, length], PeerError::DuplicateContentLength),
            (
                &[host, length, ("transfer-encoding", b"chunked")],
                PeerError::ConflictingFraming,
            ),
        ] {
            assert_eq!(build("/", fields), Err(error));
        }
    }

    /// The limits are those of the parser to the byte, and it names the one.
    #[test]
    fn a_built_head_has_the_budgets_of_the_parser() {
        let limits = Limits::new()
            .try_with_max_start_line(24)
            .and_then(|l| l.try_with_max_header_bytes(40))
            .and_then(|l| l.try_with_max_field_line(20))
            .and_then(|l| l.try_with_max_headers(3));
        let limits = limits.unwrap();
        let method = crate::Method::GET;
        for path in 0..12 {
            for value in 0..40 {
                for more in 0..5 {
                    let target = format!("/{}", "p".repeat(path));
                    let text = "v".repeat(value);
                    let mut fields = vec![("host", &b"a"[..]), ("x", text.as_bytes())];
                    fields.resize(2 + more, ("y", b""));
                    let mut wire = format!("GET {target} HTTP/1.1\r\n").into_bytes();
                    for (name, value) in &fields {
                        crate::wire::write_field(&mut wire, name, value);
                    }
                    wire.extend_from_slice(b"\r\n");
                    for total in [30, 45, 64] {
                        let limits = limits.try_with_max_head_bytes(total).unwrap();
                        let mut slots = [FieldSpan::default(); 8];
                        let parsed = match parse_request_head(&wire, &limits, &mut slots) {
                            Ok(Parsed::Complete { head, .. }) => Ok(head.view().to_owned()),
                            Ok(Parsed::Partial) => panic!("a whole head"),
                            Err(error) => Err(error),
                        };
                        let fields = fields.iter().copied();
                        let built = OwnedRequestHead::build(&method, &target, fields, &limits);
                        assert_eq!(built, parsed, "{path} {value} {more} {total}");
                    }
                }
            }
        }
        // It takes no more fields than it has room for.
        let many = Limits::new()
            .try_with_max_headers(crate::limits::MAX_FIELDS)
            .unwrap();
        for limits in [limits, many] {
            let mut left = limits.max_head_bytes() - b"GET / HTTP/1.1\r\n".len();
            let mut over = false;
            let endless = std::iter::from_fn(|| {
                assert!(!over, "there is no room for it");
                let line = b"x: 1\r\n".len();
                over = left < line;
                left = left.saturating_sub(line);
                Some(("x", &b"1"[..]))
            });
            let head = OwnedRequestHead::build(&method, "/", endless, &limits);
            assert!(matches!(
                head,
                Err(PeerError::TooManyHeaders | PeerError::HeadersTooLarge)
            ));
        }
    }

    #[test]
    fn test_stateless_request_parse_complete_partial_and_errors() {
        let mut fields = [FieldSpan::default(); 4];
        let input = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nGET";
        let Ok(Parsed::Complete { head, len }) =
            parse_request_head(input, &Limits::new(), &mut fields)
        else {
            panic!()
        };
        assert_eq!(len, input.len() - 3);
        assert_eq!(head.view().host(), Some("a"));
        for cut in 0..len {
            let mut fields = [FieldSpan::default(); 4];
            assert!(matches!(
                parse_request_head(&input[..cut], &Limits::new(), &mut fields),
                Ok(Parsed::Partial)
            ));
        }
        let mut fields = [FieldSpan::default(); 4];
        assert_eq!(
            parse_request_head(b"GET / HTTP/1.1\r\n\r\n", &Limits::new(), &mut fields).err(),
            Some(PeerError::MissingHost)
        );
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\nHost: a\r\n\r\n",
                &Limits::new(),
                &mut fields
            )
            .err(),
            Some(PeerError::BareLf)
        );
        // More fields than the caller's array holds.
        let mut one = [FieldSpan::default(); 1];
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n",
                &Limits::new(),
                &mut one
            )
            .err(),
            Some(PeerError::TooManyHeaders)
        );
        // Empty lines are taken with the head, use up its budget, and are
        // not in it. Which budget a head breaks first does not change.
        let input = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        for (whole, slots, error) in [
            (26, 0, Some(PeerError::HeadersTooLarge)),
            (27, 0, Some(PeerError::TooManyHeaders)),
            (27, 1, Some(PeerError::HeadersTooLarge)),
            (28, 0, Some(PeerError::TooManyHeaders)),
            (28, 1, Some(PeerError::HeadersTooLarge)),
            (29, 1, None),
        ] {
            let limits = Limits::new().try_with_max_head_bytes(whole).unwrap();
            match parse_request_head(input, &limits, &mut one[..slots]) {
                Ok(Parsed::Complete { head, len }) => {
                    assert_eq!((len, error), (input.len(), None));
                    let raw = head.view().raw();
                    assert_eq!(raw.bytes(), &input[2..]);
                    assert_eq!(raw.fields()[0].name, Span { start: 16, end: 20 });
                    assert_eq!(raw.fields()[0].value, Span { start: 22, end: 23 });
                }
                Ok(other) => panic!("{whole} {slots}: {other:?}"),
                Err(e) => assert_eq!(Some(e), error, "{whole} {slots}"),
            }
        }
        let mut none: [FieldSpan; 0] = [];
        assert!(matches!(
            parse_request_head(b"GET / HTTP/1.0\r\n\r\n", &Limits::new(), &mut none),
            Ok(Parsed::Complete { .. })
        ));
    }
}
