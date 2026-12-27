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
    FieldSpan, InvalidHead, Limits, ParseError, PeerError, RequestHead, Span, TargetForm,
    UsageError,
    fields::validate_field,
    forward::cmp_ignore_case,
    grammar::{check_field_value, is_host_value, is_ows, is_target_chars, is_token},
    memchr::find_byte,
    method::Kind,
    parse::{
        interpret::{RequestInfo, check_target, interpret_request, parse_version},
        parts,
        scanner::{Field, HeadKind, LineScan, Scan, SliceSink},
    },
    wire::{field_line_len, write_field},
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
        let line = crate::wire::request_line(method.as_str().as_bytes(), target.as_bytes());
        let (block, start_line) = parts::build(&line, fields, limits)?;
        let info = interpret_request(&block.bytes, start_line, &block.fields, limits)?;
        Ok(Self {
            block,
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
    /// under do not count here, only [`Limits::ceilings`].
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
        let ceilings = Limits::ceilings();
        let line = info.start_line as usize - old + path.len() + b"\r\n".len();
        if line > ceilings.max_start_line() {
            return Err(UsageError::InvalidRequest(ceilings.over_start_line()));
        }
        // Only a head out of `from_parts` can be so long.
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
            return Err(UsageError::InvalidRequest(limits.over_header_bytes()));
        }
        let start = &old[..self.facts.info.start_line as usize + b"\r\n".len()];
        // In one piece, so that no copy of a credential is left behind as it grows.
        let mut bytes = Vec::with_capacity(start.len() + section);
        bytes.extend_from_slice(start);
        for line in kept {
            bytes.extend_from_slice(line);
        }
        for (name, value) in added() {
            write_field(&mut bytes, name, value);
        }
        bytes.extend_from_slice(b"\r\n");
        let read = parts::scan(&bytes, &limits).and_then(|(fields, start_line)| {
            let info = interpret_request(&bytes, start_line, &fields, &limits)?;
            Ok((fields, info))
        });
        // Nobody can wipe later what is not kept, whichever that is.
        match read {
            Ok((fields, info)) => {
                erase(std::mem::replace(&mut self.block.bytes, bytes));
                self.block.fields = fields;
                self.facts = HeadFacts { info };
                Ok(())
            }
            Err(error) => {
                erase(bytes);
                Err(UsageError::InvalidRequest(error))
            }
        }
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
        erase(self.block.bytes);
    }
}

/// Frees them with zeros in all of the allocation.
fn erase(mut bytes: Vec<u8>) {
    let capacity = bytes.capacity();
    bytes.resize(capacity, 0);
    crate::buffer::zero(&mut bytes);
    #[cfg(all(test, feature = "client"))]
    crate::wipe_growth::inspect(&bytes);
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
            ("X-Obs", b"\xff \tx"),
            ("Content-Length", b"3"),
        ];
        let wire = b"POST http://b/p?q HTTP/1.1\r\nHost: a:80\r\nConnection: upgrade\r\nUpgrade: websocket\r\nX-Obs: \xff \tx\r\nContent-Length: 3\r\n\r\n";
        let (bytes, spans, facts) = owned_parts(wire);
        let built = build("http://b/p?q", &fields).unwrap();
        assert_eq!(
            built,
            OwnedRequestHead::from_parts(bytes, spans, facts).unwrap()
        );
        assert_eq!(built.view().header("x-obs"), Some(&b"\xff \tx"[..]));
    }

    /// A part is the value itself. Whoever has one with whitespace around it
    /// compares something else than what is sent on.
    #[test]
    fn a_built_head_takes_no_whitespace_around_a_value() {
        for value in [&b" v"[..], b"v ", b"\tv", b"v\t", b" ", b"\t"] {
            let built = build("/", &[("host", b"a"), ("v", value)]);
            assert_eq!(built, Err(PeerError::InvalidHeaderValue), "{value:?}");
        }
        let empty = build("/", &[("host", b"a"), ("v", b"")]).unwrap();
        assert_eq!(empty.view().header("v"), Some(&b""[..]));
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

    fn received(wire: &str) -> OwnedRequestHead {
        let (bytes, fields, facts) = owned_parts(wire.as_bytes());
        OwnedRequestHead::from_parts(bytes, fields, facts).unwrap()
    }

    /// It is the head that the wire would have given with the other fields, and the
    /// lines that stay are the same to the byte.
    #[test]
    fn fields_are_replaced_and_nothing_else() {
        type Changes = &'static [(&'static str, Option<&'static [u8]>)];
        let cases: [(&str, Changes, &str); 11] = [
            (
                "X:1\r\nx:  2 \r\nY:\t3\t\r\n",
                &[("x", None)],
                "Y:\t3\t\r\n",
            ),
            (
                "Y: 1\r\nX: 2\r\n",
                &[("X", None), ("absent", None)],
                "Y: 1\r\n",
            ),
            ("X: 1\r\n", &[("X", None)], ""),
            ("", &[("x", Some(b"\xc3\xa6"))], "x: \u{e6}\r\n"),
            // Taken away first, in whatever order they are named.
            (
                "a:1\r\nB: 2\r\nA: 3\r\nc:4\r\n",
                &[
                    ("A", Some(b"5")),
                    ("b", Some(b"")),
                    ("a", None),
                    ("a", Some(b"6")),
                ],
                "c:4\r\nA: 5\r\nb: \r\na: 6\r\n",
            ),
            // The host is found wherever it is by then.
            (
                "X: 1\r\nHost:  h:80 \r\n",
                &[("x", None)],
                "Host:  h:80 \r\n",
            ),
            (
                "Host: a\r\nX: 1\r\n",
                &[("host", Some(b"b"))],
                "X: 1\r\nhost: b\r\n",
            ),
            // What is said of the body and the connection goes by the fields.
            (
                "Host: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n",
                &[("content-length", None)],
                "Host: a\r\nExpect: 100-continue\r\n",
            ),
            (
                "Host: a\r\nContent-Length: 3\r\n",
                &[("content-length", Some(b"70000"))],
                "Host: a\r\ncontent-length: 70000\r\n",
            ),
            (
                "Host: a\r\nConnection: close, upgrade\r\nUpgrade: x\r\n",
                &[("connection", Some(b"upgrade"))],
                "Host: a\r\nUpgrade: x\r\nconnection: upgrade\r\n",
            ),
            (
                "Host: a\r\nConnection: keep-alive\r\nUpgrade: x\r\n",
                &[("connection", None), ("upgrade", None)],
                "Host: a\r\n",
            ),
        ];
        for start in [
            "POST /a?b HTTP/1.0",
            "POST http://x/a HTTP/1.1",
            "GET / HTTP/1.1",
        ] {
            for (before, changes, after) in cases {
                // Only HTTP/1.0 goes without one.
                let host = if start.ends_with("1.1") && !before.contains("Host") {
                    "Host: z\r\n"
                } else {
                    ""
                };
                let head = |fields: &str| received(&format!("{start}\r\n{host}{fields}\r\n"));
                let mut changed = head(before);
                changed.set_headers(changes).unwrap();
                assert_eq!(changed, head(after), "{start} {before:?}");
                assert_eq!(changed.block.bytes.capacity(), changed.block.bytes.len());
                let (bytes, fields, facts) = changed.into_parts();
                assert!(OwnedRequestHead::from_parts(bytes, fields, facts).is_ok());
            }
        }
    }

    #[test]
    fn fields_that_no_head_can_have_change_nothing() {
        let chunked = Some(&b"chunked"[..]);
        let refused = UsageError::InvalidRequest;
        type Changes<'a> = &'a [(&'a str, Option<&'a [u8]>)];
        let cases: [(&str, Changes<'_>, UsageError); 11] = [
            (
                "1.1",
                &[("x", None), ("host", None)],
                refused(PeerError::MissingHost),
            ),
            (
                "1.1",
                &[("host", Some(b"a")), ("Host", Some(b"a"))],
                refused(PeerError::InvalidHost),
            ),
            (
                "1.1",
                &[("host", Some(b"a b"))],
                refused(PeerError::InvalidHost),
            ),
            (
                "1.1",
                &[("x", None), ("transfer-encoding", chunked)],
                refused(PeerError::ConflictingFraming),
            ),
            // The whole of it is refused, and the length is still there.
            (
                "1.0",
                &[("content-length", None), ("transfer-encoding", chunked)],
                refused(PeerError::TransferEncodingInHttp10),
            ),
            ("1.1", &[("x", Some(b"1\r\ny: 2"))], UsageError::BareCr),
            ("1.1", &[("x", Some(b" 1"))], UsageError::InvalidHeaderValue),
            (
                "1.1",
                &[("x", Some(b"1\n"))],
                UsageError::InvalidHeaderValue,
            ),
            (
                "1.1",
                &[("x: 1\r\ny", Some(b"2"))],
                UsageError::InvalidHeaderName,
            ),
            // Also where there is nothing to take away.
            (
                "1.1",
                &[("absent", None), ("", None)],
                UsageError::InvalidHeaderName,
            ),
            ("1.1", &[("a b", None)], UsageError::InvalidHeaderName),
        ];
        for (version, changes, error) in cases {
            let head = received(&format!(
                "POST / HTTP/{version}\r\nHost: h\r\nX:  1\r\nContent-Length: 3\r\n\r\n"
            ));
            let mut kept = head.clone();
            assert_eq!(kept.set_headers(changes), Err(error), "{changes:?}");
            assert_eq!(kept, head);
        }
        let mut connect = received("CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n");
        let body = connect.set_headers(&[("content-length", Some(b"1"))]);
        assert_eq!(body, Err(refused(PeerError::ConnectBody)));
    }

    /// The ceilings hold for both, so that no change is refused for an earlier one.
    #[test]
    fn a_changed_head_stays_within_the_ceilings() {
        let ceilings = Limits::ceilings();
        let over = |error| Err(UsageError::InvalidRequest(error));
        let mut head = received("GET / HTTP/1.0\r\n\r\n");

        let rest = "GET / HTTP/1.0\r\n".len();
        let path = format!("/{}", "p".repeat(ceilings.max_start_line() - rest));
        assert_eq!(
            head.set_path(&format!("{path}p")),
            over(ceilings.over_start_line())
        );
        head.set_path(&path).unwrap();
        head.set_headers(&[("x", Some(b"1"))]).unwrap();
        head.set_headers(&[("x", None)]).unwrap();
        assert_eq!(head.view().path(), path);
        head.set_path("/").unwrap();

        let value = vec![b'v'; ceilings.max_header_bytes() - "x: \r\n\r\n".len()];
        head.set_headers(&[("x", Some(&value))]).unwrap();
        let all = head.clone();
        let more = head.set_headers(&[("y", Some(b""))]);
        assert_eq!(more, over(ceilings.over_header_bytes()));
        assert_eq!(head, all);

        let mut many = vec![("X", Some(&b""[..])); ceilings.max_headers()];
        head.set_headers(&many).unwrap();
        assert_eq!(head.view().headers().len(), many.len());
        many.push(("x", None));
        many.push(("X", Some(b"")));
        assert_eq!(head.set_headers(&many), over(ceilings.over_headers()));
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
                            Err(ParseError::Peer(error)) => Err(error),
                            Err(ParseError::FewSlots) => panic!("a slot for each field"),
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
            assert!(matches!(head, Err(PeerError::OverLimit(_))), "{head:?}");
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
            Some(ParseError::Peer(PeerError::MissingHost))
        );
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\nHost: a\r\n\r\n",
                &Limits::new(),
                &mut fields
            )
            .err(),
            Some(ParseError::Peer(PeerError::BareLf))
        );
        // More fields than the caller's array holds is no fault of the peer, and
        // more than the limit allows is one, however short the array.
        let mut one = [FieldSpan::default(); 1];
        assert_eq!(
            parse_request_head(
                b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n",
                &Limits::new(),
                &mut one
            )
            .err(),
            Some(ParseError::FewSlots)
        );
        let limits = Limits::new().try_with_max_headers(1).unwrap();
        let input = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\n";
        assert_eq!(
            parse_request_head(input, &limits, &mut one).err(),
            Some(ParseError::Peer(limits.over_headers()))
        );
        // Empty lines are taken with the head, use up its budget, and are
        // not in it. Which budget a head breaks first does not change.
        let input = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let over = |whole| {
            let limits = Limits::new().try_with_max_head_bytes(whole).unwrap();
            Some(ParseError::Peer(limits.over_head()))
        };
        for (whole, slots, error) in [
            (26, 0, over(26)),
            (27, 0, Some(ParseError::FewSlots)),
            (27, 1, over(27)),
            (28, 0, Some(ParseError::FewSlots)),
            (28, 1, over(28)),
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
