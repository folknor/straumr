//! A strict, bounded reader for a WebSocket request or the sequence of
//! HTTP/1.1 response heads. It exists so the handshake works over raw bytes when no
//! HTTP layer is in front; with one, use the `(name, value)`
//! entry points instead and this module is not involved.
//!
//! Only what the handshake needs is accepted: CRLF line endings (a bare CR
//! or LF is refused the moment it arrives), a token method, a visible-ASCII
//! target, exactly `HTTP/1.1`, token field names with no whitespace before
//! the colon, no obsolete line folding, and no control bytes in values. The
//! whole head must fit in [`MAX_HEAD`] bytes. There are no bodies: a
//! handshake request has none, and a refused response's body is not read.

use crate::{
    HeadReadError,
    error::{RequestRefusal, ResponseRejected},
    grammar::{is_field_value, is_token},
};

/// The largest head accepted, request line and fields together.
pub(crate) const MAX_HEAD: usize = 16 * 1024;

/// A resumable reader for the raw handshake head, for a server or a client
/// reading from a socket in pieces.
///
/// [`crate::ServerHandshake::from_head`] and [`crate::ClientHandshake::verify_head`] scan
/// the whole buffer on every call, so a peer that sends its head one byte
/// per read makes them do quadratic work (up to about 134 million byte
/// visits for a 16 KiB head; the class of CVE-2023-43669). A `HeadReader`
/// remembers how far it scanned: pass it the same buffer each time, grown
/// at the end, and the total work is linear in the head however it is cut.
/// The rules are those of `from_head` and `verify_head`.
///
/// After it returns a head or an error, call [`reset`](Self::reset) before
/// reading another head.
///
/// # Examples
///
/// ```
/// use straumr_ws::HeadReader;
///
/// let request = b"GET /chat HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Sec-WebSocket-Version: 13\r\n\r\n";
/// let mut reader = HeadReader::new();
/// let mut buffer = Vec::new();
/// let mut done = None;
/// for &byte in request.iter() {
///     buffer.push(byte); // one byte per read, the worst case
///     if let Some(found) = reader.server(&buffer)? {
///         done = Some(found);
///     }
/// }
/// let (handshake, len) = done.expect("complete");
/// assert_eq!((handshake.target(), len), ("/chat", request.len()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HeadReader<E> {
    pub(crate) scan: Scan,
    pub(crate) interim: usize,
    last_len: usize,
    failed: Option<HeadReadError<E>>,
}

impl<E> Default for HeadReader<E> {
    fn default() -> Self {
        Self {
            scan: Scan::default(),
            interim: 0,
            last_len: 0,
            failed: None,
        }
    }
}

impl<E> HeadReader<E> {
    /// A reader at the start of a head. The first call to [`HeadReader::server`]
    /// or [`HeadReader::client`] determines the reader's error type.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn read<T>(
        &mut self,
        len: usize,
        parse: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, HeadReadError<E>>
    where
        E: Copy,
    {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = if len < self.last_len {
            Err(HeadReadError::BufferShrank)
        } else {
            self.last_len = len;
            parse(self).map_err(HeadReadError::Rejected)
        };
        self.failed = result.as_ref().err().copied();
        result
    }

    /// Starts over, for the next head.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut reader = straumr_ws::HeadReader::new();
    /// assert_eq!(reader.server(b"GET / HTTP/1.1\r\n")?, None);
    /// reader.reset();
    /// assert_eq!(reader, straumr_ws::HeadReader::new());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// A complete head: the first line and the field lines, both without their
/// line endings, and the length of the head in bytes.
#[derive(Debug)]
pub(crate) struct Head<'a> {
    pub(crate) first: &'a [u8],
    fields: &'a [u8],
    pub(crate) len: usize,
}

impl<'a> Head<'a> {
    /// The fields as `(name, value)` pairs, values trimmed of surrounding
    /// spaces and tabs. Every line was validated by [`split_resume`].
    pub(crate) fn fields(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + use<'a> {
        lines(self.fields).filter_map(field)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeadError {
    HeadTooLarge,
    MalformedHead,
}

impl From<HeadError> for RequestRefusal {
    fn from(error: HeadError) -> Self {
        match error {
            HeadError::HeadTooLarge => Self::HeadTooLarge,
            HeadError::MalformedHead => Self::MalformedHead,
        }
    }
}

impl From<HeadError> for ResponseRejected {
    fn from(error: HeadError) -> Self {
        match error {
            HeadError::HeadTooLarge => Self::HeadTooLarge,
            HeadError::MalformedHead => Self::MalformedHead,
        }
    }
}

pub(crate) use straumr_http_core::UpgradeHeadScan as Scan;

/// Continues scanning from `state`: `bytes` must be the buffer an
/// earlier call saw, grown at the end. Only the new bytes are scanned for
/// line endings, so the total work over all calls is linear in the head,
/// however it was cut (the slow-head CPU amplification of CVE-2023-43669
/// is not possible). The fields are validated once, when the head is
/// complete.
pub(crate) fn split_resume<'a>(
    state: &mut Scan,
    bytes: &'a [u8],
) -> Result<Option<Head<'a>>, HeadError> {
    split_with_limit(state, bytes, MAX_HEAD)
}

pub(crate) fn split_with_limit<'a>(
    state: &mut Scan,
    bytes: &'a [u8],
    limit: usize,
) -> Result<Option<Head<'a>>, HeadError> {
    if limit == 0 {
        return Err(HeadError::HeadTooLarge);
    }
    let parsed = state.scan(bytes, limit).map_err(|error| {
        use straumr_http_core::HttpError;
        match error {
            HttpError::HeadersTooLarge
            | HttpError::StartLineTooLong
            | HttpError::FieldLineTooLong => HeadError::HeadTooLarge,
            _ => HeadError::MalformedHead,
        }
    })?;
    let Some((first, len)) = parsed else {
        if bytes.len() >= limit {
            return Err(HeadError::HeadTooLarge);
        }
        return Ok(None);
    };
    if len > limit {
        return Err(HeadError::HeadTooLarge);
    }
    let fields = &bytes[first.len() + 2..len - 2];
    Ok(Some(Head { first, fields, len }))
}

/// The lines of a CRLF-terminated block, without their endings.
fn lines(block: &[u8]) -> impl Iterator<Item = &[u8]> {
    // Every LF follows a CR (checked by `split_resume`); the piece after the last
    // LF is empty and has no CR, so it drops out.
    block
        .split(|&b| b == b'\n')
        .filter_map(|line| line.strip_suffix(b"\r"))
}

/// Parses one field line, or `None` if it is malformed.
fn field(line: &[u8]) -> Option<(&str, &[u8])> {
    straumr_http_core::parse_field_line(line).ok()
}

/// The method and target of a request line `METHOD SP target SP HTTP/1.1`.
pub(crate) fn request_line(line: &[u8]) -> Option<(&str, &str)> {
    let mut parts = line.split(|&b| b == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !is_token(method) || !is_visible(target) || version != b"HTTP/1.1"
    {
        return None;
    }
    Some((
        core::str::from_utf8(method).ok()?,
        core::str::from_utf8(target).ok()?,
    ))
}

/// The status code of a status line `HTTP/1.1 SP 3DIGIT [SP reason]`.
pub(crate) fn status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.1 ")?;
    let (code, reason) = rest.split_at_checked(3)?;
    if !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !(reason.is_empty() || reason.first() == Some(&b' ')) || !is_field_value(reason) {
        return None;
    }
    Some(code.iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0')))
}

/// One or more visible ASCII characters (no space, no control).
pub(crate) fn is_visible(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_graphic)
}

/// The server's answer when it did not switch protocols: its status and
/// header fields. The body is not read.
///
/// # Examples
///
/// ```no_run
/// fn status(refusal: &straumr_ws::Refusal) -> u16 {
///     refusal.status()
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    status: u16,
    // Error is also carried by established connections. Only a refusal
    // should pay for the header index.
    headers: Box<RefusalHeaders>,
}

#[derive(Clone, PartialEq, Eq)]
struct RefusalHeaders {
    names: String,
    values: Vec<u8>,
    fields: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
}

impl Refusal {
    pub(crate) fn new<'a>(
        status: u16,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Self {
        let mut names = String::new();
        let mut values = Vec::new();
        let mut fields = Vec::new();
        // budget: max_head: final head only, or fields supplied by the caller's HTTP layer.
        for (name, value) in headers {
            let start_name = names.len();
            let start_value = values.len();
            names.push_str(name);
            values.extend_from_slice(value);
            fields.push((start_name..names.len(), start_value..values.len()));
        }
        Self {
            status,
            headers: Box::new(RefusalHeaders {
                names,
                values,
                fields,
            }),
        }
    }

    /// The HTTP status.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The header fields in order, names as the server wrote them.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let headers = &self.headers;
        headers
            .fields
            .iter()
            .map(|(name, value)| (&headers.names[name.clone()], &headers.values[value.clone()]))
    }

    /// The first field called `name`, in any case.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }
}

/// Header names only: a value can be a cookie.
impl core::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // budget: max_head: the names in one head
        let names: Vec<&str> = self.headers().map(|(name, _)| name).collect();
        f.debug_struct("Refusal")
            .field("status", &self.status)
            .field("headers", &names)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    fn split(bytes: &[u8]) -> Result<Option<Head<'_>>, HeadError> {
        split_resume(&mut Scan::default(), bytes)
    }

    use std::vec::Vec;

    use super::*;

    #[test]
    fn test_split_complete_head_returns_fields() {
        let wire = b"GET / HTTP/1.1\r\nA: 1\r\nB:\t two \r\n\r\nrest";
        let head = split(wire).unwrap().unwrap();
        assert_eq!(head.first, b"GET / HTTP/1.1");
        assert_eq!(head.len, wire.len() - 4);
        let fields: Vec<_> = head.fields().collect();
        assert_eq!(fields, [("A", &b"1"[..]), ("B", b"two")]);
    }

    #[test]
    fn test_split_no_fields_accepted() {
        let head = split(b"HTTP/1.1 101 OK\r\n\r\n").unwrap().unwrap();
        assert_eq!(head.first, b"HTTP/1.1 101 OK");
        assert_eq!(head.fields().count(), 0);
    }

    #[test]
    fn test_split_resume_accepts_bytewise_input() {
        let mut wire = b"GET / HTTP/1.1\r\n".to_vec();
        while wire.len() < MAX_HEAD - 40 {
            wire.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        let mut state = Scan::default();
        let mut len = None;
        for end in 1..=wire.len() {
            if let Some(head) = split_resume(&mut state, &wire[..end]).unwrap() {
                len = Some(head.len);
                break;
            }
        }
        assert_eq!(len, Some(wire.len()));
        // The public reader owns the length check across calls.
        let mut reader = crate::HeadReader::new();
        assert!(reader.server(&wire[..wire.len() - 1]).unwrap().is_none());
        assert_eq!(
            reader.server(&wire[..wire.len() - 2]),
            Err(crate::HeadReadError::BufferShrank)
        );
    }

    #[test]
    fn test_split_resume_matches_split_for_every_cut() {
        let wire = b"GET /a HTTP/1.1\r\nHost: x\r\nA:\tb\r\n\r\nframes";
        let whole = split(wire).unwrap().unwrap();
        for cut in 0..=wire.len() {
            let mut state = Scan::default();
            let early = split_resume(&mut state, &wire[..cut]).unwrap();
            let head = early
                .or_else(|| split_resume(&mut state, wire).unwrap())
                .unwrap();
            assert_eq!(
                (head.first, head.len),
                (whole.first, whole.len),
                "cut {cut}"
            );
        }
        // A bare CR split from what follows it is still refused.
        let mut state = Scan::default();
        assert!(
            split_resume(&mut state, b"GET / HTTP/1.1\r")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            split_resume(&mut state, b"GET / HTTP/1.1\rx").unwrap_err(),
            HeadError::MalformedHead
        );
    }

    #[test]
    fn test_status_line_forms_parsed_or_refused() {
        assert_eq!(status_line(b"HTTP/1.1 101 Switching Protocols"), Some(101));
        assert_eq!(status_line(b"HTTP/1.1 404"), Some(404));
        assert_eq!(status_line(b"HTTP/1.1 999 "), Some(999));
        for bad in [
            &b"HTTP/1.1 10"[..],
            b"HTTP/1.1 1010",
            b"HTTP/1.1 -10",
            b"HTTP/1.0 101",
            b"HTTP/1.1  101",
            b"HTTP/1.1 101 a\x00b",
        ] {
            assert_eq!(status_line(bad), None, "{bad:?}");
        }
    }
}
