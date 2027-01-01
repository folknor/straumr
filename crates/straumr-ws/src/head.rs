//! WebSocket handshake budgets, reader lifecycle.
//! HTTP core owns scanning, field spans and framing.

use crate::{HeadReadError, RequestRefusal, ResponseRejected};
use straumr_http_core::{HttpRule, LimitKind, h1::UpgradeHeadScan as Scan};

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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HeadReader {
    pub(crate) scan: Scan,
    /// Of a request. That of a response is in the handshake it is checked against.
    pub(crate) max_request: usize,
    progress: Progress<RequestRefusal>,
}

impl Default for HeadReader {
    fn default() -> Self {
        Self {
            scan: Scan::default(),
            max_request: crate::tuning::REQUEST_HEAD,
            progress: Progress::default(),
        }
    }
}

impl HeadReader {
    /// A reader at the start of a head. For a client, use [`crate::ClientHandshake::reader`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn read<T>(
        &mut self,
        len: usize,
        parse: impl FnOnce(&mut Self) -> Result<T, RequestRefusal>,
    ) -> Result<T, HeadReadError<RequestRefusal>> {
        self.progress.check(len)?;
        let result = parse(self);
        self.progress.record(result)
    }
    /// Starts over, for the next head, with the same budget.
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
        *self = Self {
            max_request: self.max_request,
            ..Self::default()
        };
    }
}

/// More bytes than a head may have. The limits of one line are that of the whole
/// head here.
const fn too_large(error: HttpRule) -> bool {
    matches!(
        error.limit(),
        Some(
            LimitKind::HeadBytes
                | LimitKind::StartLine
                | LimitKind::HeaderBytes
                | LimitKind::FieldLine
        )
    )
}

pub(crate) const fn exceeds_budget(error: HttpRule) -> bool {
    too_large(error) || matches!(error.limit(), Some(LimitKind::Headers))
}

pub(crate) fn request_error(error: HttpRule) -> RequestRefusal {
    match error {
        HttpRule::MissingHost | HttpRule::InvalidHost => RequestRefusal::InvalidHost,
        HttpRule::OverLimit(limit) if too_large(error) => RequestRefusal::HeadTooLarge(limit),
        _ => RequestRefusal::HttpHead(error),
    }
}

pub(crate) fn response_error(error: HttpRule) -> ResponseRejected {
    if let HttpRule::OverLimit(limit) = error
        && too_large(error)
    {
        ResponseRejected::HeadTooLarge(limit)
    } else {
        ResponseRejected::HttpHead(error)
    }
}

/// One or more visible ASCII characters (no space, no control).
pub(crate) fn is_visible(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
pub(crate) fn test_limit() -> straumr_http_core::OverLimit {
    let mut scanner = straumr_http_core::h1::UpgradeHeadScan::default();
    let HttpRule::OverLimit(limit) = scanner.request(&[b'a'; 256], 256).unwrap_err() else {
        panic!("expected head byte limit")
    };
    limit
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Progress<E: core::error::Error + 'static> {
    last_len: usize,
    failed: Option<HeadReadError<E>>,
}
impl<E: core::error::Error + 'static> Default for Progress<E> {
    fn default() -> Self {
        Self {
            last_len: 0,
            failed: None,
        }
    }
}
impl<E: core::error::Error + Copy + 'static> Progress<E> {
    pub(crate) fn check(&mut self, len: usize) -> Result<(), HeadReadError<E>> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if len < self.last_len {
            self.failed = Some(HeadReadError::BufferShrank);
            return Err(HeadReadError::BufferShrank);
        }
        self.last_len = len;
        Ok(())
    }
    pub(crate) fn record<T>(&mut self, result: Result<T, E>) -> Result<T, HeadReadError<E>> {
        let answer = result.map_err(HeadReadError::Rejected);
        self.failed = answer.as_ref().err().copied();
        answer
    }
}

#[test]
fn start_line_and_whole_head_keep_their_distinct_http_statuses() {
    let limits = straumr_http_core::Limits::new()
        .try_with_max_start_line(16)
        .unwrap();
    let mut http = straumr_http_core::h1::ServerConn::with_limits(limits);
    let wire = b"GET /too-long HTTP/1.1\r\nHost: a\r\n\r\n";
    assert_eq!(http.feed(wire), wire.len());
    let Err(error) = http.poll() else {
        panic!("expected a start line refusal");
    };
    assert_eq!(error.limit(), Some(LimitKind::StartLine));
    let refusal = request_error(error);
    assert!(matches!(refusal, RequestRefusal::HeadTooLarge(_)));
    assert_eq!(refusal.status(), 414);
    assert_eq!(refusal.response().status(), 414);
    assert_eq!(RequestRefusal::HeadTooLarge(test_limit()).status(), 431);
}
