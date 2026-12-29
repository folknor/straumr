//! WebSocket handshake budgets, reader lifecycle and HTTP refusal storage.
//! HTTP core owns scanning, field spans and framing.

use crate::{HeadReadError, RequestRefusal, ResponseRejected, conn::memory::WipedVec};
use straumr_http_core::{LimitKind, PeerError, UpgradeHeadScan as Scan};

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
pub struct HeadReader<E> {
    pub(crate) scan: Scan,
    pub(crate) interim: usize,
    /// Of a request. That of a response is in the handshake it is checked against.
    pub(crate) max_request: usize,
    last_len: usize,
    failed: Option<HeadReadError<E>>,
}

impl<E> Default for HeadReader<E> {
    fn default() -> Self {
        Self {
            scan: Scan::default(),
            interim: 0,
            max_request: crate::tuning::REQUEST_HEAD,
            last_len: 0,
            failed: None,
        }
    }
}

impl<E> HeadReader<E> {
    /// A reader at the start of a head. For a client, use [`crate::ClientHandshake::reader`].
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
const fn too_large(error: PeerError) -> bool {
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

pub(crate) const fn exceeds_budget(error: PeerError) -> bool {
    too_large(error) || matches!(error.limit(), Some(LimitKind::Headers))
}

pub(crate) fn request_error(error: PeerError) -> RequestRefusal {
    match error {
        PeerError::MissingHost | PeerError::InvalidHost => RequestRefusal::InvalidHost,
        PeerError::DuplicateContentLength
        | PeerError::InvalidContentLength
        | PeerError::ConflictingFraming
        | PeerError::InvalidTransferEncoding
        | PeerError::UnsupportedTransferEncoding
        | PeerError::TransferEncodingInHttp10 => RequestRefusal::UnexpectedBody,
        _ if matches!(error.limit(), Some(LimitKind::Body)) => RequestRefusal::UnexpectedBody,
        PeerError::OverLimit(limit) if too_large(error) => RequestRefusal::HeadTooLarge(limit),
        _ => RequestRefusal::HttpHead(error),
    }
}

pub(crate) fn response_error(error: PeerError) -> ResponseRejected {
    if let PeerError::OverLimit(limit) = error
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

/// The server's answer when it did not switch protocols: its status and
/// header fields. The body is not read.
///
/// # Examples
///
/// ```no_run
/// fn status(refusal: &straumr_ws::Refusal) -> u16 {
///     refusal.status().as_u16()
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    status: straumr_http_core::Status,
    // Error is also carried by established connections. Only a refusal
    // should pay for the header index.
    headers: Box<[RefusalHeaders; 1]>,
}

#[derive(Clone, PartialEq, Eq)]
struct RefusalHeaders {
    names: String,
    /// Wiped, since one can be a cookie.
    values: WipedVec,
    fields: Vec<(std::ops::Range<usize>, std::ops::Range<usize>)>,
}

impl Refusal {
    pub(crate) fn new<'a>(
        status: straumr_http_core::Status,
        headers: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
    ) -> Result<Self, ResponseRejected> {
        let failed = |_| ResponseRejected::AllocationFailed;
        let size = headers.clone().map(|(_, value)| value.len()).sum();
        let mut names = String::new();
        // budget: max_head: reserve every part before copying any credentials
        names
            .try_reserve_exact(headers.clone().map(|(name, _)| name.len()).sum())
            .map_err(failed)?;
        let mut values = WipedVec::from(
            crate::conn::memory::replacement(size, size)
                .map_err(|_| ResponseRejected::AllocationFailed)?,
        );
        let mut stored = Vec::new();
        stored.try_reserve_exact(1).map_err(failed)?;
        let mut fields = Vec::new();
        fields
            .try_reserve_exact(headers.clone().count())
            .map_err(failed)?;
        // budget: max_head: final head only, or fields that HTTP core has held to its ceilings.
        for (name, value) in headers {
            let start_name = names.len();
            let start_value = values.len();
            names.push_str(name);
            values.extend_from_slice(value);
            fields.push((start_name..names.len(), start_value..values.len()));
        }
        stored.push(RefusalHeaders {
            names,
            values,
            fields,
        });
        Ok(Self {
            status,
            headers: stored
                .into_boxed_slice()
                .try_into()
                .map_err(|_| ResponseRejected::AllocationFailed)?,
        })
    }

    /// The HTTP status.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    #[must_use]
    pub fn status(&self) -> straumr_http_core::Status {
        self.status
    }

    /// The header fields in order, names as the server wrote them.
    ///
    /// # Examples
    ///
    /// See [`Refusal`].
    pub fn headers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        let headers = &self.headers[0];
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

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the server answered {} instead of {}",
            self.status(),
            straumr_http_core::status::SWITCHING_PROTOCOLS
        )
    }
}

/// Both names and values are peer text. Leave them to explicit access.
impl core::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Refusal")
            .field("status", &self.status)
            .field("headers", &self.headers[0].fields.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use crate::{ClientHandshake, Error, OpeningResponse};

    #[test]
    fn refusal_debug_omits_peer_field_names_and_values() {
        let client = ClientHandshake::with_nonce([0; 16]);
        let wire = b"HTTP/1.1 403 Forbidden\r\nx-private-name: private-value\r\n\r\n";
        let (answer, _) = client.verify_head(wire).unwrap().unwrap();
        let shown = format!("{answer:?}");
        let OpeningResponse::Refused(reply) = answer else {
            panic!("expected refusal");
        };
        assert_eq!(reply.header("X-Private-Name"), Some(&b"private-value"[..]));
        for text in [shown, format!("{:#?}", Error::Refused(reply))] {
            assert!(!text.contains("private-name"));
            assert!(!text.contains("private-value"));
        }
    }
}

#[cfg(test)]
pub(crate) fn test_limit() -> straumr_http_core::OverLimit {
    let mut scanner = straumr_http_core::UpgradeHeadScan::default();
    let PeerError::OverLimit(limit) = scanner.request(&[b'a'; 256], 256).unwrap_err() else {
        panic!("expected head byte limit")
    };
    limit
}
