use crate::{
    ClientHandshake, Connection, Error, HeadReadError, HeadReader, OpeningResponse,
    ResponseRejected, WsError, conn::memory::WipedVec, head,
};
use std::sync::Arc;
use straumr_crypto::{Zeroizing, rng::EntropySource};
use straumr_http_core::{Method, Parsed};

/// Incremental verifier bound to one challenge and response budget.
#[derive(Debug)]
pub struct ResponseReader<'a> {
    handshake: &'a ClientHandshake,
    reader: HeadReader<ResponseRejected>,
}

impl ClientHandshake {
    /// Begin scanning the response to this challenge.
    #[must_use]
    pub fn reader(&self) -> ResponseReader<'_> {
        ResponseReader {
            handshake: self,
            reader: HeadReader::new(),
        }
    }
}

impl<'c> ResponseReader<'c> {
    /// Restart scanning with the same challenge and budget.
    pub fn reset(&mut self) {
        self.reader.reset();
    }

    /// Reads a server's response head from `bytes` (the same buffer as on
    /// the previous call, grown at the end) and verifies it against
    /// `handshake`: `Ok(None)` until the head is complete, then what was
    /// verified and the total length including informational responses. Its
    /// [`max_response_head`](ClientHandshake::max_response_head) is the budget.
    ///
    /// # Errors
    ///
    /// As [`ClientHandshake::verify_head`];
    /// [`HeadReadError::BufferShrank`] when `bytes` is shorter than what
    /// was already scanned.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ClientHandshake;
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let mut reader = client.reader();
    /// assert_eq!(reader.read(&response[..20])?, None);
    /// let (answer, len) = reader.read(response)?.expect("complete");
    /// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
    /// assert_eq!((protocol, len), (None, response.len()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn read(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'c>, usize)>, HeadReadError<ResponseRejected>> {
        self.reader.read(bytes.len(), |reader| {
            reader.read_client(self.handshake, bytes)
        })
    }
}
impl HeadReader<ResponseRejected> {
    pub(crate) fn read_client<'c>(
        &mut self,
        handshake: &'c ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'c>, usize)>, ResponseRejected> {
        loop {
            // The public reader checks length before scanning. Drivers
            // own the buffer and only append between calls.
            let remaining = &bytes[self.interim..];
            let budget = handshake.max_response_head().saturating_sub(self.interim);
            let Parsed::Complete { head, len } = self
                .scan
                .response(remaining, budget, Method::GET)
                .map_err(head::response_error)?
            else {
                return Ok(None);
            };
            if let Some(answer) = handshake.verify_http(&head.view())? {
                return Ok(Some((answer, self.interim + len)));
            }
            self.interim += len;
            self.scan = Default::default();
        }
    }
}

/// A single client opening without transport I/O. Write [`Self::request`]
/// once, then pass successive reads to [`Self::feed`]. Use a fresh nonce
/// for each opening.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, ClientOpening};
///
/// let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
/// let mut opening = ClientOpening::new(handshake, "example.com", "/chat")?;
/// assert!(opening.request().starts_with(b"GET /chat HTTP/1.1\r\n"));
/// assert!(opening.feed(b"HTTP/1.1 100 Continue\r\n\r\n")?.is_none());
/// let reply = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x00";
/// let opened = opening.feed(reply)?.expect("complete");
/// assert_eq!(opened.leftover, b"\x81\x00");
/// let mut connection = opened.connection;
/// connection.feed_all(opened.leftover);
/// # Ok::<(), straumr_ws::Error>(())
/// ```
pub struct ClientOpening {
    handshake: ClientHandshake,
    request: Zeroizing<Vec<u8>>,
    connection: Option<Connection>,
    response: ResponseBuffer,
}

/// A server selection verified against the client offer. May contain a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedProtocol(String);

impl core::ops::Deref for SelectedProtocol {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl core::fmt::Debug for SelectedProtocol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SelectedProtocol")
            .field("bytes", &self.len())
            .finish()
    }
}

/// A verified protocol switch. Feed [`Self::leftover`] to the connection
/// before reading any more bytes from the transport.
pub struct Opened<'a> {
    /// Client connection configured by the handshake.
    pub connection: Connection,
    /// Selected subprotocol, if any.
    pub protocol: Option<crate::SelectedProtocol>,
    /// Bytes following the response in the final input chunk.
    pub leftover: &'a [u8],
}

impl core::fmt::Debug for Opened<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("protocol_bytes", &self.protocol.as_deref().map(str::len))
            .field("leftover_bytes", &self.leftover.len())
            .finish_non_exhaustive()
    }
}

impl ClientOpening {
    /// Prepare the request with the supplied handshake nonce and its mask source.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for an invalid request
    /// and [`Error::Protocol`] if masking entropy is unavailable.
    pub fn new(handshake: ClientHandshake, authority: &str, target: &str) -> Result<Self, Error> {
        Self::prepare(handshake, authority, target, ClientHandshake::connection)
    }

    /// Use a template and a caller's cryptographically secure source for
    /// both a fresh request nonce and all subsequent masking keys.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], including failure to draw a nonce.
    pub fn with_entropy(
        template: &crate::ClientOptions,
        authority: &str,
        target: &str,
        source: Arc<dyn EntropySource>,
    ) -> Result<Self, Error> {
        Self::numbered(template, authority, target, source, crate::conn::fresh_id())
    }

    /// For the connection with this number.
    pub(crate) fn numbered(
        template: &crate::ClientOptions,
        authority: &str,
        target: &str,
        source: Arc<dyn EntropySource>,
        id: crate::conn::Id,
    ) -> Result<Self, Error> {
        template.request_size(authority, target)?;
        let handshake = template.renewed(source)?;
        Self::prepare(handshake, authority, target, |h| h.numbered_connection(id))
    }

    fn prepare(
        handshake: ClientHandshake,
        authority: &str,
        target: &str,
        connect: impl FnOnce(&ClientHandshake) -> Result<Connection, WsError>,
    ) -> Result<Self, Error> {
        let mut request = Zeroizing::default();
        handshake.write_request(authority, target, &mut request)?;
        let connection = Some(connect(&handshake)?);
        Ok(Self {
            handshake,
            request,
            connection,
            response: ResponseBuffer::default(),
        })
    }

    /// The complete HTTP request. It may contain credentials.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// Supply only new bytes. Returns `Ok(None)` while more input is needed.
    /// Informational responses share the allowance of the final head,
    /// [`ClientHandshake::max_response_head`].
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] carries the final HTTP refusal. [`Error::Response`]
    /// reports a malformed or invalid response. Calling again after a final
    /// result, including an error, returns [`Error::Closed`].
    pub fn feed<'a>(&mut self, chunk: &'a [u8]) -> Result<Option<Opened<'a>>, Error> {
        if self.connection.is_none() {
            return Err(Error::Closed);
        }
        let read = self.response.feed(&self.handshake, chunk);
        if !matches!(read, Ok(None)) {
            // It is final, and the head can hold a cookie.
            self.response = ResponseBuffer::default();
        }
        let Some((answer, leftover)) = read.inspect_err(|_| self.connection = None)? else {
            return Ok(None);
        };
        let connection = self.connection.take().ok_or(Error::Closed)?;
        match answer {
            OpeningResponse::Opened { protocol } => Ok(Some(Opened {
                connection,
                protocol: protocol.map(|s| SelectedProtocol(s.to_owned())),
                leftover,
            })),
            OpeningResponse::Refused(reply) => Err(Error::Refused(reply)),
        }
    }
}

#[derive(Default)]
struct ResponseBuffer {
    bytes: WipedVec,
    reader: HeadReader<ResponseRejected>,
}

impl ResponseBuffer {
    fn feed<'c, 'a>(
        &mut self,
        handshake: &'c ClientHandshake,
        chunk: &'a [u8],
    ) -> Result<Option<(OpeningResponse<'c>, &'a [u8])>, ResponseRejected> {
        let before = self.bytes.len();
        // budget: max_head: never copy an unbounded tail of frames or refusal body.
        let budget = handshake.max_response_head();
        let take = chunk.len().min(budget.saturating_sub(before));
        let needed = before + take;
        if needed > self.bytes.capacity() {
            let cap = (self.bytes.capacity() * 2).min(budget).max(needed);
            self.bytes.move_to(Vec::with_capacity(cap));
        }
        self.bytes.extend_from_slice(&chunk[..take]);
        let Some((answer, len)) = self.reader.read_client(handshake, &self.bytes)? else {
            return Ok(None);
        };
        Ok(Some((answer, &chunk[len - before..])))
    }
}
