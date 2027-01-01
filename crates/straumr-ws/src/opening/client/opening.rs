use straumr_base::{entropy::EntropyError, ids::ConnectionId, wipe::Zeroizing};
use straumr_http_core::{Method, h1::Parsed};

use super::ResponseRejected;
use super::{ClientHandshake, ClientOptions, NotOpened, OpeningResponse, PreparationError};
use crate::engine::Connection;
use crate::memory::WipedVec;
use crate::opening::{Destination, Fed, head};

/// How far the response heads are scanned.
#[derive(Debug, Default)]
pub(super) struct ResponseScan {
    scan: straumr_http_core::h1::UpgradeHeadScan,
    /// The bytes of the informational responses that are done.
    interim: usize,
}

impl ResponseScan {
    /// `bytes` are those of the call before, with more at the end.
    pub(super) fn read(
        &mut self,
        handshake: &ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse, usize)>, ResponseRejected> {
        loop {
            let remaining = &bytes[self.interim..];
            let budget = handshake.max_response_head().saturating_sub(self.interim);
            let Parsed::Complete { head, len } = self
                .scan
                .response(
                    remaining,
                    budget,
                    straumr_http_core::h1::ResponseContext::origin(Method::GET),
                )
                .map_err(head::response_scan)?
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
/// use straumr_ws::{ClientHandshake, ClientOpening, Destination, Fed};
///
/// let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
/// let opening = ClientOpening::new(handshake, Destination::new("example.com", "/chat")?)?;
/// assert!(opening.request().starts_with(b"GET /chat HTTP/1.1\r\n"));
/// let Fed::More(opening) = opening.feed(b"HTTP/1.1 100 Continue\r\n\r\n")? else {
///     panic!("no answer yet")
/// };
/// let reply = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x00";
/// let opened = opening.feed(reply)?.done().expect("complete");
/// assert_eq!(opened.leftover, b"\x81\x00");
/// let mut connection = opened.connection;
/// connection.feed_all(opened.leftover);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ClientOpening {
    handshake: ClientHandshake,
    request: Zeroizing<Vec<u8>>,
    connection: Connection,
    /// The heads so far. One can hold a cookie.
    heads: WipedVec,
    scan: ResponseScan,
}

/// Lengths only, since the request can hold credentials.
impl core::fmt::Debug for ClientOpening {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientOpening")
            .field("connection", &self.connection.id())
            .field("request_bytes", &self.request.len())
            .field("response_bytes", &self.heads.len())
            .finish_non_exhaustive()
    }
}

/// A verified protocol switch. Feed [`Self::leftover`] to the connection
/// before reading any more bytes from the transport.
pub struct Opened<'a> {
    /// Client connection configured by the handshake.
    pub connection: Connection,
    /// Selected subprotocol, if any.
    pub protocol: Option<crate::opening::Subprotocol>,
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
    /// Returns [`PreparationError::Config`] for a request that cannot be sent
    /// or [`PreparationError::Allocation`] if the head cannot be buffered,
    /// and [`PreparationError::Setup`] if masking entropy is unavailable.
    pub fn new(
        handshake: ClientHandshake,
        destination: Destination<'_>,
    ) -> Result<Self, PreparationError> {
        Self::prepare(handshake, destination, ClientHandshake::connection)
    }

    /// Use a template with a fresh request nonce. That and all masking keys come from the source of
    /// the template, or else from `source`, which has to be cryptographically secure.
    ///
    /// # Errors
    ///
    /// As [`Self::new`], including failure to draw a nonce.
    pub fn with_entropy(
        template: &ClientOptions,
        destination: Destination<'_>,
        source: straumr_base::entropy::SharedEntropy,
    ) -> Result<Self, PreparationError> {
        Self::numbered(template, destination, source, ConnectionId::next())
    }

    /// As [`with_entropy`](Self::with_entropy), for the connection that has this number already.
    ///
    /// # Errors
    ///
    /// As [`Self::with_entropy`].
    pub fn numbered(
        template: &ClientOptions,
        destination: Destination<'_>,
        source: straumr_base::entropy::SharedEntropy,
        id: ConnectionId,
    ) -> Result<Self, PreparationError> {
        // Nothing is drawn for a request that cannot be sent.
        template
            .request_size(destination)
            .map_err(PreparationError::Config)?;
        let handshake = template.renewed(source).map_err(PreparationError::Setup)?;
        Self::prepare(handshake, destination, |h| h.numbered_connection(id))
    }

    fn prepare(
        handshake: ClientHandshake,
        destination: Destination<'_>,
        connect: impl FnOnce(&ClientHandshake) -> Result<Connection, EntropyError>,
    ) -> Result<Self, PreparationError> {
        let mut request = Zeroizing::default();
        handshake
            .write_request(destination, &mut request)
            .map_err(|error| match error {
                crate::opening::HeadError::Config(e) => PreparationError::Config(e),
                crate::opening::HeadError::Allocation(e) => PreparationError::Allocation(e),
            })?;
        let connection = connect(&handshake).map_err(PreparationError::Setup)?;
        Ok(Self {
            handshake,
            request,
            connection,
            heads: WipedVec::default(),
            scan: ResponseScan::default(),
        })
    }

    /// The complete HTTP request. It may contain credentials.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// Supply only new bytes, and go on with the opening in [`Fed::More`]. The scan goes on
    /// where it stopped, however the head is cut.
    /// Informational responses share the allowance of the final head,
    /// [`ClientHandshake::max_response_head`].
    ///
    /// # Errors
    ///
    /// [`NotOpened::Refused`] carries the final HTTP refusal. [`NotOpened::Response`]
    /// reports a malformed or invalid response.
    pub fn feed(mut self, chunk: &[u8]) -> Result<Fed<Self, Opened<'_>>, NotOpened> {
        let before = self.heads.len();
        let limit = self.handshake.max_response_head();
        head::keep(&mut self.heads, chunk, limit)
            .map_err(|_| ResponseRejected::AllocationFailed)?;
        let Some((answer, len)) = self.scan.read(&self.handshake, &self.heads)? else {
            return Ok(Fed::More(self));
        };
        match answer {
            OpeningResponse::Opened { protocol } => {
                Ok(Fed::Done(Opened {
                    connection: self.connection,
                    protocol,
                    // The chunks before this one did not complete a head.
                    leftover: &chunk[len - before..],
                }))
            }
            OpeningResponse::Refused(reply) => Err(NotOpened::Refused(reply)),
        }
    }
}
