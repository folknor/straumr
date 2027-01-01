use straumr_base::ids::ConnectionId;
use straumr_http_core::h1::{Parsed, UpgradeHeadScan};

use super::{AcceptPolicy, RequestRefusal, ServerHandshake, request::Span};
use crate::budget::InvalidLimit;
use crate::engine::Connection;
use crate::memory::WipedVec;
use crate::opening::Fed;
use crate::opening::head::{self, HeadBudget, HeadLimit};

/// An authorized request and the subprotocol chosen in the response.
/// The selection indexes the packed offer, so no second string is needed.
#[derive(Debug)]
pub struct Negotiated {
    request: ServerHandshake,
    selected: Option<Span>,
}

impl Negotiated {
    /// The selected protocol in server preference order, if any.
    #[must_use]
    pub fn selected_protocol(&self) -> Option<&str> {
        Some(self.request.at(self.selected?))
    }

    pub(super) fn new(request: ServerHandshake, selected: Option<Span>) -> Self {
        Self { request, selected }
    }
}
impl core::ops::Deref for Negotiated {
    type Target = ServerHandshake;
    fn deref(&self) -> &Self::Target {
        &self.request
    }
}

/// An accepted connection: write [`response`](Self::response) to the
/// transport, then drive [`connection`](Self::connection), after feeding
/// the bytes in [`leftover`](Self::leftover).
#[non_exhaustive]
pub struct Accepted<'a> {
    /// Bytes immediately after the request head, borrowed without copying.
    pub leftover: &'a [u8],
    /// The `101 Switching Protocols` response.
    pub response: Vec<u8>,
    /// The server end, ready for the first frame.
    pub connection: Connection,
    /// The request, for routing on its target.
    pub handshake: Negotiated,
}

impl Accepted<'_> {
    /// Transfer all trailing bytes to the engine when releasing the input buffer.
    #[must_use]
    pub fn buffered(mut self) -> Accepted<'static> {
        self.connection.feed_all(self.leftover);
        Accepted {
            connection: self.connection,
            response: self.response,
            handshake: self.handshake,
            leftover: &[],
        }
    }
}

impl core::fmt::Debug for Accepted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Accepted")
            .field("response_bytes", &self.response.len())
            .field("connection", &self.connection)
            .field("handshake", &self.handshake)
            .finish()
    }
}

/// A valid request that nobody has judged yet, with the bytes that came behind it. Look at the
/// [`handshake`](Self::handshake) to choose a policy, and [`accept`](Self::accept) with it.
/// [`AcceptPolicy`] also says what it takes to refuse one.
#[derive(Debug)]
pub struct Requested<'a> {
    handshake: ServerHandshake,
    leftover: &'a [u8],
}

impl<'a> Requested<'a> {
    /// What the client asks for.
    #[must_use]
    pub fn handshake(&self) -> &ServerHandshake {
        &self.handshake
    }

    /// The bytes behind the head in the last piece: the first frames.
    #[must_use]
    pub fn leftover(&self) -> &'a [u8] {
        self.leftover
    }

    /// Applies `policy`, writes the `101` with the selected subprotocol, and makes the
    /// connection, as [`ServerHandshake::accept`]. The bytes behind the head stay with it.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal::Policy`], or [`RequestRefusal::AllocationFailed`]. Answer with
    /// [`RequestRefusal::write_response`] and [end the connection](RequestRefusal#ending-the-connection).
    pub fn accept(self, policy: &AcceptPolicy) -> Result<Accepted<'a>, RequestRefusal> {
        let mut response = Vec::new();
        let (connection, handshake) = self.handshake.accept(policy, &mut response)?;
        Ok(Accepted {
            leftover: self.leftover,
            response,
            connection,
            handshake,
        })
    }
}

/// The opening of a server that reads the request from a stream itself. Feed it only the new
/// bytes of each read. The scan goes on where it stopped, however the head is cut, and storage is
/// bounded by the request budget, which an opening has from the start. The final chunk owns any trailing
/// WebSocket bytes, even if that chunk is much larger than the budget.
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, Event, Fed, OriginPolicy, ServerOpening};
///
/// let mut wire = b"GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Origin: https://app.example\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec();
/// // A masked "Hello" right behind the head (RFC 6455 section 5.7).
/// wire.extend_from_slice(&[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]);
/// let policy = AcceptPolicy::new().with_origins(OriginPolicy::allow(&["https://app.example"])?);
///
/// let mut opening = ServerOpening::new();
/// for read in wire.chunks(120) {
///     let requested = match opening.feed(read)? {
///         Fed::More(more) => {
///             opening = more;
///             continue;
///         }
///         Fed::Done(requested) => requested,
///     };
///     assert_eq!(requested.handshake().target(), "/chat");
///     let mut accepted = requested.accept(&policy)?;
///     assert!(accepted.response.starts_with(b"HTTP/1.1 101 "));
///     accepted.connection.feed_all(accepted.leftover);
///     assert!(matches!(accepted.connection.poll()?, Event::Text("Hello")));
///     break;
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct ServerOpening {
    connection: ConnectionId,
    limit: HeadLimit,
    scan: UpgradeHeadScan,
    head: Head,
}

/// What came of the head so far.
#[derive(Default)]
struct Head(WipedVec);

impl core::fmt::Debug for Head {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

impl Default for ServerOpening {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerOpening {
    /// The most bytes of a request by default: 16 KiB.
    pub const DEFAULT_MAX_REQUEST_HEAD: usize = crate::tuning::REQUEST_HEAD;

    /// An opening with a connection number of its own, that reads at most
    /// [`DEFAULT_MAX_REQUEST_HEAD`](Self::DEFAULT_MAX_REQUEST_HEAD) bytes of a request.
    #[must_use]
    pub fn new() -> Self {
        Self::numbered(ConnectionId::next())
    }

    /// As [`new`](Self::new), for the connection that has this number already.
    #[must_use]
    pub fn numbered(connection: ConnectionId) -> Self {
        Self::reading(
            connection,
            HeadBudget::Request
                .head(Self::DEFAULT_MAX_REQUEST_HEAD)
                .expect("valid default"),
        )
    }

    /// As [`numbered`](Self::numbered), for a request of at most so many bytes: its line and
    /// fields, with the empty lines that may precede them. More is
    /// [`RequestRefusal::HeadTooLarge`]. A client that nobody knows yet can make the server hold
    /// that much, and an index of its fields that can be several times as large.
    ///
    /// # Errors
    ///
    /// [`InvalidLimit`] outside 256 bytes through 16 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConnectionId, ServerOpening};
    ///
    /// let opening = ServerOpening::try_new(ConnectionId::next(), 32 * 1024)?;
    /// assert_eq!(opening.max_request_head(), 32 * 1024);
    /// # Ok::<(), straumr_ws::InvalidLimit>(())
    /// ```
    pub fn try_new(
        connection: ConnectionId,
        max_request_head: usize,
    ) -> Result<Self, InvalidLimit> {
        HeadBudget::Request
            .head(max_request_head)
            .map(|limit| Self::reading(connection, limit))
    }

    fn reading(connection: ConnectionId, limit: HeadLimit) -> Self {
        Self {
            connection,
            limit,
            scan: UpgradeHeadScan::default(),
            head: Head::default(),
        }
    }

    /// The number of the connection.
    #[must_use]
    pub const fn connection(&self) -> ConnectionId {
        self.connection
    }

    /// The most bytes of the request.
    #[must_use]
    pub const fn max_request_head(&self) -> usize {
        self.limit.bytes()
    }

    /// Supply the next bytes, and go on with the opening in [`Fed::More`].
    ///
    /// # Errors
    ///
    /// Every [`RequestRefusal`] of [`ServerHandshake::from_head`]. Answer with
    /// [`RequestRefusal::write_response`] and [end the connection](RequestRefusal#ending-the-connection).
    pub fn feed(mut self, chunk: &[u8]) -> Result<Fed<Self, Requested<'_>>, RequestRefusal> {
        let before = self.head.0.len();
        head::keep(&mut self.head.0, chunk, self.limit.bytes())
            .map_err(|_| RequestRefusal::AllocationFailed)?;
        let Parsed::Complete { head, len } = self
            .scan
            .request(&self.head.0, self.limit.bytes())
            .map_err(head::request_error)?
        else {
            return Ok(Fed::More(self));
        };
        Ok(Fed::Done(Requested {
            handshake: ServerHandshake::numbered(&head.view(), Some(self.connection))?,
            // The chunks before this one did not complete the head.
            leftover: &chunk[len - before..],
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &[u8] = b"\r\n\r\nGET /s3cret HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\
        Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n";

    /// Wherever the head is cut, what is behind it is taken once and whole.
    #[test]
    fn the_leftover_is_the_rest_of_the_last_chunk() {
        let frames = vec![7; 4 * REQUEST.len()];
        let wire = [REQUEST, &frames].concat();
        for cut in 0..=REQUEST.len() {
            let opening = ServerOpening::try_new(ConnectionId::next(), 256).unwrap();
            let (first, second) = wire.split_at(cut);
            let (requested, expected) = match opening.feed(first).unwrap() {
                Fed::Done(requested) => (requested, &first[REQUEST.len()..]),
                Fed::More(opening) => {
                    // An empty chunk completes nothing and loses nothing.
                    let Fed::More(opening) = opening.feed(b"").unwrap() else {
                        panic!("done without a byte")
                    };
                    (opening.feed(second).unwrap().done().unwrap(), &frames[..])
                }
            };
            let accepted = requested.accept(&AcceptPolicy::new()).unwrap();
            assert_eq!(accepted.leftover, expected, "{cut}");
        }
    }

    #[test]
    fn a_head_may_fill_its_budget_and_not_more() {
        let padded = |bytes: usize| {
            let mut head = REQUEST[..REQUEST.len() - 2].to_vec();
            head.extend_from_slice(b"x: ");
            head.resize(bytes - 4, b'x');
            head.extend_from_slice(b"\r\n\r\n");
            head
        };
        for (bytes, fits) in [(512, true), (513, false)] {
            let opening = ServerOpening::try_new(ConnectionId::next(), 512).unwrap();
            let mut wire = padded(bytes);
            wire.extend_from_slice(b"frames");
            match opening.feed(&wire) {
                Ok(Fed::Done(requested)) if fits => assert_eq!(requested.leftover, b"frames"),
                Err(RequestRefusal::HeadTooLarge(_)) if !fits => {}
                other => panic!("{bytes}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_opening_keeps_its_number_and_shows_no_bytes() {
        let id = ConnectionId::next();
        let Fed::More(opening) = ServerOpening::numbered(id).feed(&REQUEST[..40]).unwrap() else {
            panic!("incomplete")
        };
        assert!(!format!("{opening:?}").contains("s3cret"));
        let requested = opening.feed(&REQUEST[40..]).unwrap().done().unwrap();
        assert!(!format!("{requested:?}").contains("s3cret"));
        assert_eq!(requested.handshake().connection(), id);
        let accepted = requested.accept(&AcceptPolicy::new()).unwrap();
        assert_eq!(accepted.connection.id(), id);
    }
}
