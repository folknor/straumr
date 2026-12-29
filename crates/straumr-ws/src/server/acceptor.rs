use crate::{AcceptPolicy, Connection, HeadReadError, HeadReader, RequestRefusal, ServerHandshake};

/// Appends a complete refusal response: `HTTP/1.1 <status> <reason>`,
/// `content-length: 0`, `connection: close`, and `retry-after` when given.
/// A 426 also advertises the WebSocket upgrade and supported version.
/// For refusals a server decides itself: 403 by policy, 429 for a rate
/// limit, 503 when shedding load. (A [`RequestRefusal`] writes its own
/// with [`RequestRefusal::write_response`].) How to close behind it is said
/// [there](RequestRefusal#ending-the-connection).
///
/// # Examples
///
/// ```
/// let mut out = Vec::new();
/// straumr_ws::write_refusal(straumr_http_core::RefusalStatus::SERVICE_UNAVAILABLE, Some(30), &mut out);
/// assert_eq!(out, b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\
///     connection: close\r\nretry-after: 30\r\n\r\n");
/// assert!(straumr_http_core::RefusalStatus::new(200).is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn write_refusal(
    status: straumr_http_core::RefusalStatus,
    retry_after_seconds: Option<u32>,
    out: &mut Vec<u8>,
) {
    // budget: fixed status and framing plus at most ten decimal digits.
    straumr_http_core::status::write_refusal_head(out, status);
    // A second Connection field adds upgrade to the existing close option.
    for (name, value) in crate::fields::refusal_fields(status) {
        straumr_http_core::wire::upgrade_field(out, name, value.as_bytes())
            .expect("fixed refusal field");
    }
    if let Some(secs) = retry_after_seconds {
        straumr_http_core::wire::upgrade_field(out, "retry-after", secs.to_string().as_bytes())
            .expect("decimal retry delay");
    }
    // budget: capacity
    out.extend_from_slice(b"\r\n");
}

/// An authorized request and the subprotocol chosen in the response.
/// The selection indexes the packed offer, so no second string is needed.
#[derive(Debug)]
pub struct Negotiated {
    request: ServerHandshake,
    selected: Option<super::request::Span>,
}

impl Negotiated {
    /// The selected protocol in server preference order, if any.
    #[must_use]
    pub fn selected_protocol(&self) -> Option<&str> {
        Some(self.request.at(self.selected?))
    }

    pub(super) fn new(request: ServerHandshake, selected: Option<super::request::Span>) -> Self {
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

/// Accepts a WebSocket from a socket's first bytes, in one call.
///
/// `bytes` starts with the request head, or with empty lines before it. Until
/// the head is complete the result is `Ok(None)`: read more, append, and call again. Then the request
/// is validated, the same-origin policy applied ([`AcceptPolicy::new`]),
/// the `101` written, and the bytes after the head returned with the connection.
///
/// Each call scans `bytes` from the start; when the head arrives in many
/// small reads, use an [`Acceptor`], which scans each byte once.
///
/// The default policy accepts any `Host`. A service on a private address
/// (a development daemon on `127.0.0.1`, an agent RPC) is open to DNS
/// rebinding: a page on the attacker's domain, resolved to that address,
/// sends a matching `Host` and `Origin` of its own choosing. Such a
/// service should accept through an [`AcceptPolicy`] with
/// [`with_hosts`](AcceptPolicy::with_hosts).
///
/// # Errors
///
/// Every [`RequestRefusal`] of [`ServerHandshake::from_head`], plus
/// [`RequestRefusal::Policy`] for [`crate::PolicyRefusal::Origin`]. Answer with
/// [`RequestRefusal::write_response`] and [end the connection](RequestRefusal#ending-the-connection).
///
/// # Examples
///
/// ```
/// use straumr_ws::Event;
///
/// let mut wire = b"GET /chat HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Origin: https://chat.example\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec();
/// // A masked "Hello" right behind the head (RFC 6455 section 5.7).
/// wire.extend_from_slice(&[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]);
///
/// let mut accepted = straumr_ws::accept(&wire)?.expect("complete head");
/// assert!(accepted.response.starts_with(b"HTTP/1.1 101 "));
/// assert_eq!(accepted.handshake.target(), "/chat");
/// accepted.connection.feed_all(accepted.leftover);
/// match accepted.connection.poll()? {
///     Event::Text(text) => assert_eq!(text, "Hello"),
///     other => panic!("{other:?}"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept(bytes: &[u8]) -> Result<Option<Accepted<'_>>, RequestRefusal> {
    Acceptor::new().read_growing(bytes)
}

/// The resumable form of [`accept`], for a head read in pieces: each byte
/// of the head is scanned once over all calls (see [`HeadReader`]).
///
/// Pass the same buffer each time, grown at the end. One `Acceptor` accepts
/// one connection.
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, Acceptor, OriginPolicy};
///
/// let request = b"GET / HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\n\
///     Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
///     Sec-WebSocket-Version: 13\r\nOrigin: https://app.example\r\n\r\n";
/// let policy = AcceptPolicy::new().with_origins(OriginPolicy::allow(&["https://app.example"])?);
/// let mut acceptor = Acceptor::with_policy(policy);
/// let mut buffer = Vec::new();
/// let mut accepted = None;
/// for piece in request.chunks(7) {
///     buffer.extend_from_slice(piece);
///     if let Some(a) = acceptor.accept(&buffer)? {
///         accepted = Some(a.buffered());
///         break;
///     }
/// }
/// assert!(accepted.expect("complete").response.starts_with(b"HTTP/1.1 101 "));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Acceptor {
    /// The number of the connection.
    connection: crate::conn::Id,
    reader: HeadReader,
    terminal: Option<HeadReadError<RequestRefusal>>,
    policy: AcceptPolicy,
}

impl Default for Acceptor {
    fn default() -> Self {
        Self::with_policy(AcceptPolicy::new())
    }
}

impl Acceptor {
    /// An acceptor with the default policy ([`AcceptPolicy::new`]).
    ///
    /// # Examples
    ///
    /// See [`Acceptor`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An acceptor with `policy`.
    ///
    /// # Examples
    ///
    /// See [`Acceptor`].
    #[must_use]
    pub fn with_policy(policy: AcceptPolicy) -> Self {
        Self::numbered(policy, crate::conn::fresh_id())
    }

    pub(crate) fn numbered(policy: AcceptPolicy, connection: crate::conn::Id) -> Self {
        let mut reader = HeadReader::new();
        reader.max_request = policy.max_request_head();
        Self {
            connection,
            reader,
            terminal: None,
            policy,
        }
    }

    /// As [`accept`], over the buffer seen so far.
    ///
    /// # Errors
    ///
    /// As [`accept`]; [`HeadReadError::BufferShrank`] when `bytes` is
    /// shorter than on the previous call. Errors persist. After success,
    /// further calls return [`HeadReadError::Accepted`].
    ///
    /// # Examples
    ///
    /// See [`Acceptor`].
    pub fn accept<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Option<Accepted<'a>>, HeadReadError<RequestRefusal>> {
        if let Some(error) = self.terminal {
            return Err(error);
        }
        let connection = self.connection;
        let result = self
            .reader
            .read(bytes.len(), |reader| {
                reader.read_server(bytes, Some(connection))
            })
            .and_then(|parsed| self.finish(bytes, parsed).map_err(HeadReadError::Rejected));
        self.terminal = match &result {
            Ok(None) => None,
            Ok(Some(_)) => Some(HeadReadError::Accepted),
            Err(error) => Some(*error),
        };
        result
    }

    fn read_growing<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Option<Accepted<'a>>, RequestRefusal> {
        let parsed = self.reader.read_server(bytes, Some(self.connection))?;
        self.finish(bytes, parsed)
    }

    fn finish<'a>(
        &self,
        bytes: &'a [u8],
        parsed: Option<(ServerHandshake, usize)>,
    ) -> Result<Option<Accepted<'a>>, RequestRefusal> {
        let Some((handshake, head_len)) = parsed else {
            return Ok(None);
        };
        let mut response = Vec::new();
        let (connection, handshake) = handshake.accept(&self.policy, &mut response)?;
        let rest = bytes.get(head_len..).unwrap_or(&[]);
        Ok(Some(Accepted {
            leftover: rest,
            response,
            connection,
            handshake,
        }))
    }
}

/// A server opening fed only the new bytes on each call. Storage is
/// bounded by the request budget. The final chunk owns any trailing
/// WebSocket bytes, even if that chunk is much larger than the budget.
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy,ServerOpening};
/// let mut opening=ServerOpening::new(AcceptPolicy::new());
/// assert!(opening.feed(b"GET / HTTP/1.1\r\n")?.is_none());
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ```
pub struct ServerOpening {
    acceptor: Acceptor,
    bytes: crate::memory::WipedVec,
}
impl ServerOpening {
    /// Start a new opening with its own connection number.
    ///
    /// # Examples
    ///
    /// See [`ServerOpening`].
    #[must_use]
    pub fn new(policy: AcceptPolicy) -> Self {
        Self::numbered(policy, crate::conn::fresh_id())
    }
    pub(crate) fn numbered(policy: AcceptPolicy, connection: crate::conn::Id) -> Self {
        Self {
            acceptor: Acceptor::numbered(policy, connection),
            bytes: Default::default(),
        }
    }

    /// Supply the next chunk. Returns `None` while more input is needed.
    ///
    /// # Errors
    ///
    /// Rejections persist. Calls after success return [`HeadReadError::Accepted`].
    ///
    /// # Examples
    ///
    /// See [`ServerOpening`].
    pub fn feed<'a>(
        &mut self,
        chunk: &'a [u8],
    ) -> Result<Option<Accepted<'a>>, HeadReadError<RequestRefusal>> {
        if let Some(error) = self.acceptor.terminal {
            return Err(error);
        }
        let limit = self.acceptor.policy.max_request_head();
        let take = chunk.len().min(limit.saturating_sub(self.bytes.len()));
        if self.bytes.append_head(&chunk[..take], limit).is_err() {
            let error = HeadReadError::Rejected(RequestRefusal::AllocationFailed);
            self.acceptor.terminal = Some(error);
            return Err(error);
        }
        let accepted = self.acceptor.accept(&self.bytes)?;
        let Some(Accepted {
            leftover,
            response,
            connection,
            handshake,
        }) = accepted
        else {
            return Ok(None);
        };
        // Earlier chunks were scanned to exhaustion. Only this one can
        // contain bytes following the blank line.
        let used = take - leftover.len();
        self.bytes = Default::default();
        Ok(Some(Accepted {
            leftover: &chunk[used..],
            response,
            connection,
            handshake,
        }))
    }

    pub(crate) fn reply(
        &mut self,
        chunk: &[u8],
    ) -> Option<Result<Accepted<'static>, (RequestRefusal, Vec<u8>)>> {
        self.feed(chunk)
            .map(|a| a.map(Accepted::buffered))
            .map_err(|error| {
                let HeadReadError::Rejected(error) = error else {
                    unreachable!("one growing opening, stopped at first outcome")
                };
                let mut response = Vec::new();
                if error != RequestRefusal::AllocationFailed {
                    error.write_response(&mut response);
                }
                (error, response)
            })
            .transpose()
    }
}
