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
    out.extend_from_slice(b"\r\n");
}

/// An authorized request and the subprotocol chosen in the response.
/// The selection indexes the packed offer, so no second string is needed.
#[derive(Debug)]
pub struct Negotiated {
    request: ServerHandshake,
    selected: Option<usize>,
}

impl Negotiated {
    /// The selected protocol in server preference order, if any.
    #[must_use]
    pub fn selected_protocol(&self) -> Option<&str> {
        self.request.protocols().nth(self.selected?)
    }

    pub(super) fn new(request: ServerHandshake, selected: Option<usize>) -> Self {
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

    fn reply(
        &mut self,
        bytes: &[u8],
    ) -> Result<Option<Accepted<'static>>, (RequestRefusal, Vec<u8>)> {
        self.read_growing(bytes)
            .map(|a| a.map(Accepted::buffered))
            .map_err(|error| {
                let mut response = Vec::new();
                if error != RequestRefusal::AllocationFailed {
                    error.write_response(&mut response);
                }
                (error, response)
            })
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
        // budget: max_head: the 101 response (`write_response`)
        let mut response = Vec::with_capacity(crate::tuning::RESPONSE_RESERVE);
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

/// The transport supplies bounded chunks. Only this owner grows the opening
/// buffer and transfers the suffix into the accepted connection.
pub(crate) struct ServerOpening {
    acceptor: Acceptor,
    bytes: crate::memory::WipedVec,
}
impl ServerOpening {
    pub(crate) fn new(policy: &AcceptPolicy, connection: crate::conn::Id) -> Self {
        Self {
            acceptor: Acceptor::numbered(policy.clone(), connection),
            bytes: Default::default(),
        }
    }
    pub(crate) fn feed(
        &mut self,
        chunk: &[u8],
    ) -> Option<Result<Accepted<'static>, (RequestRefusal, Vec<u8>)>> {
        // budget: max_head: one final transport chunk can contain frames
        let max = self.acceptor.policy.max_request_head() + crate::tuning::STACK_READ;
        if self.bytes.append_head(chunk, max).is_err() {
            return Some(Err((RequestRefusal::AllocationFailed, Vec::new())));
        }
        self.acceptor.reply(&self.bytes).transpose()
    }
}
