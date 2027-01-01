use crate::opening::HeadError;
use crate::opening::fields;
use crate::opening::head::{HeadBudget, HeadLimit};
use core::fmt;
use std::sync::Arc;
use straumr_base::entropy::OsRng;
use straumr_base::ids::ConnectionId;
use straumr_http_core::{HeaderField, UsageError, h1::UpgradeRequest};

use crate::engine::{Connection, ConnectionOptions};
use crate::memory::{self, WipedVec};
use crate::opening::grammar::{self, SubprotocolOffer, check_extra};
use crate::opening::keys::{EncodedNonce, Nonce, opening_nonce};
use crate::opening::{AcceptKey, ConfigError, Destination, accept_key};

/// Reusable settings. A template cannot emit or verify an opening.
///
/// ```compile_fail
/// let options = straumr_ws::ClientHandshake::template();
/// options.write_request(straumr_ws::Destination::new("localhost", "/").unwrap(), &mut Vec::new()).unwrap();
/// ```
pub type ClientOptions = ClientRequest<()>;

/// One request challenge. It cannot be cloned into a second opening.
#[derive(PartialEq, Eq)]
pub struct Challenge(pub(super) EncodedNonce, pub(super) AcceptKey);

/// The client side of the opening handshake: the request to send and the
/// check of the server's response.
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, Destination, ServerHandshake};
///
/// let client = ClientHandshake::with_nonce(*b"the sample nonce");
/// assert_eq!(client.key(), "dGhlIHNhbXBsZSBub25jZQ==");
/// let mut request = Vec::new();
/// client.write_request(Destination::new("server.example.com", "/chat")?, &mut request)?;
/// assert!(request.starts_with(b"GET /chat HTTP/1.1\r\nhost: server.example.com\r\n"));
///
/// // The server's side, then its response checked from raw bytes.
/// let (server, _) = ServerHandshake::from_head(&request)?.expect("complete");
/// let mut response = Vec::new();
/// straumr_ws::AcceptPolicy::new().check(&server)?.write_response(&mut response)?;
/// let (answer, len) = client.verify_head(&response)?.expect("complete");
/// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
/// assert_eq!((protocol, len), (None, response.len()));
/// let conn = client.connection().unwrap();
/// assert_eq!(conn.role(), straumr_ws::Role::Client);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type ClientHandshake = ClientRequest<Challenge>;

/// Request settings with either no challenge or one prepared challenge.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientRequest<K> {
    pub(super) opening: K,
    source: Option<straumr_base::entropy::SharedEntropy>,
    // Renewing a template only shares its fields, even under memory pressure.
    configured: Option<Arc<Configured>>,
    max_request_head: HeadLimit,
    max_response_head: HeadLimit,
    /// What the resulting connection starts with.
    connection: ConnectionOptions,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Configured {
    pub(super) protocols: SubprotocolOffer,
    origin: Option<ClientOrigin>,
    headers: Vec<ExtraHeader>,
}

const EMPTY: Configured = Configured {
    protocols: SubprotocolOffer::none(),
    origin: None,
    headers: Vec::new(),
};

impl<K> ClientRequest<K> {
    pub(super) fn configured(&self) -> &Configured {
        static DEFAULT: Configured = EMPTY;
        self.configured.as_deref().unwrap_or(&DEFAULT)
    }
    fn configure(&mut self) -> &mut Configured {
        // configured: only builders change a template
        Arc::make_mut(self.configured.get_or_insert_with(|| Arc::new(EMPTY)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClientOrigin(String);

#[derive(Clone, PartialEq, Eq)]
struct ExtraHeader {
    sensitive: bool,
    name: String,
    value: WipedVec,
}

impl ClientHandshake {
    /// The most bytes of a request by default: 16 KiB, which a server of this crate reads.
    pub const DEFAULT_MAX_REQUEST_HEAD: usize = crate::tuning::REQUEST_HEAD;
    /// The most bytes of all response heads together by default: 64 KiB.
    pub const DEFAULT_MAX_RESPONSE_HEAD: usize = crate::tuning::RESPONSE_HEADS;

    /// A handshake with a fresh nonce from the operating system's
    /// cryptographic random source, or an error when that source fails.
    ///
    /// # Errors
    ///
    /// [`straumr_base::entropy::EntropyError`].
    ///
    /// # Examples
    ///
    /// ```
    /// let client = straumr_ws::ClientHandshake::try_new()?;
    /// assert_eq!(client.key().len(), 24);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_new() -> Result<Self, straumr_base::entropy::EntropyError> {
        Ok(Self::with_nonce(opening_nonce(&OsRng)?))
    }

    /// A handshake with a fresh nonce from a caller's cryptographically secure source.
    ///
    /// # Errors
    ///
    /// Returns [`straumr_base::entropy::EntropyError`] with the entropy source's error.
    pub fn try_with_entropy(
        source: straumr_base::entropy::SharedEntropy,
    ) -> Result<Self, straumr_base::entropy::EntropyError> {
        Self::template().renewed(source)
    }

    /// Reusable options for a stream or dial. Each attempt draws a fresh nonce.
    #[must_use]
    pub const fn template() -> ClientOptions {
        ClientOptions {
            opening: (),
            source: None,
            configured: None,
            max_request_head: HeadLimit::fixed(Self::DEFAULT_MAX_REQUEST_HEAD),
            max_response_head: HeadLimit::fixed(Self::DEFAULT_MAX_RESPONSE_HEAD),
            connection: ConnectionOptions::new(),
        }
    }

    /// A handshake with a caller-chosen 16-byte nonce. RFC 6455 requires
    /// the nonce to be randomly selected for each connection.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    #[must_use]
    pub fn with_nonce(nonce: Nonce) -> Self {
        Self::template().prepare(nonce)
    }
}

impl ClientOptions {
    /// Select a cryptographic source for both the nonce and masking keys.
    /// This overrides the dialer's default source.
    #[must_use]
    pub fn with_entropy(mut self, source: straumr_base::entropy::SharedEntropy) -> Self {
        self.source = Some(source);
        self
    }

    pub(super) fn renewed(
        &self,
        fallback: straumr_base::entropy::SharedEntropy,
    ) -> Result<ClientHandshake, straumr_base::entropy::EntropyError> {
        let source = self.source.as_ref().map_or(fallback, Clone::clone);
        let nonce = opening_nonce(source.as_ref())?;
        Ok(self.clone().with_entropy(source).prepare(nonce))
    }

    fn prepare(self, nonce: Nonce) -> ClientHandshake {
        let key = EncodedNonce::new(nonce);
        let expected = accept_key(key.bytes());
        ClientHandshake {
            opening: Challenge(key, expected),
            source: self.source,
            configured: self.configured,
            max_request_head: self.max_request_head,
            max_response_head: self.max_response_head,
            connection: self.connection,
        }
    }
}

impl<K> ClientRequest<K> {
    /// Sets how large the request may be. A larger one is not sent, but
    /// [`ConfigError::RequestTooLarge`]. Raise it for long credentials or cookies, if the server
    /// takes them: what is too large for it, it answers with a `431` at best.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Limit`] outside 256 bytes through 16 MiB, or [`ConfigError::RequestTooLarge`] for existing fields.
    ///
    /// # Examples
    ///
    /// ```
    /// let cookie = [b'c'; 20 * 1024];
    /// let request = straumr_ws::ClientHandshake::template();
    /// assert!(request.clone().with_header("cookie", &cookie).is_err());
    /// let request = request.try_with_max_request_head(32 * 1024)?.with_header("cookie", &cookie)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_with_max_request_head(mut self, bytes: usize) -> Result<Self, ConfigError> {
        self.max_request_head = HeadBudget::Request
            .head(bytes)
            .map_err(ConfigError::Limit)?;
        self.minimum_size()?;
        Ok(self)
    }

    /// The most bytes of the request.
    #[must_use]
    pub const fn max_request_head(&self) -> usize {
        self.max_request_head.bytes()
    }

    /// Sets how many bytes the answer to the request may have, status line and fields, with all
    /// informational responses before it. More is
    /// [`ResponseRejected::HeadTooLarge`](crate::ResponseRejected::HeadTooLarge), whatever the
    /// status. The body of a refusal does not count.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Limit`] outside 256 bytes through 16 MiB.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, OpeningResponse};
    ///
    /// let mut response = b"HTTP/1.1 403 Forbidden\r\nX-Policy: ".to_vec();
    /// response.resize(100 * 1024, b'p');
    /// response.extend_from_slice(b"\r\n\r\n");
    /// let client = ClientHandshake::with_nonce([0; 16]);
    /// assert!(client.verify_head(&response).is_err());
    /// let client = client.try_with_max_response_head(128 * 1024)?;
    /// let (answer, _) = client.verify_head(&response)?.expect("complete");
    /// assert!(matches!(answer, OpeningResponse::Refused(refusal) if refusal.status() == 403));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn try_with_max_response_head(mut self, bytes: usize) -> Result<Self, ConfigError> {
        self.max_response_head = HeadBudget::Response
            .head(bytes)
            .map_err(ConfigError::Limit)?;
        Ok(self)
    }

    /// The most bytes of all response heads together.
    #[must_use]
    pub const fn max_response_head(&self) -> usize {
        self.max_response_head.bytes()
    }

    /// Sets what the resulting connection starts with: its limits, in force from the first
    /// byte after the server's response head, its keepalive and its timeouts.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, ConnectionOptions, Limits};
    ///
    /// let options = ConnectionOptions::new().with_limits(Limits::new().with_max_message(1 << 30));
    /// let h = ClientHandshake::with_nonce([0; 16]).with_connection(options);
    /// assert_eq!(h.connection().unwrap().limits().max_message(), 1 << 30);
    /// ```
    #[must_use]
    pub fn with_connection(mut self, options: ConnectionOptions) -> Self {
        self.connection = options;
        self
    }

    /// What the resulting connection starts with.
    #[must_use]
    pub const fn connection_options(&self) -> &ConnectionOptions {
        &self.connection
    }

    /// Offers subprotocols in order of preference.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidProtocol`] for a non-token, a duplicate or an excessive offer. An
    /// empty list offers none.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_protocols(&["jsonrpc", "v2.rpc"])?;
    /// let mut out = Vec::new();
    /// h.write_request(straumr_ws::Destination::new("a", "/")?, &mut out)?;
    /// assert!(out.windows(39).any(|w| w == b"sec-websocket-protocol: jsonrpc, v2.rpc"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_protocols(mut self, protocols: &[&str]) -> Result<Self, ConfigError> {
        self.configure().protocols =
            SubprotocolOffer::new(protocols).map_err(ConfigError::InvalidProtocol)?;
        self.minimum_size()?;
        Ok(self)
    }

    /// Sends a serialized origin or the opaque origin `null`.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidOrigin`] for a malformed value.
    ///
    /// # Examples
    ///
    /// ```
    /// let h = straumr_ws::ClientHandshake::with_nonce([0; 16]).with_origin("http://127.0.0.1:8080")?;
    /// let mut out = Vec::new();
    /// h.write_request(straumr_ws::Destination::new("127.0.0.1:8080", "/rpc")?, &mut out)?;
    /// assert!(out.windows(30).any(|w| w == b"origin: http://127.0.0.1:8080\r"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_origin(mut self, origin: &str) -> Result<Self, ConfigError> {
        if origin != "null" && grammar::Origin::parse(origin.as_bytes()).is_none() {
            return Err(ConfigError::InvalidOrigin);
        }
        self.configure().origin = None;
        self.check_size(self.minimum_size()?.saturating_add(
            HeaderField::new(fields::ORIGIN.as_bytes(), origin.as_bytes()).line_len(),
        ))?;
        // configured: one origin
        self.configure().origin = Some(ClientOrigin(origin.to_owned()));
        Ok(self)
    }

    /// Adds a request header: `Authorization`, `Cookie`, a back-channel
    /// credential.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Header`], with how many were added before it: for an invalid name or value,
    /// including surrounding whitespace, and for the fields that are not the caller's: `Host`,
    /// `Origin`, `Expect`, `Proxy-Authorization`, `Sec-WebSocket-*`, framing
    /// fields and hop-by-hop fields.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, ConfigError, Destination, HeaderFault};
    ///
    /// let h = ClientHandshake::with_nonce([0; 16]).with_header("authorization", b"Bearer t0k3n")?;
    /// let mut out = Vec::new();
    /// h.write_request(Destination::new("a", "/")?, &mut out)?;
    /// assert!(out.ends_with(b"authorization: Bearer t0k3n\r\n\r\n"));
    ///
    /// let bad = ClientHandshake::with_nonce([0; 16]).with_header("Sec-WebSocket-Key", b"x");
    /// assert_eq!(bad, Err(ConfigError::Header { index: 0, fault: HeaderFault::Handshake }));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_header(self, name: &str, value: &[u8]) -> Result<Self, ConfigError> {
        self.extra_header(name, value, false)
    }

    /// As [`with_header`](Self::with_header), hiding even the name in `Debug`.
    /// The field is still sent in the opening request.
    pub fn with_sensitive_header(self, name: &str, value: &[u8]) -> Result<Self, ConfigError> {
        self.extra_header(name, value, true)
    }

    fn extra_header(
        mut self,
        name: &str,
        value: &[u8],
        sensitive: bool,
    ) -> Result<Self, ConfigError> {
        check_extra(self.configured().headers.len(), name, value)?;
        self.check_size(
            self.minimum_size()?
                .saturating_add(HeaderField::new(name.as_bytes(), value).line_len()),
        )?;
        // configured: held against the request budget above
        let (name, value) = (name.to_owned(), value.to_vec().into());
        // configured: one entry
        self.configure().headers.push(ExtraHeader {
            name,
            value,
            sensitive,
        });
        Ok(self)
    }
}

impl ClientHandshake {
    /// The encoded challenge.
    #[must_use]
    pub fn key(&self) -> &str {
        core::str::from_utf8(self.opening.0.bytes()).expect("base64 is ASCII")
    }

    /// Appends the opening request.
    ///
    /// # Errors
    ///
    /// [`HeadError::Config`] above [`max_request_head`](Self::max_request_head)
    /// or [`HeadError::Allocation`] for the field references or output.
    /// Either leaves the prefix intact.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn write_request(&self, to: Destination<'_>, out: &mut Vec<u8>) -> Result<(), HeadError> {
        let fields = self.fields(self.opening.0.bytes());
        let fields = memory::list(fields.clone().count(), fields)?;
        let request = self.request(to, &fields)?;
        self.check_size(request.size())?;
        // Reserve before copying any credentials.
        memory::try_append(out, request.size(), |room| request.write(room))?;
        Ok(())
    }
}
impl<K> ClientRequest<K> {
    fn minimum_size(&self) -> Result<usize, ConfigError> {
        self.request_size(Destination::new("a", "/")?)
    }
    pub(super) fn request_size(&self, to: Destination<'_>) -> Result<usize, ConfigError> {
        // The nonce always encodes to exactly 24 visible bytes, so this is known
        // before one is drawn.
        let fields = self.fields(b"AAAAAAAAAAAAAAAAAAAAAA==");
        let base = self.request(to, &[])?.size();
        self.check_size(fields.fold(base, |size, field| size.saturating_add(field.line_len())))
    }
    fn check_size(&self, bytes: usize) -> Result<usize, ConfigError> {
        if bytes > self.max_request_head.bytes() {
            return Err(ConfigError::RequestTooLarge {
                bytes,
                limit: self.max_request_head.bytes(),
            });
        }
        Ok(bytes)
    }
    /// The fields of a request with this key, by reference: they hold credentials.
    fn fields<'a>(&'a self, key: &'a [u8]) -> impl Iterator<Item = HeaderField<'a>> + Clone {
        let own = [
            (fields::KEY_FIELD, Some(key)),
            (fields::VERSION_FIELD, Some(fields::VERSION.as_bytes())),
            (
                fields::ORIGIN,
                self.configured()
                    .origin
                    .as_ref()
                    .map(|origin| origin.0.as_bytes()),
            ),
            (
                fields::PROTOCOL_FIELD,
                self.configured().protocols.value().map(str::as_bytes),
            ),
        ];
        let own = own
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?)));
        let extra = self.configured().headers.iter().map(|h| HeaderField {
            name: h.name.as_bytes(),
            value: &h.value,
            sensitive: h.sensitive,
        });
        own.map(|(name, value)| HeaderField::new(name.as_bytes(), value))
            .chain(extra)
    }

    /// Measure the supplied fields with HTTP framing. Apply the limit only
    /// once the caller has counted every field, including in preflight.
    fn request<'a>(
        &self,
        to: Destination<'a>,
        all: &'a [HeaderField<'a>],
    ) -> Result<UpgradeRequest<'a>, ConfigError> {
        let (host, target) = to.parts();
        let request = match UpgradeRequest::new(host, target, fields::WEBSOCKET, all) {
            Ok(request) => request,
            Err(UsageError::OutputTooLarge) => {
                return Err(ConfigError::RequestTooLarge {
                    bytes: usize::MAX,
                    limit: self.max_request_head.bytes(),
                });
            }
            Err(error) => panic!("every field was checked when it was set: {error}"),
        };
        Ok(request)
    }

    /// The client [`Connection`] for a verified response, with this
    /// handshake's limits and timeouts, and masks from the request's source.
    ///
    /// # Errors
    ///
    /// [`straumr_base::entropy::EntropyError`].
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ClientHandshake;
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let (answer, _) = client.verify_head(response)?.expect("complete");
    /// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
    /// assert_eq!(protocol, None);
    /// let mut conn = client.connection()?;
    /// conn.send_text("hi")?;
    /// assert_eq!(conn.output()[1] & 0x80, 0x80); // masked
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn connection(&self) -> Result<Connection, straumr_base::entropy::EntropyError> {
        self.numbered_connection(ConnectionId::next())
    }

    pub(super) fn numbered_connection(
        &self,
        id: ConnectionId,
    ) -> Result<Connection, straumr_base::entropy::EntropyError> {
        let source = self
            .source
            .as_ref()
            .map_or_else(straumr_base::entropy::SharedEntropy::default, Clone::clone);
        self.connection.client_numbered(id, source)
    }
}
/// Header names only: extra headers carry credentials (`Authorization`,
/// `Cookie`).
impl<K> fmt::Debug for ClientRequest<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRequest")
            // Their number: some servers take a token that way.
            .field("protocols", &self.configured().protocols.iter().count())
            .field(
                "origin_bytes",
                &self.configured().origin.as_ref().map(|o| o.0.len()),
            )
            .field("headers", &self.configured().headers.len())
            .field(
                "names",
                &straumr_http_core::header_names(self.configured().headers.len(), || {
                    self.configured()
                        .headers
                        .iter()
                        .map(|h| (h.name.as_bytes(), h.sensitive))
                }),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_preview_preserves_the_wire_and_bounds_the_names() {
        let mut client = ClientHandshake::with_nonce([0; 16])
            .with_sensitive_header("x-private", b"sentinel")
            .unwrap()
            .with_header(&"a".repeat(64), b"sentinel")
            .unwrap()
            .with_header(&"b".repeat(65), b"sentinel")
            .unwrap();
        assert!(
            ClientHandshake::with_nonce([0; 16])
                .with_sensitive_header("bad name", b"x")
                .is_err()
        );
        for _ in 0..5 {
            client = client.with_header("visible", b"sentinel").unwrap();
        }
        client = client.with_header("ninth", b"sentinel").unwrap();
        for text in [format!("{client:?}"), format!("{client:#?}")] {
            assert!(text.contains(&"a".repeat(64)) && text.contains("<65 bytes>"));
            assert!(text.contains("1 omitted") && text.contains("visible"));
            for hidden in ["private", "sentinel", "bbb", "ninth"] {
                assert!(!text.contains(hidden), "{text}");
            }
        }
        let mut wire = Vec::new();
        client
            .write_request(Destination::new("example.com", "/").unwrap(), &mut wire)
            .unwrap();
        assert!(
            String::from_utf8(wire)
                .unwrap()
                .contains("x-private: sentinel\r\n")
        );
    }

    #[test]
    fn the_preflight_counts_every_optional_field() {
        let to = Destination::new("example.com:8080", "/chat?x").unwrap();
        for fields in 0..8 {
            let mut client = ClientHandshake::with_nonce([0; 16]);
            if fields & 1 != 0 {
                client = client.with_header("x-test", b"value").unwrap();
            }
            if fields & 2 != 0 {
                client = client.with_origin("null").unwrap();
            }
            if fields & 4 != 0 {
                client = client.with_protocols(&["chat", "rpc"]).unwrap();
            }
            let mut wire = Vec::new();
            client.write_request(to, &mut wire).unwrap();
            assert_eq!(client.request_size(to).unwrap(), wire.len());
        }
    }

    #[test]
    fn extra_field_budgets_equal_the_written_size() {
        let make = || ClientHandshake::with_nonce([0; 16]);
        let origin = "https://example.org";
        let dest = Destination::new("a", "/").unwrap();
        let mut wire = Vec::new();
        make()
            .with_origin(origin)
            .unwrap()
            .with_header("x-test", &[b'v'; 256])
            .unwrap()
            .write_request(dest, &mut wire)
            .unwrap();
        for limit in [wire.len() - 1, wire.len()] {
            let configured = make()
                .try_with_max_request_head(limit)
                .unwrap()
                .with_origin("null")
                .unwrap()
                .with_origin(origin)
                .unwrap()
                .with_header("x-test", &[b'v'; 256]);
            if limit == wire.len() {
                assert!(configured.is_ok());
            } else {
                assert_eq!(
                    configured.unwrap_err(),
                    ConfigError::RequestTooLarge {
                        bytes: wire.len(),
                        limit
                    }
                );
            }
        }
    }
}
