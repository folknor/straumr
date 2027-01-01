//! What a policy has decided, and the `101` that says so.

use straumr_base::ids::ConnectionId;
use straumr_http_core::h1::UpgradeAnswer;

use crate::engine::{Connection, ConnectionOptions};
use crate::memory;
use crate::opening::grammar::check_extra;
use crate::opening::server::RequestRefusal;
use crate::opening::{AcceptKey, ConfigError, fields};

/// Proof that a particular opening request passed an acceptance policy.
///
/// # Examples
///
/// See [`AcceptPolicy::check`](crate::AcceptPolicy::check).
///
/// ```compile_fail
/// use straumr_ws::ServerHandshake;
///
/// fn respond(request: &ServerHandshake, out: &mut Vec<u8>) {
///     request.write_response(None, out);
/// }
/// ```
#[non_exhaustive]
#[derive(PartialEq, Eq)]
pub struct Decision<'a> {
    pub(super) options: ConnectionOptions,
    pub(super) connection: ConnectionId,
    pub(super) accept: &'a AcceptKey,
    pub(super) protocol: Option<crate::opening::server::request::Selection<'a>>,
}

impl core::fmt::Debug for Decision<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decision")
            .field("protocol_bytes", &self.protocol().map(str::len))
            .finish_non_exhaustive()
    }
}

impl<'a> Decision<'a> {
    /// The server [`Connection`] of a request, with this policy's limits and timeouts: for
    /// an HTTP server that wrote the `101` itself, after
    /// [`AcceptPolicy::check`](crate::AcceptPolicy::check). It has the [number](crate::ServerHandshake::connection) of the request.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ConnectionOptions, Limits, ServerHandshake};
    ///
    /// let request = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let limits = Limits::new().with_max_message(64 * 1024);
    /// let policy = AcceptPolicy::new().with_connection(ConnectionOptions::new().with_limits(limits));
    /// let connection = policy.check(&request)?.into_connection();
    /// assert_eq!(connection.limits().max_message(), 64 * 1024);
    /// assert_eq!(connection.id(), request.connection());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_connection(self) -> Connection {
        self.options.server_numbered(self.connection)
    }

    /// The first preferred subprotocol the client offered, if any.
    ///
    /// See [`AcceptPolicy::check`](crate::AcceptPolicy::check) for an example.
    #[must_use]
    pub fn protocol(&self) -> Option<&'a str> {
        self.protocol.map(|selected| selected.token)
    }
    pub(in crate::opening::server) fn selected_span(
        &self,
    ) -> Option<crate::opening::server::request::Span> {
        self.protocol.map(|selected| selected.span)
    }

    /// Writes the `101` with the negotiated subprotocol and `extra` response
    /// headers (a `Set-Cookie`, a server name). Extra headers are validated: a token name that is not
    /// one the handshake writes itself (`upgrade`, `connection`,
    /// `sec-websocket-*`, ...), and a value with no control bytes and no
    /// surrounding whitespace.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Header`] for malformed syntax or a managed field.
    /// Nothing is written then.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConfigError, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let decision = straumr_ws::AcceptPolicy::new().check(&h)?;
    /// let mut out = Vec::new();
    /// decision.write_response_with(&[("x-served-by", b"edge-1")], &mut out)?;
    /// assert!(out.ends_with(b"x-served-by: edge-1\r\n\r\n"));
    /// let bad = decision.write_response_with(&[("Upgrade", b"h2c")], &mut out);
    /// assert!(matches!(bad, Err(ConfigError::Header { index: 0, .. })));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn write_response_with(
        &self,
        extra: &[(&str, &[u8])],
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        for (index, (name, value)) in extra.iter().enumerate() {
            check_extra(index, name, value)?;
        }
        self.answer(extra, |answer| append(out, &answer));
        Ok(())
    }

    /// Append a response of at most `limit` bytes, excluding the existing prefix.
    ///
    /// # Errors
    ///
    /// Invalid extra fields or [`ConfigError::ResponseTooLarge`] leave `out` unchanged.
    pub fn write_bounded(
        &self,
        extra: &[(&str, &[u8])],
        limit: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        for (index, (name, value)) in extra.iter().enumerate() {
            check_extra(index, name, value)?;
        }
        self.answer(extra, |answer| {
            let bytes = answer.size();
            if bytes > limit {
                return Err(ConfigError::ResponseTooLarge { bytes, limit });
            }
            append(out, &answer);
            Ok(())
        })
    }

    pub(in crate::opening::server) fn try_write_response(
        &self,
        out: &mut Vec<u8>,
    ) -> Result<(), RequestRefusal> {
        self.answer(&[], |answer| {
            // Fixed fields and the selected protocol, which was a part of the request.
            memory::try_append(out, answer.size(), |room| answer.write(room))
                .map_err(|_| RequestRefusal::AllocationFailed)
        })
    }

    /// The whole `101`, for `extra` fields that [`check_extra`] has let through.
    fn answer<T>(&self, extra: &[(&str, &[u8])], with: impl FnOnce(UpgradeAnswer<'_>) -> T) -> T {
        let switch = self.switch();
        let answer = UpgradeAnswer::switching(switch.product, switch.fields(), extra)
            .expect("a checked key, a token, and checked extra fields");
        with(answer)
    }

    /// The `101` response's header fields as `(name, value)` pairs, for an
    /// HTTP server that writes the status line itself: `connection`, `upgrade`,
    /// `sec-websocket-accept`, and `sec-websocket-protocol` when one is
    /// selected. For straumr-server use [`AcceptPolicy::upgrade`](crate::AcceptPolicy::upgrade), which
    /// leaves both hop-by-hop fields to the HTTP writer.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, ServerHandshake};
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    ///     ("Sec-WebSocket-Protocol", b"chat"), ("Origin", b"http://a"),
    /// ])?;
    /// let decision = AcceptPolicy::new().with_protocols(&["chat"])?.check(&h)?;
    /// let fields: Vec<_> = decision.response_fields().collect();
    /// assert_eq!(fields, [
    ///     ("connection", &b"upgrade"[..]),
    ///     ("upgrade", b"websocket"),
    ///     ("sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    ///     ("sec-websocket-protocol", b"chat"),
    /// ]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn response_fields(&self) -> ResponseFields<'a> {
        let switch = self.switch();
        ResponseFields {
            hop: fields::switch(switch.product).into_iter(),
            own: switch.own.into_iter().take(switch.len),
        }
    }

    fn switch(&self) -> Switch<'a> {
        let protocol = self.protocol();
        Switch {
            product: fields::WEBSOCKET,
            own: [
                (fields::ACCEPT_FIELD, self.accept.as_bytes()),
                (
                    fields::PROTOCOL_FIELD,
                    protocol.unwrap_or_default().as_bytes(),
                ),
            ],
            len: if protocol.is_some() { 2 } else { 1 },
        }
    }

    pub(in crate::opening::server) fn response(
        &self,
    ) -> straumr_http_core::Response<straumr_http_core::Handoff> {
        let switch = self.switch();
        let mut response = straumr_http_core::Response::switching_protocols(switch.product);
        for &(name, value) in switch.fields() {
            response = response.header(name, value);
        }
        response
    }

    /// Writes the complete `101 Switching Protocols` response, using
    /// the negotiated subprotocol. No
    /// extension is ever accepted. An HTTP server that writes the status line
    /// itself sends [`response_fields`](Self::response_fields) instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::ServerHandshake;
    ///
    /// let h = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let decision = straumr_ws::AcceptPolicy::new().check(&h)?;
    /// let mut out = Vec::new();
    /// decision.write_response(&mut out);
    /// assert_eq!(out, b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
    ///     upgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn write_response(&self, out: &mut Vec<u8>) {
        self.answer(&[], |answer| append(out, &answer));
    }
}

fn append(out: &mut Vec<u8>, answer: &UpgradeAnswer<'_>) {
    memory::append(out, answer.size(), |room| answer.write(room));
}

/// The header fields of a `101` response, from
/// [`Decision::response_fields`].
///
/// # Examples
///
/// See [`Decision::response_fields`].
#[derive(Clone)]
pub struct ResponseFields<'s> {
    hop: std::array::IntoIter<(&'static str, &'static str), 2>,
    own: std::iter::Take<std::array::IntoIter<(&'static str, &'s [u8]), 2>>,
}

struct Switch<'s> {
    product: &'static str,
    own: [(&'static str, &'s [u8]); 2],
    len: usize,
}
impl Switch<'_> {
    fn fields(&self) -> &[(&'static str, &[u8])] {
        &self.own[..self.len]
    }
}

impl core::fmt::Debug for ResponseFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseFields").finish_non_exhaustive()
    }
}
impl<'s> Iterator for ResponseFields<'s> {
    type Item = (&'static str, &'s [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        self.hop
            .next()
            .map(|(name, value)| (name, value.as_bytes()))
            .or_else(|| self.own.next())
    }
}
