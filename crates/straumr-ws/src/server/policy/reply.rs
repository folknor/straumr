use super::*;
use straumr_http_core::h1::UpgradeAnswer;

/// Proof that a particular opening request passed an acceptance policy.
///
/// # Examples
///
/// See [`AcceptPolicy::check`].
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
    pub(super) settings: ConnectionSettings,
    pub(super) connection: crate::conn::Id,
    pub(super) accept: &'a AcceptKey,
    pub(super) protocol: Option<crate::server::request::Selection<'a>>,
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
    /// [`AcceptPolicy::check`]. It has the [number](ServerHandshake::connection) of the request.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Limits, ServerHandshake};
    ///
    /// let request = ServerHandshake::from_request(&straumr_ws::Method::GET, "/", [
    ///     ("Host", &b"a"[..]), ("Upgrade", b"websocket"), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Version", b"13"), ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
    /// ])?;
    /// let policy = AcceptPolicy::new().with_limits(Limits::new().with_max_message(64 * 1024));
    /// let connection = policy.check(&request)?.into_connection();
    /// assert_eq!(connection.limits().max_message(), 64 * 1024);
    /// assert_eq!(connection.id(), request.connection());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_connection(self) -> Connection {
        let connection = Connection::numbered_server(self.connection);
        self.settings.apply(connection)
    }

    /// The first preferred subprotocol the client offered, if any.
    ///
    /// See [`AcceptPolicy::check`] for an example.
    #[must_use]
    pub fn protocol(&self) -> Option<&'a str> {
        self.protocol.map(|selected| selected.token)
    }
    pub(in crate::server) fn selected_span(&self) -> Option<crate::server::request::Span> {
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
    /// [`ConfigError::InvalidExtraHeader`] for malformed syntax or [`ConfigError::ReservedHeader`] for a managed field.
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
    /// assert_eq!(bad, Err(ConfigError::ReservedHeader));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn write_response_with(
        &self,
        extra: &[(&str, &[u8])],
        out: &mut Vec<u8>,
    ) -> Result<(), ConfigError> {
        for (name, value) in extra {
            check_extra(name, value)?;
        }
        // budget: max_head: status, fixed headers, accept and one protocol, and
        // budget: caller: extra fields beyond the fixed handshake
        self.answer(extra, |answer| answer.write(out));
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
        for (name, value) in extra {
            check_extra(name, value)?;
        }
        self.answer(extra, |answer| {
            let bytes = answer.size();
            if bytes > limit {
                return Err(ConfigError::ResponseTooLarge { bytes, limit });
            }
            answer.write(out);
            Ok(())
        })
    }

    pub(in crate::server) fn try_write_response(
        &self,
        out: &mut Vec<u8>,
    ) -> Result<(), RequestRefusal> {
        self.answer(&[], |answer| {
            // budget: max_head: fixed fields plus the selected protocol
            out.try_reserve_exact(answer.size())
                .map_err(|_| RequestRefusal::AllocationFailed)?;
            answer.write(out);
            Ok(())
        })
    }

    /// The whole `101`, for `extra` fields that [`check_extra`] has let through.
    fn answer<T>(&self, extra: &[(&str, &[u8])], with: impl FnOnce(UpgradeAnswer<'_>) -> T) -> T {
        let mut own = [("", &b""[..]); 2];
        let mut count = 0;
        for (place, field) in own.iter_mut().zip(self.end_to_end()) {
            *place = field;
            count += 1;
        }
        let answer = UpgradeAnswer::switching(fields::WEBSOCKET, &own[..count], extra)
            .expect("a checked key, a token, and checked extra fields");
        with(answer)
    }

    /// The `101` response's header fields as `(name, value)` pairs, for an
    /// HTTP server that writes the status line itself: `connection`, `upgrade`,
    /// `sec-websocket-accept`, and `sec-websocket-protocol` when one is
    /// selected. For straumr-server use [`AcceptPolicy::upgrade`], which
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
        ResponseFields {
            accept: self.accept.as_bytes(),
            protocol: self.protocol(),
            next: 0,
        }
    }

    pub(crate) fn end_to_end(&self) -> ResponseFields<'a> {
        ResponseFields {
            next: 2,
            ..self.response_fields()
        }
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
        // budget: max_head: status, fixed headers, accept and one protocol
        self.answer(&[], |answer| answer.write(out));
    }
}

/// The header fields of a `101` response, from
/// [`Decision::response_fields`].
///
/// # Examples
///
/// See [`Decision::response_fields`].
#[derive(Clone)]
pub struct ResponseFields<'s> {
    accept: &'s [u8],
    protocol: Option<&'s str>,
    next: u8,
}

impl core::fmt::Debug for ResponseFields<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseFields")
            .field("protocol_bytes", &self.protocol.map(str::len))
            .finish_non_exhaustive()
    }
}

impl<'s> Iterator for ResponseFields<'s> {
    type Item = (&'static str, &'s [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let item = match self.next {
                0 | 1 => {
                    let (name, value) = fields::SWITCH[usize::from(self.next)];
                    Some((name, value.as_bytes()))
                }
                2 => Some((fields::ACCEPT_FIELD, self.accept)),
                3 => self
                    .protocol
                    .map(|p| (fields::PROTOCOL_FIELD, p.as_bytes())),
                _ => return None,
            };
            self.next += 1;
            if item.is_some() {
                return item;
            }
        }
    }
}
