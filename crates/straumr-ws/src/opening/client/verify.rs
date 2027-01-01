use crate::opening::client::{ClientHandshake, Refusal, ResponseRejected};
use crate::opening::fields;
use crate::opening::grammar::{Listed, Listing, Singleton};
use straumr_http_core::{
    Limits, Method,
    h1::{OwnedResponseHead, ResponseHead},
};

impl ClientHandshake {
    /// Checks the server's response (RFC 6455 section 4.1, the client's
    /// side) from its status and header fields, as an HTTP layer parsed
    /// them. Returns `None` for an informational response other than 101.
    /// Supply HTTP/1.1 fields with surrounding whitespace already removed. A value
    /// that has any is refused. How large a head may be is for that layer to say: this
    /// only has the [ceilings](Limits::ceilings) of straumr-http-core. Prefer
    /// [`Self::verify_http`] with a parsed response.
    ///
    /// # Errors
    ///
    /// [`ResponseRejected::HttpHead`] for invalid HTTP,
    /// [`ResponseRejected::HeadTooLarge`] for one with too many bytes, though too many fields are
    /// invalid HTTP,
    /// [`MissingUpgrade`](ResponseRejected::MissingUpgrade),
    /// [`MissingConnectionUpgrade`](ResponseRejected::MissingConnectionUpgrade) or
    /// [`InvalidConnection`](ResponseRejected::InvalidConnection),
    /// [`AcceptMismatch`](ResponseRejected::AcceptMismatch),
    /// [`UnexpectedExtension`](ResponseRejected::UnexpectedExtension) for any
    /// `Sec-WebSocket-Extensions` field (this client offers no extension),
    /// [`InvalidProtocol`](ResponseRejected::InvalidProtocol) for a protocol
    /// that was not offered, or more than one `Sec-WebSocket-Protocol`.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, ResponseRejected};
    ///
    /// let client = ClientHandshake::with_nonce([1; 16]);
    /// let bad = [("Upgrade", &b"websocket"[..]), ("Connection", b"upgrade"),
    ///            ("Sec-WebSocket-Accept", b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=")];
    /// assert_eq!(client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, bad), Err(ResponseRejected::AcceptMismatch));
    /// assert!(matches!(client.verify(straumr_http_core::status::FORBIDDEN, []), Ok(Some(straumr_ws::OpeningResponse::Refused(_)))));
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce").with_protocols(&["chat"]).unwrap();
    /// let good = [
    ///     ("Upgrade", &b"websocket"[..]), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), ("Sec-WebSocket-Protocol", b"chat"),
    /// ];
    /// let response = client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, good)?;
    /// assert!(matches!(response, Some(straumr_ws::OpeningResponse::Opened { protocol: Some("chat") })));
    /// # Ok::<(), ResponseRejected>(())
    /// ```
    pub fn verify<'h, I>(
        &self,
        status: straumr_http_core::Status,
        headers: I,
    ) -> Result<Option<OpeningResponse<'_>>, ResponseRejected>
    where
        I: IntoIterator<Item = (&'h str, &'h [u8])>,
    {
        let head = OwnedResponseHead::build(
            straumr_http_core::h1::ResponseContext::origin(Method::GET),
            status,
            headers,
            &Limits::ceilings(),
        )
        .map_err(crate::opening::head::response_error)?;
        self.verify_http(&head.view())
    }

    /// Check one HTTP/1.1 response to the opening GET, including any
    /// informational response, with all its original fields.
    ///
    /// # Errors
    ///
    /// As [`Self::verify`], including malformed HTTP/1.1 responses.
    pub fn verify_http(
        &self,
        response: &ResponseHead<'_>,
    ) -> Result<Option<OpeningResponse<'_>>, ResponseRejected> {
        if response.raw().wire_minor() != 1 {
            return Err(ResponseRejected::UnsupportedHttpVersion);
        }
        // A server must not send Content-Length with a 1xx (RFC 9110 section
        // 8.6). One that does is still understood: the head ends the
        // response whatever its fields say (RFC 9112 section 6.3), and it is
        // no ground for failing the connection in RFC 6455 section 4.1.
        let status = response.status();
        let headers = response.headers();
        let expected = &self.opening.1;
        use straumr_http_core::{HandOff, status::ResponseKind};
        match response.kind() {
            ResponseKind::Continue | ResponseKind::Interim => return Ok(None),
            ResponseKind::HandOff(HandOff::Upgrade) => {}
            _ => {
                return Ok(Some(OpeningResponse::Refused(Refusal::new(
                    status, headers,
                )?)));
            }
        }
        let mut upgrade = false;
        let mut connection = Listed::default();
        let mut accept = Singleton::default();
        let mut selected: Option<&str> = None;
        let mut protocol = Singleton::default();
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(fields::UPGRADE) {
                // RFC 6455 section 4.1 requires the response value to
                // match "websocket" as a whole, including across lines.
                if upgrade || !value.eq_ignore_ascii_case(fields::WEBSOCKET.as_bytes()) {
                    return Err(ResponseRejected::MissingUpgrade);
                }
                upgrade = true;
            } else if connection.connection_field(name, value) {
                continue;
            } else if name.eq_ignore_ascii_case(fields::ACCEPT_FIELD) {
                accept.add(value);
            } else if name.eq_ignore_ascii_case(fields::EXTENSIONS_FIELD) {
                // None was offered, so the field itself is a violation.
                return Err(ResponseRejected::UnexpectedExtension);
            } else if name.eq_ignore_ascii_case(fields::PROTOCOL_FIELD) {
                protocol.add(value);
                selected = self
                    .protocols
                    .iter()
                    .find(|offered| offered.as_bytes() == value);
                if selected.is_none() {
                    return Err(ResponseRejected::InvalidProtocol);
                }
            }
        }
        if !upgrade {
            return Err(ResponseRejected::MissingUpgrade);
        }
        match connection.outcome() {
            Listing::Found => {}
            Listing::Missing => return Err(ResponseRejected::MissingConnectionUpgrade),
            Listing::Malformed => return Err(ResponseRejected::InvalidConnection),
        }
        if accept.one() != Some(expected.as_bytes()) {
            return Err(ResponseRejected::AcceptMismatch);
        }
        if matches!(protocol, Singleton::Repeated) {
            return Err(ResponseRejected::InvalidProtocol);
        }
        Ok(Some(OpeningResponse::Opened { protocol: selected }))
    }

    /// Scans the raw HTTP/1.1 response, skipping informational heads until
    /// a 101 or a final refusal. Returns `None` while incomplete. The length
    /// consumed and [`max_response_head`](Self::max_response_head) include all interim
    /// heads and exclude subsequent frames or a refusal body.
    ///
    /// # Errors
    ///
    /// [`ResponseRejected::HttpHead`], [`HeadTooLarge`](ResponseRejected::HeadTooLarge),
    /// and everything [`verify`](Self::verify) reports.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn verify_head(
        &self,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'_>, usize)>, ResponseRejected> {
        super::opening::ResponseScan::default().read(self, bytes)
    }
}

/// A complete HTTP answer to the opening request. A malformed response
/// instead yields [`ResponseRejected`].
#[derive(Clone, PartialEq, Eq)]
pub enum OpeningResponse<'a> {
    /// A verified `101 Switching Protocols`.
    Opened {
        /// The selected subprotocol, borrowed from the client's offer.
        protocol: Option<&'a str>,
    },
    /// A final HTTP response declining the upgrade, with all its headers.
    Refused(Refusal),
}

impl core::fmt::Debug for OpeningResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Opened { protocol } => f
                .debug_struct("Opened")
                .field("protocol_bytes", &protocol.map(str::len))
                .finish(),
            Self::Refused(r) => f.debug_tuple("Refused").field(r).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::opening::{ConfigError, SubprotocolFault};
    #[test]
    fn test_client_verify_each_rule_enforced() {
        let client = ClientHandshake::with_nonce(*b"the sample nonce")
            .with_protocols(&["chat"])
            .unwrap();
        let good: [(&str, &[u8]); 4] = [
            ("Upgrade", b"WebSocket"),
            ("Connection", b"Upgrade"),
            ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("Sec-WebSocket-Protocol", b"chat"),
        ];
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, good),
            Ok(Some(OpeningResponse::Opened {
                protocol: Some("chat")
            }))
        );
        let mut ext = good.to_vec();
        ext.push(("Sec-WebSocket-Extensions", b"permessage-deflate"));
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        let mut empty_ext = good.to_vec();
        empty_ext.push(("Sec-WebSocket-Extensions", b","));
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, empty_ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        // A value that is not a list is refused, not read as empty.
        let mut broken_ext = good.to_vec();
        broken_ext.push(("Sec-WebSocket-Extensions", b"\"x"));
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, broken_ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        let mut other = good.to_vec();
        other[3] = ("Sec-WebSocket-Protocol", b"superchat");
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, other),
            Err(ResponseRejected::InvalidProtocol)
        );
        let mut twice = good.to_vec();
        twice.push(("Sec-WebSocket-Protocol", b"chat"));
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, twice),
            Err(ResponseRejected::InvalidProtocol)
        );
        let mut two_accepts = good.to_vec();
        two_accepts.push(("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, two_accepts),
            Err(ResponseRejected::AcceptMismatch)
        );
        assert_eq!(
            client.verify(
                straumr_http_core::status::SWITCHING_PROTOCOLS,
                good[1..].to_vec()
            ),
            Err(ResponseRejected::MissingUpgrade)
        );
        let mut no_conn = good.to_vec();
        let _removed = no_conn.remove(1);
        assert_eq!(
            client.verify(straumr_http_core::status::SWITCHING_PROTOCOLS, no_conn),
            Err(ResponseRejected::MissingConnectionUpgrade)
        );
        let refused = |protocols: &[&str]| {
            ClientHandshake::with_nonce([0; 16])
                .with_protocols(protocols)
                .unwrap_err()
        };
        assert_eq!(
            refused(&["a b"]),
            ConfigError::InvalidProtocol(SubprotocolFault::Malformed(0))
        );
        assert_eq!(
            refused(&["a", "b", "a"]),
            ConfigError::InvalidProtocol(SubprotocolFault::Repeated(2))
        );
    }
}
