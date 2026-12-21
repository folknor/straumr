use crate::{
    ClientHandshake, HeadReader, Refusal, ResponseRejected,
    grammar::{self, Listed, Subprotocol, is_token},
};

/// Whether the comma list `value` is `websocket` alone (ASCII
/// case-insensitive): a client fails a response whose `Upgrade` names
/// anything else (RFC 6455 section 4.1).
fn only_websocket(value: &[u8]) -> bool {
    let mut members = grammar::list(value).peekable();
    members.peek().is_some() && members.all(|m| m.eq_ignore_ascii_case(b"websocket"))
}

impl ClientHandshake {
    /// Checks the server's response (RFC 6455 section 4.1, the client's
    /// side) from its status and header fields, as an HTTP layer parsed
    /// them. Returns `None` for an informational response other than 101.
    /// The HTTP layer is responsible for syntax and size limits.
    ///
    /// # Errors
    ///
    /// [`ResponseRejected::MissingNonce`] for a template,
    /// [`MissingUpgrade`](ResponseRejected::MissingUpgrade),
    /// [`MissingConnectionUpgrade`](ResponseRejected::MissingConnectionUpgrade),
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
    /// assert_eq!(client.verify(101, bad), Err(ResponseRejected::AcceptMismatch));
    /// assert!(matches!(client.verify(403, []), Ok(Some(straumr_ws::OpeningResponse::Refused(_)))));
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce").with_protocols(&["chat"]).unwrap();
    /// let good = [
    ///     ("Upgrade", &b"websocket"[..]), ("Connection", b"Upgrade"),
    ///     ("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), ("Sec-WebSocket-Protocol", b"chat"),
    /// ];
    /// let response = client.verify(101, good)?;
    /// assert!(matches!(response, Some(straumr_ws::OpeningResponse::Opened { protocol: Some("chat") })));
    /// # Ok::<(), ResponseRejected>(())
    /// ```
    pub fn verify<'h, I>(
        &self,
        status: u16,
        headers: I,
    ) -> Result<Option<OpeningResponse<'_>>, ResponseRejected>
    where
        I: IntoIterator<Item = (&'h str, &'h [u8])>,
    {
        let (_, expected) = self
            .opening
            .as_ref()
            .ok_or(ResponseRejected::MissingNonce)?;
        if status != 101 {
            if (100..=199).contains(&status) {
                return Ok(None);
            }
            return Ok(Some(OpeningResponse::Refused(Refusal::new(
                status, headers,
            ))));
        }
        let mut upgrade = false;
        let mut connection = Listed::default();
        let mut accepts = 0usize;
        let mut accept_ok = false;
        let mut selected: Option<&str> = None;
        let mut protocol_fields = 0usize;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("upgrade") {
                if !only_websocket(value) {
                    return Err(ResponseRejected::MissingUpgrade);
                }
                upgrade = true;
            } else if name.eq_ignore_ascii_case("connection") {
                connection.read(value, b"upgrade", is_token);
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accepts += 1;
                accept_ok = value == expected.as_bytes();
            } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
                // None was offered, so the field itself is a violation.
                return Err(ResponseRejected::UnexpectedExtension);
            } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
                protocol_fields += 1;
                selected = self
                    .protocols
                    .iter()
                    .find(|p| p.as_str().as_bytes() == value)
                    .map(Subprotocol::as_str);
                if selected.is_none() {
                    return Err(ResponseRejected::InvalidProtocol);
                }
            }
        }
        if !upgrade {
            return Err(ResponseRejected::MissingUpgrade);
        }
        if !connection.ok() {
            return Err(ResponseRejected::MissingConnectionUpgrade);
        }
        if accepts != 1 || !accept_ok {
            return Err(ResponseRejected::AcceptMismatch);
        }
        if protocol_fields > 1 {
            return Err(ResponseRejected::InvalidProtocol);
        }
        Ok(Some(OpeningResponse::Opened { protocol: selected }))
    }

    /// Scans the raw HTTP/1.1 response, skipping informational heads until
    /// a 101 or a final refusal. Returns `None` while incomplete. The length
    /// consumed and [`crate::ServerHandshake::MAX_HEAD`] include all interim
    /// heads and exclude subsequent frames or a refusal body.
    ///
    /// # Errors
    ///
    /// [`ResponseRejected::MalformedHead`], [`HeadTooLarge`](ResponseRejected::HeadTooLarge),
    /// and everything [`verify`](Self::verify) reports.
    ///
    /// # Examples
    ///
    /// See [`ClientHandshake`].
    pub fn verify_head(
        &self,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'_>, usize)>, ResponseRejected> {
        HeadReader::new().read_client(self, bytes)
    }
}

/// A complete HTTP answer to the opening request. A malformed response
/// instead yields [`ResponseRejected`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpeningResponse<'a> {
    /// A verified `101 Switching Protocols`.
    Opened {
        /// The selected subprotocol, borrowed from the client's offer.
        protocol: Option<&'a str>,
    },
    /// A final HTTP response declining the upgrade, with all its headers.
    Refused(Refusal),
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::ConfigError;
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
            client.verify(101, good),
            Ok(Some(OpeningResponse::Opened {
                protocol: Some("chat")
            }))
        );
        let mut ext = good.to_vec();
        ext.push(("Sec-WebSocket-Extensions", b"permessage-deflate"));
        assert_eq!(
            client.verify(101, ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        let mut empty_ext = good.to_vec();
        empty_ext.push(("Sec-WebSocket-Extensions", b" , "));
        assert_eq!(
            client.verify(101, empty_ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        // A value that is not a list is refused, not read as empty.
        let mut broken_ext = good.to_vec();
        broken_ext.push(("Sec-WebSocket-Extensions", b"\"x"));
        assert_eq!(
            client.verify(101, broken_ext),
            Err(ResponseRejected::UnexpectedExtension)
        );
        let mut other = good.to_vec();
        other[3] = ("Sec-WebSocket-Protocol", b"superchat");
        assert_eq!(
            client.verify(101, other),
            Err(ResponseRejected::InvalidProtocol)
        );
        let mut twice = good.to_vec();
        twice.push(("Sec-WebSocket-Protocol", b"chat"));
        assert_eq!(
            client.verify(101, twice),
            Err(ResponseRejected::InvalidProtocol)
        );
        let mut two_accepts = good.to_vec();
        two_accepts.push(("Sec-WebSocket-Accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert_eq!(
            client.verify(101, two_accepts),
            Err(ResponseRejected::AcceptMismatch)
        );
        assert_eq!(
            client.verify(101, good[1..].to_vec()),
            Err(ResponseRejected::MissingUpgrade)
        );
        let mut no_conn = good.to_vec();
        let _removed = no_conn.remove(1);
        assert_eq!(
            client.verify(101, no_conn),
            Err(ResponseRejected::MissingConnectionUpgrade)
        );
        let mut out = Vec::new();
        for (host, path, error) in [
            ("a b", "/", ConfigError::InvalidHost),
            ("a", "x", ConfigError::InvalidTarget),
            ("", "/", ConfigError::InvalidHost),
            ("a", "", ConfigError::InvalidTarget),
        ] {
            assert_eq!(
                client.write_request(host, path, &mut out),
                Err(error),
                "{host:?} {path:?}"
            );
        }
        assert_eq!(
            ClientHandshake::with_nonce([0; 16]).with_protocols(&["a b"]),
            Err(ConfigError::InvalidProtocol)
        );
        assert!(out.is_empty());
    }
}
