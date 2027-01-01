//! WebSocket handoff for HTTP servers using straumr-http-core.

use crate::opening::fields;
use std::any::Any;

use straumr_http_core::{Response, h1::RequestHead};

use crate::engine::Connection;
use crate::opening::server::{AcceptPolicy, Decision, RequestRefusal, ServerHandshake};
use straumr_base::ids::ConnectionId;

/// An accepted WebSocket upgrade and the connection configured by the
/// policy that authorized it. Constructed by [`AcceptPolicy::upgrade`].
#[derive(Debug)]
pub struct Upgrade {
    response: Response<straumr_http_core::Handoff>,
    connection: Connection,
}

impl AcceptPolicy {
    /// Validate the HTTP request and apply this policy before building a 101.
    /// Pass the request head through unchanged, including Origin and Host.
    ///
    /// `connection` is the number that the HTTP server has for the connection, which is
    /// `req.info().connection.id` in straumr-server. The diagnostic events about the WebSocket
    /// then have the same. Pass `None` to allocate a new number, and
    /// [`ConnectionId::next`] for a number of a server of your own.
    ///
    /// # Errors
    ///
    /// Return [`RequestRefusal::response`] to the peer on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Response, h1::RequestHead};
    /// use straumr_ws::{AcceptPolicy, ConnectionId, Endpoint, Transport, Upgrade};
    ///
    /// fn route(
    ///     head: &RequestHead<'_>,
    ///     connection: Option<ConnectionId>,
    /// ) -> Result<Upgrade, Response> {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     policy.upgrade(head, connection).map_err(|refused| refused.response())
    /// }
    /// ```
    pub fn upgrade(
        &self,
        head: &RequestHead<'_>,
        connection: Option<ConnectionId>,
    ) -> Result<Upgrade, RequestRefusal> {
        let request = ServerHandshake::numbered(head, connection)?;
        let decision = self.check(&request)?;
        Ok(Upgrade {
            response: decision.response(),
            connection: decision.into_connection(),
        })
    }
}

impl Decision<'_> {
    fn response(&self) -> Response<straumr_http_core::Handoff> {
        // The HTTP writer reserves both hop-by-hop fields and supplies
        // them itself. Only the WebSocket fields belong in its header list.
        let mut response = Response::switching_protocols(fields::WEBSOCKET);
        for (name, value) in self.end_to_end() {
            response = response.header(name, value);
        }
        response
    }
}

impl RequestRefusal {
    /// An empty closing HTTP response. A 426 names the protocol and the
    /// version that would be accepted (RFC 9110 section 15.5.22).
    ///
    /// # Examples
    ///
    /// ```
    /// let response = straumr_ws::RequestRefusal::UnsupportedVersion.response();
    /// assert_eq!(response.status(), 426);
    /// assert_eq!(response.header_value("sec-websocket-version"), Some(&b"13"[..]));
    /// ```
    #[must_use]
    pub fn response(&self) -> Response {
        if fields::required(self.status()) {
            Response::upgrade_required(fields::WEBSOCKET)
                .close()
                .header(fields::VERSION_FIELD, fields::VERSION)
        } else {
            Response::new(self.status().into()).close()
        }
    }
}

struct AcceptedState(Connection);

/// The HTTP handoff did not contain a state issued by an accepted WebSocket upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongUpgradeState;

impl core::fmt::Display for WrongUpgradeState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("expected accepted WebSocket upgrade state")
    }
}

impl std::error::Error for WrongUpgradeState
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for WrongUpgradeState {}

impl Upgrade {
    /// The subprotocol authorized by the policy and written into this response.
    #[must_use]
    pub fn selected_protocol(&self) -> Option<&str> {
        let value = self.response.header_value(fields::PROTOCOL_FIELD)?;
        core::str::from_utf8(value).ok()
    }

    /// Pass these two values directly to straumr-server's `Reply::upgrade`.
    /// The opaque state can only be recovered with [`Self::recover`].
    #[must_use]
    pub fn into_state(self) -> (Response<straumr_http_core::Handoff>, impl Any + Send) {
        (self.response, AcceptedState(self.connection))
    }

    /// Send the response and use the connection once that is out. Feed any
    /// bytes read past the request head to that connection.
    ///
    /// See [`AcceptPolicy::upgrade`] for an example.
    #[must_use]
    pub fn into_parts(self) -> (Response<straumr_http_core::Handoff>, Connection) {
        (self.response, self.connection)
    }

    /// Recover the connection passed as the state of a straumr-server
    /// `Reply::upgrade` from what `serve_connection` returns. The servers of
    /// that crate need none of this: the closure of a `Reply::takeover` or
    /// `Reply::takeover_tokio` has the connection.
    ///
    /// # Errors
    ///
    /// Returns [`WrongUpgradeState`] unless the state came from [`Self::into_state`].
    pub fn recover(state: Box<dyn Any + Send>) -> Result<Connection, WrongUpgradeState> {
        state
            .downcast::<AcceptedState>()
            .map(|accepted| accepted.0)
            .map_err(|_| WrongUpgradeState)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_http_responses_agree() {
        use straumr_http_core::{
            Response,
            h1::{ServerConn, ServerEvent},
        };

        fn compare(raw: &[u8], response: &Response<impl straumr_http_core::Payload>) {
            let mut conn = ServerConn::new();
            let head =
                b"GET / HTTP/1.1\r\nHost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
            assert_eq!(conn.feed(head), head.len());
            assert!(matches!(conn.poll().unwrap(), ServerEvent::Request(_)));
            assert!(matches!(conn.poll().unwrap(), ServerEvent::RequestEnd));
            let mut encoded = Vec::new();
            conn.respond(response, &mut encoded).unwrap();

            // Connection options may occupy separate lines or a single list.
            let normalize = |head: &[u8]| {
                let mut lines = core::str::from_utf8(head).unwrap().lines();
                let status = lines.next().unwrap().to_owned();
                let mut fields = Vec::new();
                for line in lines.take_while(|line| !line.is_empty()) {
                    let (name, value) = line.split_once(": ").unwrap();
                    for token in value.split(',') {
                        fields.push((name.to_owned(), token.trim().to_owned()));
                    }
                }
                fields.sort();
                (status, fields)
            };
            assert_eq!(normalize(raw), normalize(&encoded));
        }

        let request = ServerHandshake::from_request(
            &straumr_http_core::Method::GET,
            "/",
            [
                ("Host", &b"a"[..]),
                ("Upgrade", b"websocket"),
                ("Connection", b"Upgrade"),
                ("Sec-WebSocket-Version", b"13"),
                ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
                ("Origin", b"http://a"),
                ("Sec-WebSocket-Protocol", b"a, b"),
            ],
        )
        .unwrap();
        for policy in [
            AcceptPolicy::new(),
            AcceptPolicy::new().with_protocols(&["b", "a"]).unwrap(),
        ] {
            let decision = policy.check(&request).unwrap();
            let mut raw = Vec::new();
            decision.write_response(&mut raw);
            compare(&raw, &decision.response());
            let extra = [("x-test", b"value".as_slice())];
            raw.clear();
            decision.write_response_with(&extra, &mut raw).unwrap();
            let mut out = vec![42];
            assert!(
                decision
                    .write_bounded(&extra, raw.len() - 1, &mut out)
                    .is_err()
            );
            assert_eq!(out, [42]);
            decision.write_bounded(&extra, raw.len(), &mut out).unwrap();
            assert_eq!(&out[1..], raw);
        }
        for cause in [
            RequestRefusal::AllocationFailed,
            RequestRefusal::HttpHead(straumr_http_core::HttpRule::Http2Preface),
            RequestRefusal::HttpHead(straumr_http_core::HttpRule::UnsupportedVersion),
            RequestRefusal::HttpHead(straumr_http_core::HttpRule::UnsupportedTransferEncoding),
            RequestRefusal::MissingVersion,
            RequestRefusal::RepeatedVersion,
            RequestRefusal::UnsupportedVersion,
            RequestRefusal::UnsupportedHttpVersion,
            RequestRefusal::HeadTooLarge(crate::opening::head::test_limit()),
            RequestRefusal::Policy(crate::model::PolicyRefusal::Origin),
        ] {
            let mut raw = Vec::new();
            cause.write_response(&mut raw);
            compare(&raw, &cause.response());
        }
    }
}
