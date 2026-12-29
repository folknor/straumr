//! WebSocket handoff for HTTP servers using straumr-http-core.

use crate::fields;
use std::{any::Any, io};

use straumr_http_core::{RequestHead, Response};

use crate::{AcceptPolicy, Connection, Decision, RequestRefusal, Role, ServerHandshake};

/// An accepted WebSocket upgrade and the connection configured by the
/// policy that authorized it. Constructed by [`AcceptPolicy::upgrade`].
#[derive(Debug)]
pub struct Upgrade {
    response: Response,
    connection: Connection,
}

impl AcceptPolicy {
    /// Validate the HTTP request and apply this policy before building a 101.
    /// Pass the request head through unchanged, including Origin and Host.
    ///
    /// `connection` is the number that the HTTP server has for the connection, which is
    /// `req.info.id` in straumr-server. The diagnostic events about the WebSocket then have the
    /// same. Zero is for a server that has none, and gets a new one.
    ///
    /// # Errors
    ///
    /// Return [`RequestRefusal::response`] to the peer on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{RequestHead, Response};
    /// use straumr_ws::{AcceptPolicy, Connection, Endpoint, Transport};
    ///
    /// fn route(head: &RequestHead<'_>, connection: u64) -> (Response, Option<Connection>) {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     match policy.upgrade(head, connection) {
    ///         Ok(upgrade) => {
    ///             let (response, connection) = upgrade.into_parts();
    ///             (response, Some(connection))
    ///         }
    ///         Err(refused) => (refused.response(), None),
    ///     }
    /// }
    /// ```
    pub fn upgrade(
        &self,
        head: &RequestHead<'_>,
        connection: u64,
    ) -> Result<Upgrade, RequestRefusal> {
        let request = ServerHandshake::numbered(head, connection)?;
        let decision = self.check(&request)?;
        Ok(Upgrade {
            response: decision.response(),
            connection: self.connection(&request),
        })
    }
}

impl Decision<'_> {
    fn response(&self) -> Response {
        // The HTTP writer reserves both hop-by-hop fields and supplies
        // them itself. Only the WebSocket fields belong in its header list.
        let mut response = Response::switching_protocols(fields::WEBSOCKET);
        for (name, value) in self.response_fields() {
            if !matches!(name, fields::UPGRADE | fields::CONNECTION) {
                response = response.header(name, value);
            }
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
        if *self == Self::UnsupportedVersion {
            let mut response = Response::upgrade_required(fields::WEBSOCKET).close();
            for (name, value) in self.response_fields() {
                if !matches!(name, fields::UPGRADE | fields::CONNECTION) {
                    response = response.header(name, value);
                }
            }
            response
        } else {
            Response::new(self.status().into()).close()
        }
    }
}

impl Upgrade {
    /// Send the response and use the connection once that is out. Feed any
    /// bytes read past the request head to that connection.
    ///
    /// See [`AcceptPolicy::upgrade`] for an example.
    #[must_use]
    pub fn into_parts(self) -> (Response, Connection) {
        (self.response, self.connection)
    }

    /// Recover the connection passed as the state of a straumr-server
    /// `Reply::upgrade` from what `serve_connection` returns. The servers of
    /// that crate need none of this: the closure of a `Reply::takeover` or
    /// `Reply::takeover_tokio` has the connection.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if the state is not a server
    /// WebSocket connection.
    pub fn recover(state: Box<dyn Any + Send>) -> io::Result<Connection> {
        match state.downcast::<Connection>() {
            Ok(connection) if connection.role() == Role::Server => Ok(*connection),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected WebSocket server connection",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_http_responses_agree() {
        use straumr_http_core::{Response, ServerConn, ServerEvent};

        fn compare(raw: &[u8], response: &Response) {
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
            &crate::Method::GET,
            "/",
            [
                ("Host", &b"a"[..]),
                ("Upgrade", b"websocket"),
                ("Connection", b"Upgrade"),
                ("Sec-WebSocket-Version", b"13"),
                ("Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
                ("Origin", b"http://a"),
            ],
        )
        .unwrap();
        let decision = AcceptPolicy::new().check(&request).unwrap();
        let mut raw = Vec::new();
        decision.write_response(&mut raw);
        compare(&raw, &decision.response());

        raw.clear();
        RequestRefusal::UnsupportedVersion.write_response(&mut raw);
        compare(&raw, &RequestRefusal::UnsupportedVersion.response());
    }
}
