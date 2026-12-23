//! WebSocket handoff for HTTP servers using straumr-http-core.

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
    /// fn route(head: &RequestHead<'_>) -> (Response, Option<Connection>) {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     match policy.upgrade(head) {
    ///         Ok(upgrade) => {
    ///             let (response, connection) = upgrade.into_parts();
    ///             (response, Some(connection))
    ///         }
    ///         Err(refused) => (refused.response(), None),
    ///     }
    /// }
    /// ```
    pub fn upgrade(&self, head: &RequestHead<'_>) -> Result<Upgrade, RequestRefusal> {
        let request = ServerHandshake::from_http(head)?;
        let decision = self.check(&request)?;
        Ok(Upgrade {
            response: decision.response(),
            connection: self.connection(),
        })
    }
}

impl Decision<'_> {
    fn response(&self) -> Response {
        // The HTTP writer reserves both hop-by-hop fields and supplies
        // them itself. Only the WebSocket fields belong in its header list.
        let mut response = Response::switching_protocols("websocket");
        for (name, value) in self.response_fields() {
            if !matches!(name, "upgrade" | "connection") {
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
            Response::upgrade_required("websocket")
                .close()
                .header("sec-websocket-version", "13")
        } else {
            Response::new(self.status().into()).close()
        }
    }
}

impl Upgrade {
    /// Send the response and pass the connection as the server's upgrade
    /// state. Feed any bytes read past the request head to that connection.
    ///
    /// See [`AcceptPolicy::upgrade`] for an example.
    #[must_use]
    pub fn into_parts(self) -> (Response, Connection) {
        (self.response, self.connection)
    }

    /// Recover the connection passed as the state of a straumr-server
    /// `Reply::upgrade` in the listener's callback.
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
