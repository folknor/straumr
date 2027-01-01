//! Requests that no connection has brought.
use super::Request;
use crate::{Limits, Method, OwnedRequestHead, UsageError};

/// A request in the making, from [`Request::build`].
#[must_use]
pub struct RequestBuilder {
    method: Method,
    target: String,
    fields: Vec<(String, Vec<u8>)>,
    limits: Limits,
    info: super::ContextInfo,
}
/// The method and the names of the fields, and nothing a client could keep
/// secret.
impl std::fmt::Debug for RequestBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<_> = self.fields.iter().map(|(name, _)| name).collect();
        f.debug_struct("RequestBuilder")
            .field("method", &self.method)
            .field("fields", &names)
            .finish_non_exhaustive()
    }
}
impl Request {
    /// Make a request for [`App::call`](super::App::call) or
    /// [`App::call_blocking`](super::App::call_blocking) without a connection,
    /// in a tool or a test, or to ask another app. [`RequestBuilder::body`]
    /// completes it, and refuses what a server refuses to read.
    ///
    /// The target is what follows the method in a request line: a path that is
    /// percent-encoded where it has to be, and a query. HTTP/1.1 requires a
    /// `host` field, and nobody makes one up.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::POST, "/greet/:name", BodyLimit(64), straumr_server::web::Handler::blocking(|req| {
    ///     let name = req.param("name").and_then(|name| name.decode()).unwrap_or_default();
    ///     let greeting = req.body().blocking().collect(BodyLimit(64))?;
    ///     std::io::Result::Ok(straumr_server::Response::text(
    ///         straumr_server::FinalStatus::OK,
    ///         &format!("{} {name}", String::from_utf8_lossy(&greeting)),
    ///     ))
    /// }));
    /// let request = Request::build(Method::POST, "/greet/you%20all")
    ///     .header("host", "localhost")
    ///     .body("hello")?;
    /// let reply = app.call_blocking(request);
    /// assert_eq!(reply.response().status(), 200);
    /// let mut answer = Vec::new();
    /// reply.write_to(&mut answer)?;
    /// assert_eq!(answer, b"hello you all");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn build(method: Method, target: &str) -> RequestBuilder {
        RequestBuilder {
            method,
            target: target.into(),
            fields: Vec::new(),
            info: super::ContextInfo::default(),
            limits: crate::ExchangeConfig::streaming().limits,
        }
    }
}
impl RequestBuilder {
    /// Assign a connection context to this in-process request.
    pub fn info(mut self, info: super::ContextInfo) -> Self {
        self.info = info;
        self
    }

    /// Add a field after those there are, also one of the same name. All that
    /// describe the connection can be given, such as `upgrade`, but for
    /// `content-length` and `transfer-encoding`, which are up to
    /// [`body`](Self::body). A value with whitespace around it is refused there: on
    /// a connection that is no part of it.
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.fields.push((name.into(), value.as_ref().into()));
        self
    }
    /// The limits a server for this request would have. By default they are
    /// those of [`crate::ExchangeConfig::streaming`], which leave the length of a body to the
    /// route.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    /// Complete the request with all of its body, an empty one if it has none.
    /// The head declares the length, as a client would: that of an empty body
    /// only for a POST, a PUT or a PATCH.
    ///
    /// The head is written out and read by the parser that the servers use. So
    /// it is refused if a server would not take it from a connection, and no
    /// name, value or target can add anything to it.
    ///
    /// # Errors
    ///
    /// [`straumr_http_core::FieldRule::ReservedHeader`] for a `content-length` or a
    /// `transfer-encoding`, and otherwise [`UsageError::InvalidRequest`] with
    /// the parser's reason.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Result<Request, UsageError> {
        use straumr_http_core::fields::ReservedHeader;
        if let Some(index) = self
            .fields
            .iter()
            .position(|(name, _)| ReservedHeader::for_name(name) == Some(ReservedHeader::Framing))
        {
            return Err(straumr_http_core::FieldRule::ReservedHeader
                .at(straumr_http_core::FieldSection::Request.field(index)));
        }
        let body = body.into();
        if let Some(n) = straumr_http_core::OutgoingBody::Full(body.len() as u64)
            .request_length(&self.method)
            .map_err(UsageError::InvalidRequest)?
        {
            self = self.header("content-length", n.to_string());
        }
        let fields = self.fields.iter().map(|(name, value)| (&**name, &**value));
        OwnedRequestHead::build(&self.method, &self.target, fields, &self.limits)
            .map_err(UsageError::InvalidRequest)
            .and_then(|head| Request::with_info(head, body, self.info))
    }
}
