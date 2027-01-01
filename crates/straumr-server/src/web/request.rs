//! Requests made by the driver or constructed by the application.
#[cfg(any(feature = "json", feature = "form"))]
use super::decode::{self, Declaration, Decoder};
use super::{
    Body, CollectionLimits, ContextInfo, NoValue, Params, RawPath, Threads, Values, Whose,
};
use crate::OwnedRequestHead;
use crate::streaming::request::{Delivery, DispatchContext};
use std::sync::Arc;

impl Request {
    pub(crate) fn delivered(Delivery { pending, body }: Delivery) -> Self {
        Self {
            body,
            collection: None,
            head: pending.head,
            info: pending.info,
            threads: Some(pending.threads),
            unknown_expectations: pending.unknown_expectations,
            context: pending.context,
            values: Values::new(),
            params: Params::default(),
        }
    }
}

pub struct Request {
    head: OwnedRequestHead,
    body: Body,
    /// The tightest that the content has met on its way through nested apps.
    collection: Option<Arc<CollectionLimits>>,
    info: ContextInfo,
    pub params: Params,
    /// What the layers so far have attached for those after them and for the handler,
    /// see [`value`](Self::value). A layer that makes another request moves them over.
    pub values: Values,
    pub(super) unknown_expectations: crate::UnknownExpectations,
    /// Where offloaded work runs: the serving driver's, or one set by the
    /// caller. None means those of the chain of layers it is given to, or the
    /// process-wide default.
    pub(super) threads: Option<Threads>,
    context: DispatchContext,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("head", &self.head)
            .field("connection_id", &self.info.connection.id)
            .field("listener", &self.info.connection.listener)
            .finish_non_exhaustive()
    }
}
impl Request {
    /// Construct an in-process request and reconcile framing with the supplied bytes.
    pub fn new(head: OwnedRequestHead, data: Vec<u8>) -> Result<Self, crate::UsageError> {
        Self::with_info(head, data, ContextInfo::default())
    }
    /// The current head. Changes to content go through [Self::replace_content].
    pub fn head(&self) -> crate::RequestMessage<'_> {
        self.head.view()
    }
    /// Take the head, dropping the remaining body and connection context.
    pub fn into_head(self) -> OwnedRequestHead {
        self.head
    }

    /// HTTP/1 wire metadata when this head came from a textual request.
    pub fn http1(&self) -> Option<crate::RequestHead<'_>> {
        self.head.http1()
    }
    /// The content and its declaration.
    pub fn content(&self) -> &Body {
        &self.body
    }
    /// Give the content to a reader or another owner.
    pub fn body(self) -> Body {
        self.body
    }
    /// Take the content, leaving further reads unavailable.
    pub fn take_body(&mut self) -> Body {
        self.body.take()
    }
    /// Read without detaching the content or replacing its declaration.
    pub fn reader(&mut self) -> &mut (dyn futures_lite::AsyncRead + Send + Unpin) {
        &mut self.body
    }
    pub fn watch(&mut self, watcher: impl super::BodyWatch) {
        self.body.watch(watcher);
    }
    pub(super) fn set_path(&mut self, path: &str) -> Result<(), crate::UsageError> {
        self.head.set_path(path)
    }
    pub(super) fn admit(
        &mut self,
        limit: crate::BodyLimit,
        limits: &Arc<CollectionLimits>,
    ) -> Result<(), crate::streaming::reply::Rejected> {
        match &mut self.collection {
            None => self.collection = Some(Arc::clone(limits)),
            Some(previous) if Arc::ptr_eq(previous, limits) => {}
            Some(previous) => Arc::make_mut(previous).tighten(limits),
        }
        self.body.admit(limit)
    }
    pub(super) fn collection(&self) -> CollectionLimits {
        self.collection.as_deref().copied().unwrap_or_default()
    }
    pub(super) fn refuse_upload(&mut self) {
        self.body.refuse();
    }
    pub(super) fn park_upload(&mut self, parked: bool) {
        self.body.park(parked);
    }
    pub(super) async fn receive(
        &mut self,
        mode: super::body::ReadMode,
    ) -> Result<Vec<u8>, crate::BodyError> {
        let cap = self.collection().bytes;
        self.body.receive(mode, cap).await
    }
    pub(super) fn restore_collected(&mut self, data: Vec<u8>) {
        self.body = Body::from(data).described(&self.head.view());
    }
    /// Install decoded bytes and any remaining Content-Encoding list atomically.
    /// The media type stays the same. A rejected header leaves the old content intact.
    pub fn replace_content(
        &mut self,
        data: Vec<u8>,
        codings: Option<&str>,
    ) -> Result<(), crate::UsageError> {
        self.head.set_headers(&[
            ("content-encoding", codings.map(str::as_bytes)),
            ("transfer-encoding", None),
            ("content-length", Some(data.len().to_string().as_bytes())),
        ])?;
        self.body = Body::from(data).described(&self.head.view());
        self.collection = None;
        Ok(())
    }
    /// Route the same upload under a different head. The body keeps its
    /// declaration, read position and all limits it has met.
    pub fn replace_head(&mut self, mut head: OwnedRequestHead) -> Result<(), crate::UsageError> {
        head.copy_body_from(&self.head.view())?;
        self.head = head;
        Ok(())
    }
    /// Keep the constraint through nested calls, even on another thread.
    pub(super) fn blocking(&self) -> bool {
        self.context.blocking
    }

    pub(super) fn restrict_to_blocking(&mut self) {
        self.context.blocking = true;
    }

    /// The connection context assigned at construction, including for nested calls.
    pub fn info(&self) -> &ContextInfo {
        &self.info
    }

    /// HTTP/2 stream number for this request, absent for HTTP/1 and synthetic requests.
    pub fn stream_id(&self) -> Option<crate::StreamId> {
        self.context.stream
    }

    /// The `:scheme` of an HTTP/2 request, as the client has it. Absent for ordinary
    /// CONNECT, HTTP/1 and in-process requests. Replacing the message head does not change it.
    ///
    /// Nothing compares it with the connection. A proxy that ends TLS and goes on in clear text
    /// says `https` without TLS here, and one that adds TLS says `http` with it. So it is no
    /// evidence of how the client is connected: the `tls` of [`ContextInfo`] is, for this connection.
    /// A server that no proxy stands before can refuse a request where the two differ.
    pub fn http2_scheme(&self) -> Option<straumr_http_core::Scheme> {
        self.context.scheme
    }

    /// Construct an in-process request with an explicit connection context.
    pub fn with_info(
        mut head: OwnedRequestHead,
        data: Vec<u8>,
        info: ContextInfo,
    ) -> Result<Self, crate::UsageError> {
        let len = data.len() as u64;
        if head.view().content_length().unwrap_or(0) != len
            || head.view().body_size() == straumr_http_core::BodySize::Unmeasured
        {
            head.set_headers(&[
                ("transfer-encoding", None),
                ("content-length", Some(len.to_string().as_bytes())),
            ])?;
        }
        Ok(Self {
            body: Body::from(data).described(&head.view()),
            collection: None,
            head,
            info,
            params: Params::default(),
            values: Values::new(),
            unknown_expectations: crate::UnknownExpectations::Refuse,
            threads: None,
            context: DispatchContext::default(),
        })
    }
    /// What goes wrong with a request that no driver has made reaches the diagnostics
    /// alone. That it was refused is for its caller to see, in the reply.
    pub(crate) fn whose(&self) -> Whose {
        self.context.whose(&self.info)
    }
    /// Run this request's offloaded synchronous work, and its reply's
    /// synchronous body, on `threads` instead of [`Threads::shared`]. It is for a request made
    /// in the process, and for a layer, from which on it counts: whatever drives a connection
    /// sets its own before that, such as [`Resources::threads`](super::Resources::threads).
    pub fn set_threads(&mut self, threads: Threads) {
        self.threads = Some(threads);
    }

    pub fn param(&self, key: &str) -> Option<RawPath<'_>> {
        self.params.get(key)
    }
    /// The value of this type that a layer has attached to
    /// [`values`](Self::values). With `?` a missing one becomes a 500.
    pub fn value<T: std::any::Any + Send>(&self) -> Result<&T, NoValue> {
        self.values.get()
    }
    /// Read the query as a `T`. The error does not say what the parser said,
    /// which may quote the client. To see it, parse the query of
    /// [`head`](Self::head).
    #[cfg(feature = "form")]
    pub fn query<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::ContentError> {
        super::query(&self.head)
    }
    /// Read the body as JSON, up to the limit of the route and this cap.
    ///
    /// The request has to declare it as `application/json`, or as another type of
    /// `application` that ends in `+json`, with any parameters. Otherwise this is a
    /// [`BodyError::UnsupportedType`](crate::BodyError::UnsupportedType), a 415, and the
    /// body stays as it was. These types are none of those that a page can have a browser
    /// send to another origin without a preflight, as `text/plain` and the types of forms
    /// are. For senders that get the type wrong there is
    /// [`json_any_type`](Self::json_any_type). Content in a coding, such as gzip, is a
    /// [`BodyError::UnsupportedCoding`](crate::BodyError::UnsupportedCoding), and the body stays
    /// as it was as well. This includes empty bodies, even on a route with
    /// [`Route::any_content_coding`](super::Route::any_content_coding).
    ///
    /// Content that is no JSON, or none for a `T`, is a
    /// [`BodyError::Content`](crate::BodyError::Content), which says [which of the
    /// two](crate::ContentError::is_malformed). This takes the body, also if it
    /// fails or is cancelled, and [`body`](Self::body) then says that it is
    /// [`Unavailable`](crate::BodyError::Unavailable). The rest of the request stays. So
    /// a layer can pass on what it has read in [`values`](Self::values), and only its own
    /// cap has bounded that. What the parser said may quote the client. To see it, parse what
    /// [`Body::collect`] gives.
    ///
    /// ```
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::PUT, "/sums/:name", BodyLimit(1 << 16), straumr_server::web::Handler::future(|mut req| async move {
    ///     let numbers: Vec<u32> = req.json(BodyLimit(1 << 16)).await?;
    ///     let _name = req.param("name");
    ///     let small = numbers.len() < 100;
    ///     Ok::<_, BodyError>(if small { FinalStatus::NO_CONTENT } else { FinalStatus::CONFLICT })
    /// }));
    /// let put = |kind| {
    ///     let request = Request::build(Method::PUT, "/sums/a").header("host", "localhost");
    ///     app.call_blocking(request.header("content-type", kind).body("[1, 2]").unwrap())
    /// };
    /// assert_eq!(put("application/json").response().status(), 204);
    /// assert_eq!(put("text/plain").response().status(), 415);
    /// ```
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.read(self, cap, Declaration::Declared).await
    }
    /// [`json`](Self::json) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.blocking(self, cap, Declaration::Declared)
    }
    /// [`json`](Self::json) whatever the request says of its type, for senders that are known
    /// to leave it out or to call it `text/plain`. A page can have a browser send such
    /// a request to another origin without a preflight.
    #[cfg(feature = "json")]
    pub async fn json_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.read(self, cap, Declaration::Any).await
    }
    /// [`json_any_type`](Self::json_any_type) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.blocking(self, cap, Declaration::Any)
    }
    /// Read the body as a form in the encoding of a query, up to the limit of the route
    /// and this cap.
    ///
    /// The request has to declare it as `application/x-www-form-urlencoded`, with any
    /// parameters. Otherwise this is a
    /// [`BodyError::UnsupportedType`](crate::BodyError::UnsupportedType), a 415, and the
    /// body stays as it was. The type says nothing of where the form comes from: it is one
    /// of those that a page can have a browser send to another origin without a preflight.
    /// For senders that get the type wrong there is [`form_any_type`](Self::form_any_type).
    /// Content in a coding, such as gzip, is a
    /// [`BodyError::UnsupportedCoding`](crate::BodyError::UnsupportedCoding), and the body
    /// stays as it was as well, also if it is empty.
    ///
    /// A form that is none for a `T` is a
    /// [`BodyError::Content`](crate::BodyError::Content). This takes the body, also if it
    /// fails or is cancelled, and [`body`](Self::body) then says that it is
    /// [`Unavailable`](crate::BodyError::Unavailable). The rest of the request stays.
    #[cfg(feature = "form")]
    pub async fn form<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.read(self, cap, Declaration::Declared).await
    }
    /// [`form`](Self::form) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.blocking(self, cap, Declaration::Declared)
    }
    /// [`form`](Self::form) whatever the request says of its type.
    #[cfg(feature = "form")]
    pub async fn form_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.read(self, cap, Declaration::Any).await
    }
    /// [`form_any_type`](Self::form_any_type) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.blocking(self, cap, Declaration::Any)
    }
}

#[cfg(feature = "extract")]
impl Request {
    /// What an argument of a handler is made from, also for a layer that wants one:
    /// `Tenant::from_request_parts(&mut req.parts(), &state).await`.
    pub fn parts(&mut self) -> super::extract::Parts<'_> {
        super::extract::Parts {
            head: &self.head,
            info: &self.info,
            params: &self.params,
            values: &mut self.values,
        }
    }
}
