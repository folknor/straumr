//! Synthetic requests and the context shared by both connection drivers.
#[cfg(any(feature = "json", feature = "form"))]
use super::decode::{self, Declaration, Decoder};
use super::{Body, Config, NoValue, Params, Peer, RawPath, Threads, Values, Whose};
use crate::{BodyFraming, OwnedRequestHead, exchange::UploadState};
use std::sync::{Arc, atomic::AtomicUsize};

pub(super) enum Mode {
    Sequential,
    Duplex(Arc<AtomicUsize>),
}

pub(super) struct Connection<'a> {
    pub info: &'a ContextInfo,
    pub threads: &'a Threads,
    pub cfg: &'a Config,
}

impl Connection<'_> {
    pub fn start(
        &self,
        framing: BodyFraming,
        mode: Mode,
        owner: &Whose,
    ) -> (Arc<UploadState>, Whose) {
        let clock = self.cfg.transport.clocks.clock();
        let total = self.cfg.budget(self.cfg.upload_total);
        let (state, busy) = match mode {
            Mode::Sequential => (UploadState::wire(framing, total, clock), None),
            Mode::Duplex(busy) => (UploadState::duplex(framing, total, clock), Some(busy)),
        };
        let state = Arc::new(state);
        let whose = Whose {
            busy,
            exchange: Some(Arc::clone(&state)),
            events: owner.events.clone(),
            ..self.info.whose()
        };
        (state, whose)
    }
    pub fn prepare(
        &self,
        head: OwnedRequestHead,
        whose: &Whose,
        scheme: Option<straumr_http_core::Scheme>,
        blocking: bool,
    ) -> Pending {
        Pending {
            head,
            info: self.info.clone(),
            threads: self.threads.clone(),
            route_unknown_expectations: self.cfg.exchange.route_unknown_expectations,
            driver: Driver {
                scheme,
                blocking,
                stream: whose.stream,
                events: whose.events.clone(),
                busy: whose.busy.clone(),
                exchange: whose.exchange.clone(),
            },
        }
    }
}

/// The driver supplies the feed only after borrowing or splitting its transport.
pub(crate) struct Pending {
    pub head: OwnedRequestHead,
    pub threads: Threads,
    info: ContextInfo,
    route_unknown_expectations: bool,
    driver: Driver,
}
impl Pending {
    pub fn attach(self, body: Body) -> Request {
        Request {
            body: body.described(&self.head.view()),
            head: self.head,
            info: self.info,
            threads: Some(self.threads),
            route_unknown_expectations: self.route_unknown_expectations,
            driver: self.driver,
            values: Values::new(),
            params: Params::default(),
        }
    }
}

#[derive(Clone, Default)]
pub struct ContextInfo {
    /// What handler deadlines and [`wait_stop`](Self::wait_stop) go by. A serving
    /// driver replaces it with `Config::transport.clocks` before dispatch, so there set
    /// the clocks of the transport. In a request made in the process, which no driver
    /// touches, what is set here counts.
    // Public for that request, and since a private field would keep callers from
    // `ContextInfo { tls, ..ContextInfo::default() }`, which a driver of a stream of
    // one's own begins with.
    pub clocks: crate::Clocks,
    pub peer: Peer,
    /// The servers of this crate give each connection a number that no other has in this
    /// process, so it is clear also in the log of an [`App`](super::App) that several of them serve. For a
    /// stream of your own take one from [`next_connection_id`](crate::next_connection_id).
    /// Zero is none.
    pub id: u64,
    /// Which listener the connection came in on, so that each can have its
    /// own trust, such as which forwarding header to believe. Both servers count
    /// theirs from their field `listener`, which is zero unless you set it. Do so
    /// where servers share an [`App`](super::App) that has to tell their listeners apart.
    pub listener: usize,
    /// The stop of the server. Every one of them sets it, and async code awaits
    /// [`stopped`](crate::StopToken::stopped) on each. For a connection that you drive yourself
    /// give it the token of a [`StopSource`](crate::StopSource) of yours, which then ends the
    /// connection as well. The default is that nothing stops it.
    pub stop: crate::StopToken,
    /// Set by the TLS listeners. With `tls::Acceptor::accept`, copy it from
    /// the stream, and with `accept_async` or `accept_http2` from beside it. After
    /// `accept_http2` the driver sees there whether the client has chosen HTTP/2.
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<crate::tls::Info>>,
}
impl ContextInfo {
    /// The [`id`](Self::id) as the other crates of the family take it, such as
    /// `AcceptPolicy::upgrade` of straumr-ws, whose events then name the same connection.
    /// `None` if there is none, as in a request made in the process.
    pub fn connection_id(&self) -> Option<crate::ConnectionId> {
        crate::ConnectionId::inherited(self.id)
    }
    pub(super) fn whose(&self) -> Whose {
        Whose {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            ..Whose::default()
        }
    }
    /// Have synchronous code sleep for `timeout`, or less when the server stops. Whether it
    /// does. This is [`StopToken::wait`](crate::StopToken::wait) by the [`clocks`](Self::clocks)
    /// here.
    pub fn wait_stop(&self, timeout: impl Into<straumr_time::Timeout>) -> bool {
        self.stop.wait(timeout, &self.clocks)
    }
}
pub struct Request {
    head: OwnedRequestHead,
    body: Body,
    info: ContextInfo,
    pub params: Params,
    /// What the layers so far have attached for those after them and for the handler,
    /// see [`value`](Self::value). A layer that makes another request moves them over.
    pub values: Values,
    pub(super) route_unknown_expectations: bool,
    /// Where offloaded work runs: the serving driver's, or one set by the
    /// caller. None means those of the chain of layers it is given to, or the
    /// process-wide default.
    pub(super) threads: Option<Threads>,
    driver: Driver,
}

/// What the driver supplies beyond the public connection context. Keeping
/// this on the request preserves it when a layer calls another app.
#[derive(Default)]
struct Driver {
    scheme: Option<straumr_http_core::Scheme>,
    blocking: bool,
    stream: Option<u32>,
    events: crate::events::WeakSink,
    busy: Option<Arc<std::sync::atomic::AtomicUsize>>,
    exchange: Option<Arc<crate::exchange::UploadState>>,
}
pub(super) fn uncoded_token() -> &'static str {
    straumr_http_core::ContentCoding::Identity.token()
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("head", &self.head)
            .field("connection_id", &self.info.id)
            .field("listener", &self.info.listener)
            .finish_non_exhaustive()
    }
}
impl Request {
    /// Construct an in-process request and reconcile framing with the supplied bytes.
    pub fn new(head: OwnedRequestHead, data: Vec<u8>) -> Result<Self, crate::UsageError> {
        Self::with_info(head, data, ContextInfo::default())
    }
    /// The current head. Changes to content go through [Self::replace_content].
    pub fn head(&self) -> crate::RequestHead<'_> {
        self.head.view()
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
        limits: &Arc<super::CollectionLimits>,
    ) -> bool {
        self.body.set_collection(limits);
        self.body.enter(limit).is_ok()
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
        self.body.receive(mode).await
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
        Ok(())
    }
    /// Route the same upload under a different head. The body keeps its
    /// declaration, read position and all limits it has met.
    pub fn replace_head(&mut self, mut head: OwnedRequestHead) -> Result<(), crate::UsageError> {
        let old = self.head.view();
        let mut changes = Vec::new();
        for name in [
            "content-encoding",
            "content-type",
            "transfer-encoding",
            "content-length",
        ] {
            changes.push((name, None));
            changes.extend(old.header_all(name).map(|v| (name, Some(v))));
        }
        head.set_headers(&changes)?;
        self.head = head;
        Ok(())
    }
    /// Keep the constraint through nested calls, even on another thread.
    pub(super) fn blocking(&self) -> bool {
        self.driver.blocking
    }

    pub(super) fn restrict_to_blocking(&mut self) {
        self.driver.blocking = true;
    }

    /// The connection context assigned at construction, including for nested calls.
    pub fn info(&self) -> &ContextInfo {
        &self.info
    }

    /// HTTP/2 stream number for this request, absent for HTTP/1 and synthetic requests.
    pub fn stream_id(&self) -> Option<u32> {
        self.driver.stream
    }

    /// The `:scheme` of an HTTP/2 request, as the client has it. Absent for ordinary
    /// CONNECT, HTTP/1 and in-process requests. Replacing the projected head does not change it.
    ///
    /// Nothing compares it with the connection. A proxy that ends TLS and goes on in clear text
    /// says `https` without TLS here, and one that adds TLS says `http` with it. So it is no
    /// evidence of how the client is connected: the `tls` of [`ContextInfo`] is, for this connection.
    /// A server that no proxy stands before can refuse a request where the two differ.
    pub fn http2_scheme(&self) -> Option<straumr_http_core::Scheme> {
        self.driver.scheme
    }

    /// Construct an in-process request with an explicit connection context.
    pub fn with_info(
        mut head: OwnedRequestHead,
        data: Vec<u8>,
        info: ContextInfo,
    ) -> Result<Self, crate::UsageError> {
        let len = data.len() as u64;
        if head.view().content_length().unwrap_or(0) != len
            || head.view().header("transfer-encoding").is_some()
        {
            head.set_headers(&[
                ("transfer-encoding", None),
                ("content-length", Some(len.to_string().as_bytes())),
            ])?;
        }
        Ok(Self {
            body: Body::from(data).described(&head.view()),
            head,
            info,
            params: Params::default(),
            values: Values::new(),
            route_unknown_expectations: false,
            threads: None,
            driver: Driver::default(),
        })
    }
    /// What goes wrong with a request that no driver has made reaches the diagnostics
    /// alone. That it was refused is for its caller to see, in the reply.
    pub(super) fn whose(&self) -> Whose {
        Whose {
            stream: self.driver.stream,
            events: self.driver.events.clone(),
            busy: self.driver.busy.clone(),
            exchange: self.driver.exchange.clone(),
            ..self.info.whose()
        }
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
    /// app.route(Method::PUT, "/sums/:name", BodyLimit(1 << 16), |mut req| async move {
    ///     let numbers: Vec<u32> = req.json(BodyLimit(1 << 16)).await?;
    ///     let _name = req.param("name");
    ///     let small = numbers.len() < 100;
    ///     Ok::<_, BodyError>(if small { FinalStatus::NO_CONTENT } else { FinalStatus::CONFLICT })
    /// });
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
        decode::Json
            .read(self, super::body::Cap::Bytes(cap), Declaration::Declared)
            .await
    }
    /// [`json`](Self::json) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.blocking(self, super::body::Cap::Bytes(cap), Declaration::Declared)
    }
    /// [`json`](Self::json) whatever the request says of its type, for senders that are known
    /// to leave it out or to call it `text/plain`. A page can have a browser send such
    /// a request to another origin without a preflight.
    #[cfg(feature = "json")]
    pub async fn json_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json
            .read(self, super::body::Cap::Bytes(cap), Declaration::Any)
            .await
    }
    /// [`json_any_type`](Self::json_any_type) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Json.blocking(self, super::body::Cap::Bytes(cap), Declaration::Any)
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
        decode::Form
            .read(self, super::body::Cap::Bytes(cap), Declaration::Declared)
            .await
    }
    /// [`form`](Self::form) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.blocking(self, super::body::Cap::Bytes(cap), Declaration::Declared)
    }
    /// [`form`](Self::form) whatever the request says of its type.
    #[cfg(feature = "form")]
    pub async fn form_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form
            .read(self, super::body::Cap::Bytes(cap), Declaration::Any)
            .await
    }
    /// [`form_any_type`](Self::form_any_type) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        decode::Form.blocking(self, super::body::Cap::Bytes(cap), Declaration::Any)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_drivers_attach_the_exchange_even_without_content() {
        let info = ContextInfo {
            id: 19,
            listener: 3,
            ..Default::default()
        };
        let connection = Connection {
            info: &info,
            threads: &Threads::shared(),
            cfg: &Config::default(),
        };
        for stream in [None, Some(1), Some(3)] {
            let mode = stream.map_or(Mode::Sequential, |_| Mode::Duplex(Arc::default()));
            let (state, mut whose) = connection.start(BodyFraming::None, mode, &Whose::default());
            whose.stream = stream;
            let head = Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap()
                .head;
            let req = connection
                .prepare(head, &whose, None, false)
                .attach(Body::empty(Arc::clone(&state)));
            assert_eq!((req.info().id, req.info().listener), (19, 3));
            assert_eq!(req.stream_id(), stream);
            assert_eq!(req.whose().stream, stream);
            assert!(Arc::ptr_eq(&req.body.state, &state));
            assert!(Arc::ptr_eq(&req.whose().exchange.unwrap(), &state));
            assert!(req.body.is_empty());
            assert!(
                futures_lite::future::block_on(req.body.collect(crate::BodyLimit(0)))
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
