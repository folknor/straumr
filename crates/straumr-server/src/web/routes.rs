//! Sets of routes, and the layers of a set and of a single route.
use super::{CollectionLimits, Next, Reply, Request, SyncNext, Task, sync};
use crate::{
    BodyLimit, Method,
    router::{MountError, RouteError, Router},
};
use std::sync::Arc;

pub(super) type Call =
    Arc<dyn Fn(Request, sync::Leave, &sync::Offload) -> Task<Reply> + Send + Sync>;
pub(super) type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;

/// Layers in the order they run. Requests share the list.
#[derive(Clone, Default)]
pub(super) struct Layers(Arc<Vec<Layer>>);
impl Layers {
    pub fn push(&mut self, layer: Layer) {
        Arc::make_mut(&mut self.0).push(layer);
    }
    fn add<F>(&mut self, layer: impl Fn(Request, Next) -> F + Send + Sync + 'static)
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.push(Arc::new(move |req, next| {
            let layer = layer(req, next);
            Box::pin(async move { layer.await.into() })
        }));
    }
    /// Run these after the `outer` ones.
    fn put_behind(&mut self, outer: &Self) {
        if self.0.is_empty() {
            self.clone_from(outer);
        } else if !outer.0.is_empty() {
            self.0 = Arc::new(outer.0.iter().chain(&*self.0).cloned().collect());
        }
    }
}

impl Layers {
    pub(super) fn get(&self, index: usize) -> Option<Layer> {
        self.0.get(index).cloned()
    }
}

#[derive(Clone, Copy)]
pub(super) enum CodingPolicy {
    Identity,
    Any,
}

/// A route that was just registered, to give it layers of its own. They run
/// after those of the app and of every set that the route is in, the first
/// registered first. The same path with another method is another route.
///
/// ```
/// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Reply, Request, SyncNext, headers}};
///
/// fn key(key: &'static str) -> impl Fn(Request, SyncNext) -> Reply {
///     move |req, next| {
///         if let Err(reply) = headers::require_bearer(&req.head(), key.as_bytes()) {
///             return reply;
///         }
///         next.run(req)
///     }
/// }
/// let mut app = App::default();
/// app.routes.add(Method::GET, "/news", BodyLimit(0), straumr_server::web::Handler::blocking(|_| Response::new(FinalStatus::OK)))
///     .sync_layer(key("read"));
/// app.routes.add(Method::POST, "/news", BodyLimit(1024), straumr_server::web::Handler::blocking(|_| Response::new(FinalStatus::OK)))
///     .sync_layer(key("admin"));
/// ```
#[derive(Clone)]
pub struct Route {
    pub(super) limit: BodyLimit,
    pub(super) collection: Arc<CollectionLimits>,
    pub(super) layers: Layers,
    pub(super) handler: Call,
    pub(super) coding: CodingPolicy,
}
impl Route {
    pub(super) fn new(limit: BodyLimit, handler: Call) -> Self {
        Self {
            limit,
            layers: Layers::default(),
            collection: Arc::default(),
            handler,
            coding: CodingPolicy::Identity,
        }
    }
    /// Set the limits for collected routes and typed extractors.
    pub fn collection_limits(&mut self, limits: CollectionLimits) -> &mut Self {
        self.collection = Arc::new(limits);
        self
    }
    /// Let the handler have content in any coding, such as gzip, for one that stores the
    /// bytes or passes them on as they are, or decodes them itself. The `content-encoding`
    /// of the head says what they are.
    ///
    /// Without this it never sees such content, and need not look at that header. The server
    /// decodes nothing, so a [`BodyError::UnsupportedCoding`](crate::BodyError::UnsupportedCoding)
    /// stands in for the handler, a 415 with `accept-encoding: identity`. The coding
    /// `identity` means none. This check includes an empty body.
    ///
    /// With this, `Request::json`, `Request::form`, `Request::multipart` and the like still
    /// refuse such content, since they would take the encoded bytes for the content.
    ///
    /// ```
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// let store = |req: Request| {
    ///     let _codings: Vec<_> = req.content().codings().map(<[u8]>::to_vec).collect();
    ///     let _bytes = req.body().blocking().collect(BodyLimit(1024))?;
    ///     Ok::<_, BodyError>(FinalStatus::CREATED)
    /// };
    /// app.routes.add(Method::PUT, "/plain", BodyLimit(1024), straumr_server::web::Handler::blocking(store));
    /// app.routes.add(Method::PUT, "/any", BodyLimit(1024), straumr_server::web::Handler::blocking(store)).any_content_coding();
    /// for (path, status) in [("/plain", 415), ("/any", 201)] {
    ///     let request = Request::build(Method::PUT, path)
    ///         .header("host", "localhost")
    ///         .header("content-encoding", "gzip")
    ///         .body(&b"\x1f\x8b"[..])?;
    ///     assert_eq!(app.call_blocking(request).response().status(), status);
    /// }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// What counts is the request that the last layer passes on, so a layer can decode the
    /// content for the handler with [`Request::replace_content`]. The route limit applies again
    /// for the new body, but not for what is made in between: the layer has to bound its
    /// output while it makes it. An app
    /// that is given the request with [`App::call`](super::App::call) goes by its own routes.
    ///
    /// ```
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// // Stands for a decoder. It fails if there would be more than `limit`.
    /// fn decode(coded: &[u8], limit: usize) -> std::io::Result<Vec<u8>> {
    ///     # let _ = (coded, limit);
    ///     # Ok(b"plain".to_vec())
    /// }
    /// const LIMIT: BodyLimit = BodyLimit(1024);
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::PUT, "/", LIMIT, straumr_server::web::Handler::blocking(|req| {
    ///     assert_eq!(req.head().content_length(), Some(5));
    ///     assert_eq!(req.body().blocking().collect(LIMIT)?, b"plain");
    ///     Ok::<_, BodyError>(FinalStatus::CREATED)
    /// }))
    /// .sync_layer(|req, next| {
    ///     let decoded = |mut req: Request| -> std::io::Result<Request> {
    ///         let coded = req.take_body().blocking().collect(LIMIT)?;
    ///         let plain = decode(&coded, 1024)?;
    ///         req.replace_content(plain, None)?;
    ///         Ok(req)
    ///     };
    ///     if req.head().header("content-encoding") != Some(&b"gzip"[..]) {
    ///         return next.run(req);
    ///     }
    ///     match decoded(req) {
    ///         Ok(req) => next.run(req),
    ///         Err(error) => error.into(),
    ///     }
    /// });
    /// let request = Request::build(Method::PUT, "/")
    ///     .header("host", "localhost")
    ///     .header("content-encoding", "gzip")
    ///     .body(&b"\x1f\x8b"[..])?;
    /// assert_eq!(app.call_blocking(request).response().status(), 201);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn any_content_coding(&mut self) -> &mut Self {
        self.coding = CodingPolicy::Any;
        self
    }
    /// Add a layer around this route alone, see [Routes::layer].
    pub fn layer<F>(
        &mut self,
        layer: impl Fn(Request, Next) -> F + Send + Sync + 'static,
    ) -> &mut Self
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.layers.add(layer);
        self
    }
    /// Add a synchronous layer around this route alone. See [Routes::sync_layer].
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) -> &mut Self {
        self.layers.push(sync::layer(layer));
        self
    }
}

/// Routes that belong together, with layers around all of them. A module of an
/// application makes its own and returns it, and whoever puts the application
/// together adds it to the root set or another set with [Self::mount].
///
/// A layer covers every route of the set it is registered on, those of sets
/// mounted in it included, whether they were there before it or came later. A
/// request goes through the layers of the app, then through those of each set
/// from the outermost to the innermost, then through those of the
/// [`Route`], and in each of these the first registered runs first. So a check
/// of the service that calls comes before that of a tenant if it is further out,
/// or registered before it in the same place, and a rate limit ahead of the
/// authentication counts those that fail it.
///
/// Only the root set sees a request that matches no route: an unknown path is
/// answered with 404 and a known one without this method with 405 and `allow`, by
/// the app and its own layers alone. Anybody can learn from that which paths there
/// are. Only the route that matches decides which layers run, and not the
/// prefix it was mounted at: another set can have routes below the same one, and
/// those have the layers of that set. See [`Router`] for which route matches.
///
/// ```
/// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Request, Routes, headers}};
///
/// /// All behind one key.
/// fn attachments() -> Routes {
///     let mut routes = Routes::default();
///     routes.sync_layer(|req, next| {
///         if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
///             return reply;
///         }
///         next.run(req)
///     });
///     // At the prefix itself.
///     routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
///         Response::text(FinalStatus::OK, req.param("id").unwrap().as_str())
///     }));
///     routes.add(Method::GET, "/:name", BodyLimit(0), straumr_server::web::Handler::blocking(|_| {
///         Response::new(FinalStatus::NO_CONTENT)
///     }));
///     routes
/// }
/// let mut app = App::default();
/// app.routes.add(Method::GET, "/health", BodyLimit(0), straumr_server::web::Handler::blocking(|_| Response::new(FinalStatus::OK)));
/// app.routes.mount("/consignments/:id/attachments", attachments());
///
/// for (path, key, status) in [
///     ("/health", "", 200),
///     ("/consignments/7/attachments", "", 401),
///     ("/consignments/7/attachments", "Bearer secret", 200),
///     ("/consignments/7/attachments/x", "Bearer secret", 204),
///     ("/consignments/7", "", 404),
/// ] {
///     let request = Request::build(Method::GET, path)
///         .header("host", "localhost")
///         .header("authorization", key)
///         .body("")?;
///     assert_eq!(app.call_blocking(request).response().status(), status);
/// }
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Default)]
pub struct Routes {
    pub(super) upgrades: Vec<crate::Upgrades>,
    // Travels with the layers, even if the application hands its routes
    // to another application. A nested call still checks at dispatch.
    #[cfg(feature = "tokio")]
    pub(super) has_deadline: bool,
    pub(super) table: Router<Route>,
    pub(super) layers: Layers,
}
impl Routes {
    /// Require a driver that supports at least one of these HTTP/1 handoffs.
    /// Each call adds a separate requirement for this set, including its layers.
    /// A successful mount carries them with the routes. Declare requirements of
    /// dynamically called apps here too, since their handlers are opaque at setup.
    ///
    /// Listeners and caller-owned streams check the finished application. An
    /// in-memory exchange can exercise unrelated routes without a handoff.
    /// The actual reply is always checked before writing the head, including
    /// undeclared handoffs and HTTP/2, which refuses every upgrade.
    pub fn require_upgrade(
        &mut self,
        first: crate::UpgradeKind,
        alternatives: &[crate::UpgradeKind],
    ) {
        self.upgrades
            .push(crate::Upgrades::new(first, alternatives));
    }

    /// Add a layer around all routes of this set. On an application's root
    /// set it runs even on misses, except for preflights handled by
    /// [super::App::permissive_cors]. It can pass on the request with
    /// [Next::run] or answer it directly. The first registered runs first.
    ///
    /// The layers of the app also see the requests that no route gets: those with an
    /// unknown path (404), without a route for their method (405) or with an unknown
    /// expectation (417). So this is the place for a log, for metrics, or for a check that is
    /// to come before all of these answers. For some of the routes alone there are
    /// the layers of mounted sets and [`Route::layer`], which see none of them.
    ///
    /// Route layers also see the 400 for a QUERY without one nonempty Content-Type,
    /// the 413 for a body over its [limit](Self::add) and the 415 for content in a
    /// coding (see [`Route::any_content_coding`]). Each stands in for the handler.
    ///
    /// What the server answers without the app meets no layer. If a log or a metric is to
    /// be complete, take these from the [`ListenerEvent`](crate::ListenerEvent)s:
    ///
    /// - The answer to a head that is malformed, too large or too late, or declares more
    ///   content than [`Limits::max_body`](crate::Limits::max_body): a `Failure` in
    ///   [`Phase::Head`](crate::Phase::Head).
    /// - The 500 in place of a reply that cannot be sent, as with an invalid header: a
    ///   `Failure` in [`Phase::Response`](crate::Phase::Response). The layers have seen the
    ///   reply that it replaces.
    /// - The 503 in place of a reply whose synchronous body finds no worker: `Refused`. The
    ///   same goes for that one.
    /// - An HTTP/2 stream that is refused since work goes on for too many others: `Refused`
    ///   with [`Refusal::Streams`](super::Refusal::Streams). No event tells of one that is
    ///   refused since the server stops or the connection has lost its place, unless its
    ///   head is too large: that is told as if it had been answered.
    /// - The preflight has no event.
    ///
    /// A driver of a single connection returns what ends that, and tells its
    /// [`EventSink`](crate::EventSink) the rest. A [`sync_layer`](Self::sync_layer) that
    /// finds no worker does not run, and only the layers outside it see the 503.
    ///
    /// ```
    /// use straumr_server::web::App;
    ///
    /// let mut app = App::default();
    /// app.routes.layer(|req, next| async move {
    ///     let method = req.head().method_str().to_owned();
    ///     let reply = next.run(req).await;
    ///     println!("{method} {}", reply.response().status());
    ///     reply
    /// });
    /// ```
    pub fn layer<F>(&mut self, layer: impl Fn(Request, Next) -> F + Send + Sync + 'static)
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.layers.add(layer);
    }
    /// A [`layer`](Self::layer) written as a plain function. Call [`SyncNext::run`] for
    /// the reply of the remaining chain, or return early without it.
    ///
    /// ```
    /// use straumr_server::web::{App, headers};
    ///
    /// let mut app = App::default();
    /// app.routes.sync_layer(|req, next| {
    ///     if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
    ///         return reply;
    ///     }
    ///     next.run(req)
    /// });
    /// ```
    ///
    /// But for HTTP/1.1 on [`blocking::Server`](super::blocking::Server), the
    /// rest of the request moves to one worker thread, under
    /// [`max_workers`](super::App::max_workers). An async layer behind this one that
    /// moves the request on, to a task of its own for one, moves it off that
    /// thread: a synchronous handler then needs a worker of its own.
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) {
        self.layers.push(sync::layer(layer));
    }
    /// Register a method and raw path with optional :param and final *rest.
    /// Capture shared state in the closure. A duplicate route shape is a
    /// configuration error. [`Router`](crate::router::Router) says which route
    /// a request gets. The one that this returns takes layers of its own.
    ///
    /// Neither the handler nor a layer on the way to it gets more than `limit`
    /// bytes of a body, not counting its chunked framing. That holds for one that a
    /// layer has put in the place of the client's as well. It counts from the first byte, so what a
    /// layer or another app has read counts too. One that is known to be longer is
    /// taken away before the next layer runs, and a 413 stands in for the handler.
    /// The layers see that, and may answer otherwise.
    ///
    /// An upload that is passed on to another app with [`call`](super::App::call), also
    /// in a request made for that, takes its limits along, so the narrowest of
    /// all its routes applies. Bytes that were read and put into a new
    /// [`Body`](super::Body) are a new one.
    ///
    /// A QUERY needs one nonempty Content-Type, even with an empty body. Otherwise
    /// the upload is refused and a 400 stands in for the handler. This also applies
    /// to requests passed on by layers. The handler or a layer answering on its own
    /// must check the syntax and reject content inconsistent with its declared type
    /// (RFC 10008 sections 2 and 2.1).
    ///
    /// Content in a coding, such as gzip, is answered with 415 in place of the handler,
    /// unless the route has [`Route::any_content_coding`].
    ///
    /// [`Request::content`] carries its total length, codings and media type.
    /// [`Request::replace_content`] changes the bytes and their declaration together.
    ///
    /// The handler returns whatever turns into a [`Reply`]: that itself, a
    /// [`Response`](crate::Response), a bare [`FinalStatus`](crate::FinalStatus), or a [`Result`] of one
    /// with one of these, an [`io::Error`](std::io::Error), a
    /// [`BodyError`](crate::BodyError) or a `ContentError` as its
    /// error, so `?` works.
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn add(
        &mut self,
        method: Method,
        path: &str,
        limit: BodyLimit,
        handler: Handler,
    ) -> &mut Route {
        registered(self.try_add(method, path, limit, handler))
    }
    /// Like [Self::add], returning a registration error without changing the table.
    pub fn try_add(
        &mut self,
        method: Method,
        path: &str,
        limit: BodyLimit,
        handler: Handler,
    ) -> Result<&mut Route, RouteError> {
        self.table
            .try_insert(method, path, Route::new(limit, handler.0))
    }
    /// Add a set of routes below `prefix`, a path that can have `:name` captures, which
    /// the handlers and layers of the set read as their own. The route `/` of the set
    /// is then the prefix itself, without a slash at the end, and any other has its path
    /// behind the prefix. The prefix `/` adds the routes as they are.
    ///
    /// # Panics
    /// Panics where [`try_mount`](Self::try_mount) fails.
    #[expect(clippy::panic, reason = "documented, and no peer gets here")]
    #[track_caller]
    pub fn mount(&mut self, prefix: &str, routes: Self) {
        if let Err(error) = self.try_mount(prefix, routes) {
            panic!("{error}");
        }
    }
    /// Like [`mount`](Self::mount), returning the error on failure: for a prefix that
    /// is no path, ends with a slash or has a `*rest`, and for a route that is
    /// here already or has a capture of the same name as the prefix. Nothing
    /// was added then.
    pub fn try_mount(&mut self, prefix: &str, mut routes: Self) -> Result<(), MountError> {
        let mounted = routes.table.values_mut().next().is_some();
        for route in routes.table.values_mut() {
            route.layers.put_behind(&routes.layers);
        }
        self.table.try_mount(prefix, routes.table)?;
        if mounted {
            self.upgrades.extend(routes.upgrades);
        }
        #[cfg(feature = "tokio")]
        {
            self.has_deadline |= mounted && routes.has_deadline;
        }
        Ok(())
    }
}

/// Only the infallible convenience methods opt in to a startup panic.
#[track_caller]
#[expect(
    clippy::panic,
    reason = "documented startup failure for static route registrations"
)]
pub(super) fn registered(route: Result<&mut Route, RouteError>) -> &mut Route {
    match route {
        Ok(route) => route,
        Err(error) => panic!("{error}"),
    }
}

/// A handler ready for registration with [Routes::add] or [Routes::try_add].
pub struct Handler(pub(super) Call);
impl Handler {
    /// Run a future on the request driver. It must yield instead of blocking.
    pub fn future<F>(handler: impl Fn(Request) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        Self(Arc::new(move |req, _, _| {
            let handler = handler(req);
            Box::pin(async move { handler.await.into() })
        }))
    }
}
