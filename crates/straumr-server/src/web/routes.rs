//! Sets of routes, and the layers of a set and of a single route.
use super::{Next, Reply, Request, SyncNext, Task, sync};
use crate::{
    BodyLimit, Method,
    router::{MountError, RouteError, Router},
};
use std::sync::Arc;

pub(super) type Handler =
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

/// Limits on automatic buffering, independent of the streaming body limit.
/// The tighter limit wins when handing a body to another app. Manual readers
/// specify their own collection cap.
#[derive(Clone, Copy)]
pub struct CollectionLimits {
    /// Remaining bytes for a collected route or the JSON and form extractors.
    /// Defaults to the callback server's collection limit (1 MiB).
    pub bytes: u64,
    /// The streaming multipart extractor has its own per-part and total bounds.
    #[cfg(feature = "multipart")]
    pub multipart: super::multipart::Limits,
}
impl Default for CollectionLimits {
    fn default() -> Self {
        Self {
            bytes: crate::Limits::new().max_body().0,
            #[cfg(feature = "multipart")]
            multipart: Default::default(),
        }
    }
}
impl CollectionLimits {
    pub(super) fn tighten(&mut self, other: &Self) {
        self.bytes = self.bytes.min(other.bytes);
        #[cfg(feature = "multipart")]
        {
            let (a, b) = (&mut self.multipart, other.multipart);
            a.parts = a.parts.min(b.parts);
            a.header = a.header.min(b.header);
            a.part = a.part.min(b.part);
            a.total = a.total.min(b.total);
        }
    }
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
///         if headers::bearer(&req.head.view()) != Ok(Some(key)) {
///             return Response::new(FinalStatus::UNAUTHORIZED).into();
///         }
///         next.run(req)
///     }
/// }
/// let mut app = App::default();
/// app.blocking_route(Method::GET, "/news", BodyLimit(0), |_| Response::new(FinalStatus::OK))
///     .sync_layer(key("read"));
/// app.blocking_route(Method::POST, "/news", BodyLimit(1024), |_| Response::new(FinalStatus::OK))
///     .sync_layer(key("admin"));
/// ```
#[derive(Clone)]
pub struct Route {
    pub(super) limit: BodyLimit,
    pub(super) collection: Arc<CollectionLimits>,
    pub(super) layers: Layers,
    pub(super) handler: Handler,
    pub(super) coding: CodingPolicy,
}
impl Route {
    pub(super) fn new(limit: BodyLimit, handler: Handler) -> Self {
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
    /// `identity` means none, and a body that is known to be empty from the start is taken
    /// in any. One of unknown length is not, and neither is one that a layer has read.
    ///
    /// With this, `Request::json`, `Request::form`, `Request::multipart` and the like still
    /// refuse such content, since they would take the encoded bytes for the content.
    ///
    /// ```
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// let store = |req: Request| {
    ///     let _codings: Vec<_> = req
    ///         .head
    ///         .view()
    ///         .header_list("content-encoding")
    ///         .map(<[u8]>::to_vec)
    ///         .collect();
    ///     let _bytes = req.body.blocking().collect(BodyLimit(1024))?;
    ///     Ok::<_, BodyError>(FinalStatus::CREATED)
    /// };
    /// app.blocking_route(Method::PUT, "/plain", BodyLimit(1024), store);
    /// app.blocking_route(Method::PUT, "/any", BodyLimit(1024), store).any_content_coding();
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
    /// content for the handler. The head has to describe the new body then, with the codings
    /// that are left, if any, and [`OwnedRequestHead::set_headers`](crate::OwnedRequestHead::set_headers)
    /// makes it do that. The limit of the route holds for what the layer reads and again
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
    /// app.blocking_route(Method::PUT, "/", LIMIT, |req| {
    ///     assert_eq!(req.head.view().content_length(), Some(5));
    ///     assert_eq!(req.body.blocking().collect(LIMIT)?, b"plain");
    ///     Ok::<_, BodyError>(FinalStatus::CREATED)
    /// })
    /// .sync_layer(|req, next| {
    ///     let decoded = |mut req: Request| -> std::io::Result<Request> {
    ///         let coded = req.body.blocking().collect(LIMIT)?;
    ///         let plain = decode(&coded, 1024)?;
    ///         req.head.set_headers(&[
    ///             ("content-encoding", None),
    ///             ("transfer-encoding", None),
    ///             ("content-length", Some(plain.len().to_string().as_bytes())),
    ///         ])?;
    ///         req.body = plain.into();
    ///         Ok(req)
    ///     };
    ///     if req.head.view().header("content-encoding") != Some(&b"gzip"[..]) {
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
    /// Add a layer around this route alone, see [`App::layer`](super::App::layer).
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
    /// The same with a plain function, see
    /// [`App::sync_layer`](super::App::sync_layer).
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
/// together adds it with [`App::mount`](super::App::mount), or to another set
/// with [`mount`](Self::mount).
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
/// None of these layers sees a request that matches no route: an unknown path is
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
///         if headers::bearer(&req.head.view()) != Ok(Some("secret")) {
///             return Response::new(FinalStatus::UNAUTHORIZED).into();
///         }
///         next.run(req)
///     });
///     // At the prefix itself.
///     routes.blocking_route(Method::GET, "/", BodyLimit(0), |req| {
///         Response::text(FinalStatus::OK, req.param("id").unwrap().as_str())
///     });
///     routes.blocking_route(Method::GET, "/:name", BodyLimit(0), |_| {
///         Response::new(FinalStatus::NO_CONTENT)
///     });
///     routes
/// }
/// let mut app = App::default();
/// app.blocking_route(Method::GET, "/health", BodyLimit(0), |_| Response::new(FinalStatus::OK));
/// app.mount("/consignments/:id/attachments", attachments());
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
    pub(super) table: Router<Route>,
    pub(super) layers: Layers,
}
impl Routes {
    /// Add a layer around every route of this set, see
    /// [`App::layer`](super::App::layer).
    pub fn layer<F>(&mut self, layer: impl Fn(Request, Next) -> F + Send + Sync + 'static)
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.layers.add(layer);
    }
    /// The same with a plain function, see
    /// [`App::sync_layer`](super::App::sync_layer).
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) {
        self.layers.push(sync::layer(layer));
    }
    /// See [`App::route`](super::App::route).
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn route<F>(
        &mut self,
        method: Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> &mut Route
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        registered(self.try_route(method, path, limit, handler))
    }
    /// Like [`route`](Self::route), returning the registration error on failure.
    pub fn try_route<F>(
        &mut self,
        method: Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError>
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        let handler = Arc::new(move |req, _, _: &sync::Offload| -> Task<Reply> {
            let handler = handler(req);
            Box::pin(async move { handler.await.into() })
        });
        self.register(method, path, limit, handler)
    }

    pub(super) fn register(
        &mut self,
        method: Method,
        path: &str,
        limit: BodyLimit,
        handler: Handler,
    ) -> Result<&mut Route, RouteError> {
        self.table
            .try_insert(method, path, Route::new(limit, handler))
    }
    /// See [`App::mount`](super::App::mount).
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
    /// See [`App::try_mount`](super::App::try_mount).
    pub fn try_mount(&mut self, prefix: &str, mut routes: Self) -> Result<(), MountError> {
        for route in routes.table.values_mut() {
            route.layers.put_behind(&routes.layers);
        }
        self.table.try_mount(prefix, routes.table)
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
