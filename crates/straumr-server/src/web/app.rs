use super::{Params, Reply, Request, Route, Routes, Threads, cors, sync};
use crate::{BodyLimit, Response, UsageError, router::is_path};
use std::{borrow::Cow, future::Future, pin::Pin, sync::Arc};

#[test]
fn nested_cors_respects_existing_variation() {
    let mut app = App::default();
    app.permissive_cors();
    for existing in ["*", "Accept, oRiGiN", "Accept"] {
        let response = Response::new(crate::FinalStatus::OK)
            .header("vary", "Accept-Encoding")
            .header("Vary", existing);
        let reply = app.decorate(app.decorate(response.into()));
        let fields: Vec<_> = reply.response().header_list("vary").collect();
        let mut expected = vec![b"Accept-Encoding".as_slice()];
        expected.extend(existing.split(", ").map(str::as_bytes));
        assert_eq!(fields, expected);
    }
}

pub(super) type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Rewrite = Box<dyn for<'a> Fn(&'a str) -> Cow<'a, str> + Send + Sync>;
/// A rejected intermediate path or a request head that could not hold the final path.
#[derive(Debug, Clone)]
pub struct RewriteError {
    /// Zero-based position in registration order.
    pub step: usize,
    pub cause: UsageError,
}
impl std::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "App::rewrite_path step {} failed ({})",
            self.step, self.cause
        )
    }
}
impl std::error::Error for RewriteError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// Why no route is looked for, or none was found.
enum Miss {
    Answer(Box<Response>),
    /// [`App::rewrite_path`] has made one that is none.
    Path(RewriteError),
}
impl Miss {
    fn reply(self) -> Reply {
        match self {
            Self::Answer(response) => (*response).into(),
            Self::Path(error) => {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, error).into()
            }
        }
    }
}
mod dispatch;
use dispatch::Matched;
pub use dispatch::Next;

/// An application: [`Routes`], with the settings and layers for all of its requests.
/// A server or [`call`](Self::call) runs it.
#[derive(Default)]
pub struct App {
    /// Its layers are those of the app, which see the misses as well.
    pub(super) routes: Routes,
    rewrites: Vec<Rewrite>,
    cors: bool,
    #[cfg(feature = "tokio")]
    pub(super) has_deadline: bool,
    #[cfg(feature = "compression")]
    pub(super) compression: Option<super::Compression>,
    pub(super) workers: Arc<sync::Permits>,
}
impl App {
    /// Allow all origins without credentials. Preflight bypasses application
    /// authentication. Actual requests still pass through the layers.
    ///
    /// The headers are on every other answer of a server for this app, those it
    /// makes itself included: to a malformed head, and in place of a reply that
    /// cannot be sent. An app called by another one has them on the replies it
    /// returns, unless a header was invalid. What the server puts in place of one
    /// that cannot be sent goes by the app that is served.
    ///
    /// No layer sees a preflight that is answered here, not even one of the app.
    pub fn permissive_cors(&mut self) {
        self.cors = true;
    }
    /// Add a layer around everything that this app answers, except for a preflight of
    /// [`permissive_cors`](Self::permissive_cors), whatever was registered
    /// before it. It passes the request on with [`Next::run`], or answers itself. The
    /// first one registered runs first, which is the outermost.
    ///
    /// The layers of the app also see the requests that no route gets: those with an
    /// unknown path (404), without a route for their method (405) or with an unknown
    /// expectation (417). So this is the place for a log, for metrics, or for a check that is
    /// to come before all of these answers. For some of the routes alone there are
    /// [`Routes::layer`] and [`Route::layer`], which see none of them.
    ///
    /// Two answers stand in for the handler of a route, so the layers of that see them as
    /// well: the 413 to a body over its [limit](Self::route), and the 415 to content in a
    /// coding, see [`Route::any_content_coding`].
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
    /// app.layer(|req, next| async move {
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
        self.routes.layer(layer);
    }
    /// Have requests go by another path than the one that was sent, which this gives to
    /// `rewrite`: up to the query, and with its percent-encoding. The usual case is a
    /// slash at the end that is not to count. The client is not redirected, so a POST
    /// keeps its body.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// app.rewrite_path(|path| path.trim_end_matches('/').into());
    /// app.blocking_route(Method::GET, "/", BodyLimit(0), |_| FinalStatus::NO_CONTENT);
    /// app.blocking_route(Method::POST, "/news", BodyLimit(9), |_| FinalStatus::CREATED);
    /// for (method, path, status) in [
    ///     (Method::POST, "/news", 201),
    ///     (Method::POST, "/news/?draft=1", 201),
    ///     // Nothing is left of it, and that is taken for a slash.
    ///     (Method::GET, "/", 204),
    /// ] {
    ///     let request = Request::build(method, path).header("host", "localhost").body("")?;
    ///     assert_eq!(app.call_blocking(request).response().status(), status);
    /// }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// This comes before everything else that the app does. The new path takes the place
    /// of the old one in [`Request::head`], so the routes, all layers and the handler see
    /// the same, and a check that looks at the path cannot be passed by with another
    /// spelling of it. Nobody finds out what was sent. If a signature covers that, leave
    /// such paths as they are. Routes can then only be reached by what comes out of this:
    /// with the example, none whose pattern ends with a slash, and `/files/*name` only
    /// with a name.
    ///
    /// Each one that is added gets what those before it have made of the path, and an
    /// empty result is `/` by then. The target `*` and that of `CONNECT` are no paths, and
    /// are left alone. Any other result that is no path, since it has no slash at the
    /// start, a `?` or a character that has to be encoded, is a mistake of the
    /// application's: no route gets the request. The layers of the app see it with the
    /// path that was sent, and what they get for it from [`Next::run`] is a 500 with the
    /// reason in [`Reply::error`].
    ///
    /// An app that is given the request with [`call`](Self::call) rewrites the path
    /// again, by its own rules.
    pub fn rewrite_path(
        &mut self,
        rewrite: impl for<'a> Fn(&'a str) -> Cow<'a, str> + Send + Sync + 'static,
    ) {
        self.rewrites.push(Box::new(rewrite));
    }
    /// All of it or nothing.
    fn rewrite(&self, req: &mut Request) -> Result<(), RewriteError> {
        let view = req.head();
        if self.rewrites.is_empty() || !view.target_form().has_path() {
            return Ok(());
        }
        let mut path = Cow::Borrowed(view.path());
        for (step, rewrite) in self.rewrites.iter().enumerate() {
            path = match path {
                Cow::Borrowed(path) => rewrite(path),
                Cow::Owned(path) => rewrite(&path).into_owned().into(),
            };
            if path.is_empty() {
                path = "/".into();
            } else if !is_path(&path) {
                return Err(RewriteError {
                    step,
                    cause: UsageError::InvalidTarget,
                });
            }
        }
        if path == view.path() {
            return Ok(());
        }
        let path = path.into_owned();
        req.set_path(&path).map_err(|cause| RewriteError {
            step: self.rewrites.len() - 1,
            cause,
        })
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
    /// An upload that is passed on to another app with [`call`](Self::call), also
    /// in a request made for that, takes its limits along, so the narrowest of
    /// all its routes applies. Bytes that were read and put into a new
    /// [`Body`](super::Body) are a new one.
    ///
    /// Content in a coding, such as gzip, is answered with 415 in place of the handler,
    /// unless the route has [`Route::any_content_coding`].
    ///
    /// [`Request::content`] carries its total length, codings and media type.
    /// [`Request::replace_content`] changes the bytes and their declaration together.
    ///
    /// The handler returns whatever turns into a [`Reply`]: that itself, a
    /// [`Response`], a bare [`FinalStatus`](crate::FinalStatus), or a [`Result`] of one
    /// with one of these, an [`io::Error`](std::io::Error), a
    /// [`BodyError`](crate::BodyError) or a [`ContentError`](crate::ContentError) as its
    /// error, so `?` works.
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn route<F>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> &mut Route
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.routes.route(method, path, limit, handler)
    }

    /// Like [`route`](Self::route), returning the registration error on failure.
    pub fn try_route<F>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> Result<&mut Route, crate::router::RouteError>
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.routes.try_route(method, path, limit, handler)
    }
    /// Add a set of routes below `prefix`, a path that can have `:name` captures, which
    /// the handlers and layers of the set read as their own. The route `/` of the set
    /// is then the prefix itself, without a slash at the end, and any other has its path
    /// behind the prefix. The prefix `/` adds the routes as they are.
    ///
    /// # Panics
    /// Panics where [`try_mount`](Self::try_mount) fails.
    #[track_caller]
    pub fn mount(&mut self, prefix: &str, routes: Routes) {
        self.routes.mount(prefix, routes);
    }
    /// Like [`mount`](Self::mount), returning the error on failure: for a prefix that
    /// is no path, ends with a slash or has a `*rest`, and for a route that is
    /// here already or has a capture of the same name as the prefix. Nothing
    /// was added then.
    pub fn try_mount(
        &mut self,
        prefix: &str,
        routes: Routes,
    ) -> Result<(), crate::router::MountError> {
        self.routes.try_mount(prefix, routes)
    }
    /// Invoke the same application stack without HTTP serialization.
    ///
    /// With the `tokio` feature, synchronous work that moves to a worker
    /// thread enters the runtime this is awaited in, if any, so that async
    /// handlers behind a synchronous layer find their timers and sockets. If a
    /// layer moves the request to another runtime, what follows finds that one.
    /// A synchronous body, unless another app's call made it, enters the one
    /// this is awaited in, wherever the reply is read. An asynchronous
    /// one is polled by its reader, in the reader's runtime. The runtime has
    /// to be running for as long as the work needs it.
    ///
    /// Called from a handler of another app, this still counts against
    /// [`max_workers`](Self::max_workers) here. A synchronous one can lend its
    /// own thread instead, with [`call_blocking`](Self::call_blocking).
    ///
    /// The [`values`](Request::values) of a request go along, while its captures are
    /// replaced by those of the route here, or taken away if there is none. So whoever
    /// passes a request on to another app vouches for what is attached to it. That is so
    /// for the path that the other one makes of it as well, if that has a
    /// [`rewrite_path`](Self::rewrite_path): claims that were given for `/a` are there for
    /// the route of `/b` if it takes the one for the other.
    pub fn call(&self, req: Request) -> impl Future<Output = Reply> + Send {
        self.serve(req, sync::Leave::default())
    }
    /// A call whose synchronous code may run wherever `leave` holds.
    #[expect(
        clippy::manual_async_fn,
        reason = "an async fn has room for its arguments twice, and a request is large"
    )]
    pub(super) fn serve(
        &self,
        mut req: Request,
        leave: sync::Leave,
    ) -> impl Future<Output = Reply> + Send {
        async move {
            let rewritten = self.rewrite(&mut req);
            let head = req.head();
            let refusal = if let Err(error) = rewritten {
                Some(Miss::Path(error))
            } else {
                crate::exchange::expectation_refusal(&head, req.route_unknown_expectations)
                    .map(|response| Miss::Answer(Box::new(response)))
            };
            // The head goes to the layers.
            #[cfg(feature = "compression")]
            let compression = self
                .compression
                .as_ref()
                .map(|options| (super::coding::Preferences::of(&head), options));
            let upload = Arc::clone(&req.content().state);
            if refusal.is_none()
                && self.cors
                && let Some(reply) = cors::preflight(&head)
            {
                let failure = upload.answer();
                return match reply.settled(upload, failure) {
                    Ok(reply) => reply,
                    Err(task) => task.await,
                };
            }
            let matched = refusal.map_or_else(|| self.dispatch(&req), Err);
            #[cfg(feature = "compression")]
            let reporter = compression.as_ref().map(|_| req.whose());
            let method = head.method();
            let next = Next::new(
                self.routes.layers.clone(),
                matched,
                leave,
                #[cfg(feature = "tokio")]
                Arc::clone(req.info().clocks.clock()),
                sync::Offload {
                    workers: sync::Workers {
                        permits: Arc::clone(&self.workers),
                        threads: req.threads.clone().unwrap_or_else(Threads::shared),
                    },
                    whose: req.whose(),
                    ambient: sync::Ambient::here(),
                },
                &mut req,
            );
            let reply = next.run(req).await;
            // Everything below, and the driver after it, goes by the upload as it is
            // now, whoever still holds the body.
            let failure = upload.answer();
            let reply = match reply.settled(upload, failure) {
                Ok(reply) => reply,
                Err(task) => task.await,
            };
            #[cfg(feature = "compression")]
            let reply = match compression {
                Some((accepts, options)) => reply.compress_for(accepts, options),
                None => reply,
            };
            #[cfg(feature = "compression")]
            if let Some(whose) = reporter {
                reply.report_refusal(&whose);
            }
            let mut reply = reply;
            reply.for_method(&method);
            self.decorate(reply)
        }
    }
    pub(super) fn decorate(&self, reply: Reply) -> Reply {
        if self.cors {
            return reply.cors();
        }
        reply
    }
    fn dispatch(&self, req: &Request) -> Result<Matched, Miss> {
        let head = req.head();
        let matched = self
            .routes
            .table
            .resolve(&head)
            .map_err(|response| Miss::Answer(Box::new(response)))?;
        Ok(Matched {
            params: Params::from_captures(matched.params),
            route: matched.value.clone(),
        })
    }
}

#[test]
fn a_promise_alone_cannot_supply_get() {
    use crate::{FinalStatus, Method};
    use futures_lite::future::block_on;

    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Reply::promised(FinalStatus::OK, 37)
    });
    for (method, status) in [(Method::HEAD, 200), (Method::GET, 500)] {
        let request = Request::build(method, "/")
            .header("host", "localhost")
            .body("")
            .unwrap();
        let reply = block_on(app.call(request));
        assert_eq!(reply.response().status(), status);
        if status == 200 {
            assert_eq!(reply.outgoing_body(), crate::OutgoingBody::Length(37));
            assert!(reply.error().is_none());
        } else {
            assert!(reply.error().is_some());
        }
    }
}

#[test]
fn a_promise_has_no_source_even_if_a_filter_forgets_its_length() {
    use crate::{
        FinalStatus, Method, OutgoingBody,
        web::{BodyFilter, MetadataOnly},
    };
    struct Unknown;
    impl BodyFilter for Unknown {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> std::io::Result<()> {
            panic!("no source")
        }
        fn finish(&mut self, _: &mut Vec<u8>) -> std::io::Result<()> {
            panic!("no source")
        }
    }
    let mut cached = Reply::promised(FinalStatus::NOT_MODIFIED, 37);
    cached.for_method(&Method::GET);
    assert_eq!(cached.outgoing_body(), OutgoingBody::Length(37));
    assert!(cached.body_bytes().is_none());
    let error = cached.write_to(&mut Vec::new()).unwrap_err();
    assert!(error.get_ref().unwrap().is::<MetadataOnly>());
    for method in [Method::GET, Method::HEAD] {
        let mut reply = Reply::promised(FinalStatus::OK, 37).filter_body(Unknown);
        reply.for_method(&method);
        if method == Method::HEAD {
            assert_eq!(reply.outgoing_body(), OutgoingBody::Empty);
            assert!(reply.body_bytes().is_none());
        } else {
            assert_eq!(reply.response().status(), 500);
            assert!(
                reply
                    .error()
                    .unwrap()
                    .get_ref()
                    .unwrap()
                    .is::<MetadataOnly>()
            );
        }
    }
}

#[test]
fn a_promised_length_ends_at_the_head() {
    use crate::{FinalStatus, Method, web::Config};
    use futures_lite::future::block_on;
    for (method, status) in [
        ("GET", FinalStatus::NOT_MODIFIED),
        ("HEAD", FinalStatus::OK),
    ] {
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |_| async move {
            Reply::promised(status, 37)
        });
        let request = format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n");
        let wire = block_on(app.exchange(request.as_bytes(), Config::default())).unwrap();
        let wire = std::str::from_utf8(&wire).unwrap();
        assert!(
            wire.starts_with(&format!("HTTP/1.1 {} ", status.as_u16())),
            "{wire}"
        );
        assert!(wire.contains("\r\ncontent-length: 37\r\n"), "{wire}");
        assert!(wire.ends_with("\r\n\r\n"), "{wire}");
    }
}
