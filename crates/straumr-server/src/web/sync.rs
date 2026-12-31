//! Synchronous routes and layers.
use super::{
    App, Concurrency, Next, NoPlace, Reply, Request, Route, Routes, Task,
    routes::{Layer, registered},
};
use crate::streaming::sync::scoped;
pub(super) use crate::streaming::sync::{Ambient, Leave, Offload, Permits, Workers};
use crate::{BodyLimit, router::RouteError, streaming::concurrency::Held};
use futures_lite::future::{block_on, poll_once};
use std::sync::Arc;
/// Wait for a place with an upload that nobody reads before there is one. It is parked
/// for as long: whoever has the place may need the room that it takes up.
async fn admitted_with(limit: &Concurrency, req: &mut Request) -> Result<Held, NoPlace> {
    let mut turn = std::pin::pin!(limit.unread());
    if let Some(done) = poll_once(turn.as_mut()).await {
        return done;
    }
    req.park_upload(true);
    let done = turn.await;
    req.park_upload(false);
    done
}

/// The rest of the chain, for a synchronous layer.
pub struct SyncNext(Next);
impl SyncNext {
    /// Everything synchronous in the rest of the chain runs on this thread,
    /// which waits for it in any case, and needs no further worker. Only an
    /// async layer that moves the request to a task or thread of its own
    /// takes it out of here.
    pub fn run(self, req: Request) -> Reply {
        scoped(|leave| {
            let Self(mut next) = self;
            next.leave = leave;
            block_on(next.run(req))
        })
    }
}

/// A synchronous layer runs under the workers of the app that serves the request, as
/// the synchronous routes below do.
pub(super) fn layer<R: Into<Reply>>(
    layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
) -> Layer {
    let layer = Arc::new(layer);
    Arc::new(move |req, next| {
        let layer = Arc::clone(&layer);
        let leave = next.leave;
        let workers = next.offload.clone();
        Box::pin(workers.run(req, leave, move |req| layer(req, SyncNext(next)).into()))
    })
}
impl Routes {
    /// See [`App::blocking_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        registered(self.try_blocking_route(method, path, limit, handler))
    }
    /// Like [Self::blocking_route], returning a registration error without changing the table.
    pub fn try_blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        let handler = Arc::new(handler);
        self.synchronous(method, path, limit, move |workers, req, leave| {
            let handler = Arc::clone(&handler);
            workers.run(req, leave, move |req| handler(req).into())
        })
    }
    /// See [`App::sync_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        registered(self.try_sync_route(method, path, limit, parallel, handler))
    }
    /// Like [Self::sync_route], returning a registration error without changing the table.
    pub fn try_sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        self.synchronous(method, path, limit, move |workers, mut req, leave| {
            let (parallel, handler) = (parallel.clone(), Arc::clone(&handler));
            async move {
                let held = match admitted_with(&parallel, &mut req).await {
                    Ok(held) => held,
                    Err(busy) => return busy.into(),
                };
                let job = move |req| {
                    let _held = held;
                    handler(req).into()
                };
                workers.run(req, leave, job).await
            }
        })
    }
    /// See [`App::collected_route`].
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        registered(self.try_collected_route(method, path, limit, parallel, handler))
    }
    /// Like [Self::collected_route], returning a registration error without changing the table.
    pub fn try_collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        self.synchronous(method, path, limit, move |workers, mut req, leave| {
            let (parallel, handler) = (parallel.clone(), Arc::clone(&handler));
            async move {
                let Some(seat) = parallel.seat() else {
                    return NoPlace::Full.into();
                };
                let mode = if leave.holds() {
                    super::body::ReadMode::Blocking
                } else {
                    super::body::ReadMode::Async
                };
                let data = match req.receive(mode).await {
                    Ok(data) => data,
                    Err(error) => return error.into(),
                };
                let held = match seat.turn().await {
                    Ok(held) => held,
                    Err(busy) => return busy.into(),
                };
                let job = move |req| {
                    let _held = held;
                    handler(req, data).into()
                };
                workers.run(req, leave, job).await
            }
        })
    }
    fn synchronous<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        call: impl Fn(Offload, Request, Leave) -> F + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        let handler = Arc::new(move |req, leave, offload: &Offload| -> Task<Reply> {
            Box::pin(call(offload.clone(), req, leave))
        });
        self.register(method, path, limit, handler)
    }
}

impl App {
    /// A route with a plain, blocking handler. It returns a [`Response`](crate::Response), a
    /// [`Reply`], or a [`Result`] of either with an [`io::Error`](std::io::Error) or a
    /// [`BodyError`](crate::BodyError), so `?` works.
    ///
    /// For HTTP/1.1 on [`blocking::Server`](super::blocking::Server) it runs on
    /// the connection's thread, unless a layer has moved the request away from
    /// it. HTTP/2 and the other drivers run it on a worker thread, up to
    /// [`max_workers`](Self::max_workers) at once, and answer 503 beyond that.
    ///
    /// ```
    /// use std::io;
    /// use straumr_server::{BodyLimit, Response, web::{App, Request}};
    ///
    /// fn greet(req: Request) -> io::Result<Response> {
    ///     let name = req.body().blocking().collect(BodyLimit(64))?;
    ///     Ok(Response::new(straumr_server::FinalStatus::OK).body([b"hello ", &name[..]].concat()))
    /// }
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::POST, "/greet", BodyLimit(64), greet);
    /// ```
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes.blocking_route(method, path, limit, handler)
    }
    /// Like [Self::blocking_route], returning a registration error without changing the table.
    pub fn try_blocking_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        self.routes.try_blocking_route(method, path, limit, handler)
    }
    /// A [`blocking_route`](Self::blocking_route) under a [`Concurrency`] limit,
    /// on any driver. Routes given the same one share its places. A call that
    /// gets none is answered with 503. One that waits for its place has no
    /// thread on [`blocking::Server`](super::blocking::Server) and on Tokio,
    /// unless it is behind a [`sync_layer`](Self::sync_layer), which holds its
    /// own.
    ///
    /// The place is taken before the handler starts and given back once it has
    /// returned, even if nobody waits for the reply any more. So it covers the
    /// upload that the handler reads, and a slow client can keep it for as long
    /// as `upload_timeout` and `upload_total` allow. If the handler needs all
    /// of a small upload anyway, [`collected_route`](Self::collected_route) is
    /// the better one. It does not cover the body of a streamed reply, or the
    /// time it takes to send one.
    ///
    /// Over HTTP/2 an upload whose call waits does not count against the window that
    /// all requests of its connection share, so that those that have places get
    /// theirs. It can take up as much memory as the window of its stream
    /// (`stream_window` of `Http2::limits`), and there are
    /// never more of these than the limit has places and lets wait.
    ///
    /// Offloaded calls also count against [`max_workers`](Self::max_workers),
    /// for which nobody waits: there can be a 503 for want of a worker after the
    /// wait for the place.
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes
            .sync_route(method, path, limit, parallel, handler)
    }
    /// Like [Self::sync_route], returning a registration error without changing the table.
    pub fn try_sync_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        self.routes
            .try_sync_route(method, path, limit, parallel, handler)
    }
    /// A [`sync_route`](Self::sync_route) whose upload is received before the
    /// call waits for its place, so no client holds one by being slow. The
    /// handler gets the bytes beside the request, whose body has ended. An upload
    /// that fails is answered as a handler does that passes the
    /// [`BodyError`](crate::BodyError) on, and the handler is not called.
    ///
    /// There are never more such uploads in memory, whole or in part, than the
    /// [`Concurrency`] limit has places and lets wait, whatever the number of
    /// connections and of requests on each. Each has up to `limit` bytes, until the
    /// handler has returned, and longer only if that passes them on. Whoever comes
    /// when there is no room gets the 503 before the upload.
    ///
    /// So an upload under way counts as one that waits, and a slow client keeps that
    /// room for as long as `upload_timeout` and `upload_total` allow. With no queue
    /// at all there are as many uploads as places, and one can still get a 503 at
    /// its end, if others have taken the places meanwhile. The time to wait for a
    /// place, and the order, begin once all of the upload is there.
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Concurrency}};
    ///
    /// // Four at once, for both routes together. Another 64 wait for ten seconds.
    /// let queries = Concurrency::new(4).queue(64, straumr_server::Timeout::After(Duration::from_secs(10)));
    /// let mut app = App::default();
    /// for path in ["/query", "/batch"] {
    ///     app.collected_route(Method::POST, path, BodyLimit(1 << 20), &queries, |_, body| {
    ///         Response::new(FinalStatus::OK).body(body)
    ///     });
    /// }
    /// ```
    ///
    /// # Panics
    /// Panics on an invalid pattern, repeated capture name or duplicate method and path shape.
    #[track_caller]
    pub fn collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> &mut Route {
        self.routes
            .collected_route(method, path, limit, parallel, handler)
    }
    /// Like [Self::collected_route], returning a registration error without changing the table.
    pub fn try_collected_route<R: Into<Reply>>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> Result<&mut Route, RouteError> {
        self.routes
            .try_collected_route(method, path, limit, parallel, handler)
    }
    /// A [`layer`](Self::layer) written as a plain function. Call [`SyncNext::run`] for
    /// the reply of the remaining chain, or return early without it.
    ///
    /// ```
    /// use straumr_server::web::{App, headers};
    ///
    /// let mut app = App::default();
    /// app.sync_layer(|req, next| {
    ///     if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
    ///         return reply;
    ///     }
    ///     next.run(req)
    /// });
    /// ```
    ///
    /// But for HTTP/1.1 on [`blocking::Server`](super::blocking::Server), the
    /// rest of the request moves to one worker thread, under
    /// [`max_workers`](Self::max_workers). An async layer behind this one that
    /// moves the request on, to a task of its own for one, moves it off that
    /// thread: a synchronous handler then needs a worker of its own.
    pub fn sync_layer<R: Into<Reply>>(
        &mut self,
        layer: impl Fn(Request, SyncNext) -> R + Send + Sync + 'static,
    ) {
        self.routes.sync_layer(layer);
    }
    /// Maximum concurrent offloaded synchronous handlers, layers and body
    /// sources for this app. On HTTP/2 all of them are. For HTTP/1.1 the
    /// blocking server runs them inline, but for requests that a layer
    /// moves to another thread. The default is 256. The body of a reply that was given
    /// [`Workers`] of its own counts there, see [`Reply::with_workers`].
    pub fn max_workers(&mut self, limit: usize) {
        self.workers.set_limit(limit);
    }
    /// [`call`](Self::call) without an executor, on this thread. Handlers and
    /// layers that are synchronous run on it too and need no worker, as with
    /// [`SyncNext::run`]. [`Request::build`] makes a request for it, and
    /// [`Reply::write_to`] gets the body of the reply on the same terms.
    /// A request timeout layer cannot interrupt inline work. It returns
    /// a 500 with `crate::InvalidSetting::RequestTimeoutWithoutTokio`.
    pub fn call_blocking(&self, mut req: Request) -> Reply {
        req.restrict_to_blocking();
        scoped(|leave| block_on(self.serve(req, leave)))
    }
}
