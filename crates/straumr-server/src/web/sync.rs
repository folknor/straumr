//! Synchronous routes and layers.
use super::{App, Concurrency, Handler, Next, NoPlace, Reply, Request, Task, routes::Layer};
use crate::streaming::concurrency::Held;
use crate::streaming::sync::scoped;
pub(super) use crate::streaming::sync::{Ambient, Leave, Offload, Permits, Workers};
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
impl Handler {
    /// A route with a plain, blocking handler. It returns a [`Response`](crate::Response), a
    /// [`Reply`], or a [`Result`] of either with an [`io::Error`](std::io::Error) or a
    /// [`BodyError`](crate::BodyError), so `?` works.
    ///
    /// For HTTP/1.1 on [`blocking::Server`](super::blocking::Server) it runs on
    /// the connection's thread, unless a layer has moved the request away from
    /// it. HTTP/2 and the other drivers run it on a worker thread, up to
    /// [`max_workers`](App::max_workers) at once, and answer 503 beyond that.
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
    /// app.routes.add(straumr_server::Method::POST, "/greet", BodyLimit(64), straumr_server::web::Handler::blocking(greet));
    /// ```
    pub fn blocking<R: Into<Reply>>(
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Self {
        let handler = Arc::new(handler);
        Self::synchronous(move |workers, req, leave| {
            let handler = Arc::clone(&handler);
            workers.run(req, leave, move |req| handler(req).into())
        })
    }
    /// A [`Handler::blocking`](Self::blocking) under a [`Concurrency`] limit,
    /// on any driver. Routes given the same one share its places. A call that
    /// gets none is answered with 503. One that waits for its place has no
    /// thread on [`blocking::Server`](super::blocking::Server) and on Tokio,
    /// unless it is behind a [`sync_layer`](super::Routes::sync_layer), which holds its
    /// own.
    ///
    /// The place is taken before the handler starts and given back once it has
    /// returned, even if nobody waits for the reply any more. So it covers the
    /// upload that the handler reads, and a slow client can keep it for as long
    /// as `upload_timeout` and `upload_total` allow. If the handler needs all
    /// of a small upload anyway, [`Handler::collected_bytes`](Self::collected_bytes) is
    /// the better one. It does not cover the body of a streamed reply, or the
    /// time it takes to send one.
    ///
    /// Over HTTP/2 an upload whose call waits does not count against the window that
    /// all requests of its connection share, so that those that have places get
    /// theirs. It can take up as much memory as the window of its stream
    /// (`stream_window` of `Http2::limits`), and there are
    /// never more of these than the limit has places and lets wait.
    ///
    /// Offloaded calls also count against [`max_workers`](App::max_workers),
    /// for which nobody waits: there can be a 503 for want of a worker after the
    /// wait for the place.
    pub fn limited<R: Into<Reply>>(
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Self {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        Self::synchronous(move |workers, mut req, leave| {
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
    /// A [`Handler::limited`](Self::limited) whose upload is received before the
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
    /// place begins once all of the upload is there.
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Concurrency}};
    ///
    /// // Four at once, for both routes together. Another 64 wait for ten seconds.
    /// let queries = Concurrency::new(4).queue(64, straumr_server::Timeout::After(Duration::from_secs(10)));
    /// let mut app = App::default();
    /// for path in ["/query", "/batch"] {
    ///     app.routes.add(Method::POST, path, BodyLimit(1 << 20), straumr_server::web::Handler::collected_bytes(&queries, |_, body| {
    ///         Response::new(FinalStatus::OK).body(body)
    ///     }));
    /// }
    /// ```
    pub fn collected_bytes<R: Into<Reply>>(
        parallel: &Concurrency,
        handler: impl Fn(Request, Vec<u8>) -> R + Send + Sync + 'static,
    ) -> Self {
        let (parallel, handler) = (parallel.clone(), Arc::new(handler));
        Self::synchronous(move |workers, mut req, leave| {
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
    /// As [Self::collected_bytes], with the remaining bytes installed as
    /// a new body for a blocking handler, including typed extractors. The
    /// collection caps and coding declaration survive. The new body counts
    /// its own bytes from zero, even if a layer read a prefix.
    pub fn collected<R: Into<Reply>>(
        parallel: &Concurrency,
        handler: impl Fn(Request) -> R + Send + Sync + 'static,
    ) -> Self {
        Self::collected_bytes(parallel, move |mut req, data| {
            req.restore_collected(data);
            handler(req)
        })
    }
    fn synchronous<F: Future<Output = Reply> + Send + 'static>(
        call: impl Fn(Offload, Request, Leave) -> F + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(move |req, leave, offload| -> Task<Reply> {
            Box::pin(call(offload.clone(), req, leave))
        }))
    }
}
impl App {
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
