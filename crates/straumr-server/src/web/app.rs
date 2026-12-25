use super::{Params, Reply, Request, Threads, cors, sync};
use crate::{BodyLimit, Response, events::Whose, router::Router};
use std::{future::Future, pin::Pin, sync::Arc};

pub(super) type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Handler = Arc<dyn Fn(Request, sync::Leave, Whose) -> Task<Reply> + Send + Sync>;
type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;
/// The remainder of the middleware chain. The first registered layer runs first.
pub struct Next {
    layers: std::vec::IntoIter<Layer>,
    handler: Handler,
    /// Of the route that was found, for every body on its way there.
    limit: Option<BodyLimit>,
    /// Where the rest of the chain may block. It belongs to the chain and not
    /// to the request, which a layer may replace, or give to another app with
    /// a limit of its own.
    pub(super) leave: sync::Leave,
    /// Where a synchronous body of the reply runs if somebody has to start it
    /// on a worker. It belongs to the chain for the same reason.
    pub(super) offload: sync::Offload,
}
impl Next {
    /// If the upload has failed by the time the reply is there, that has the
    /// status the client is going to get, unless a layer further out makes
    /// another, was given another upload that has failed itself, or the reply
    /// turns out to be one that cannot be sent. See
    /// [`Reply::upload_failure`].
    ///
    /// The request may be another one than the layer was given. Its body is held
    /// to the limit of the route all the same, see [`App::route`].
    pub fn run(mut self, mut req: Request) -> impl Future<Output = Reply> + Send {
        // The request moves into the boxed task now, so the returned future
        // holds a pointer rather than a second copy of the request.
        let upload = Arc::clone(&req.body.state);
        // The only way in for any body, be it the first or one that a layer has
        // put in its place. One that was let in before is so again.
        if let Some(limit) = self.limit
            && req.body.enter(limit).is_err()
        {
            // Logging and request taps also see this. No layer may demand an
            // upload we refused, and whatever they pass on instead, the
            // handler is out of reach.
            req.body.refuse();
            let refused = Arc::downgrade(&upload);
            self.handler = Arc::new(move |_, _, _| {
                let refused = std::sync::Weak::clone(&refused);
                Box::pin(async move { Reply::too_large(refused) })
            });
        }
        // A layer may have chosen other threads, or replaced the request with
        // one that has none.
        match &req.threads {
            Some(threads) => self.offload.threads = threads.clone(),
            None => req.threads = Some(self.offload.threads.clone()),
        }
        let (task, offload) = match self.layers.next() {
            Some(layer) => {
                let offload = self.offload.clone();
                (layer(req, self), offload)
            }
            None => (
                (self.handler)(req, self.leave, self.offload.whose.clone()),
                self.offload,
            ),
        };
        async move {
            let mut reply = task.await;
            // Before any layer sees it, since one may start the body itself.
            reply.attach(offload);
            let failure = upload.failure().cloned();
            match reply.settled(upload, failure) {
                Ok(reply) => reply,
                Err(task) => task.await,
            }
        }
    }
}
pub(super) struct RouteEntry {
    pub(super) limit: BodyLimit,
    pub(super) handler: Handler,
}
#[derive(Default)]
pub struct App {
    pub(super) routes: Router<RouteEntry>,
    pub(super) layers: Vec<Layer>,
    cors: bool,
    #[cfg(feature = "tokio")]
    pub(super) needs_tokio_time: bool,
    #[cfg(feature = "compression")]
    pub(super) compression: Option<super::Compression>,
    pub(super) workers: Arc<sync::Workers>,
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
    pub fn permissive_cors(&mut self) {
        self.cors = true;
    }
    pub fn layer<F>(&mut self, layer: impl Fn(Request, Next) -> F + Send + Sync + 'static)
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.layers.push(Arc::new(move |req, next| {
            let layer = layer(req, next);
            Box::pin(async move { layer.await.into() })
        }));
    }
    /// Register a method and raw path with optional :param and final *rest.
    /// Capture shared state in the closure. A duplicate route shape is a
    /// configuration error.
    ///
    /// Neither the handler nor a layer on the way to it gets more than `limit`
    /// decoded bytes of a body. That holds for one that a layer has put in the
    /// place of the client's as well. It counts from the first byte, so what a
    /// layer or another app has read counts too. One that is known to be longer is
    /// taken away before the next layer runs, and a 413 stands in for the handler.
    /// The layers see that, and may answer otherwise.
    ///
    /// An upload that is passed on to another app with [`call`](Self::call), also
    /// in a request made for that, takes its limits along, so the narrowest of
    /// all its routes applies. Bytes that were read and put into a new
    /// [`Body`](super::Body) are a new one.
    ///
    /// A body knows the length that it came with. The `content-length` that a
    /// handler finds in the head may be that of another one, after a layer or in a
    /// request made by hand, and need not be within the limit.
    ///
    /// The handler returns a [`Response`], a [`Reply`], or a [`Result`] of one
    /// with an [`io::Error`](std::io::Error) or a
    /// [`BodyError`](crate::BodyError), so `?` works.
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
    ) where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        if let Err(error) = self.try_route(method, path, limit, handler) {
            panic!("{error}");
        }
    }

    /// Like [`route`](Self::route), returning the registration error on failure.
    pub fn try_route<F>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) -> Result<(), crate::router::RouteError>
    where
        F: Future<Output: Into<Reply>> + Send + 'static,
    {
        self.routes.try_insert(
            method,
            path,
            RouteEntry {
                limit,
                handler: Arc::new(move |req, _, _| {
                    let handler = handler(req);
                    Box::pin(async move { handler.await.into() })
                }),
            },
        )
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
    pub fn call(&self, req: Request) -> impl Future<Output = Reply> + Send {
        self.serve(req, sync::Leave::default())
    }
    /// A call whose synchronous code may run wherever `leave` holds.
    pub(super) async fn serve(&self, mut req: Request, leave: sync::Leave) -> Reply {
        let head = req.head.view();
        let refusal = crate::exchange::expectation_refusal(&head, req.route_unknown_expectations);
        // The head goes to the layers.
        #[cfg(feature = "compression")]
        let compression = self
            .compression
            .as_ref()
            .map(|options| (super::coding::Preferences::of(&head), options));
        let upload = Arc::clone(&req.body.state);
        if refusal.is_none()
            && self.cors
            && let Some(reply) = cors::preflight(&head)
        {
            let failure = upload.answer();
            return match Reply::from(reply).settled(upload, failure) {
                Ok(reply) => reply,
                Err(task) => task.await,
            };
        }
        let (handler, limit): (Handler, _) =
            match refusal.map_or_else(|| self.dispatch(&mut req), |r| Err(Box::new(r))) {
                Ok((handler, limit)) => (handler, Some(limit)),
                Err(response) => {
                    // A nested call may still carry the outer route's captures.
                    req.params = Params::default();
                    // Logging and request taps also see misses. No layer may
                    // demand an upload we refused at its head.
                    req.body.refuse();
                    let miss = move |_, _, _| -> Task<Reply> {
                        let response = (*response).clone();
                        Box::pin(async move { response.into() })
                    };
                    (Arc::new(miss), None)
                }
            };
        let next = Next {
            layers: self.layers.clone().into_iter(),
            handler,
            limit,
            leave,
            offload: sync::Offload {
                workers: Arc::clone(&self.workers),
                threads: req.threads.clone().unwrap_or_else(Threads::shared),
                whose: req.whose(),
                ambient: sync::Ambient::here(),
            },
        };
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
        self.decorate(reply)
    }
    pub(super) fn decorate(&self, mut reply: Reply) -> Reply {
        if self.cors {
            reply.response = cors::permissive_origin(reply.response).header("vary", "Origin");
        }
        reply
    }
    fn dispatch(&self, req: &mut Request) -> Result<(Handler, BodyLimit), Box<Response>> {
        let head = req.head.view();
        if head.header("content-encoding").is_some() {
            return Err(Box::new(Response::new(
                crate::FinalStatus::UNSUPPORTED_MEDIA_TYPE,
            )));
        }
        let matched = self.routes.resolve(&head).map_err(Box::new)?;
        let RouteEntry { limit, handler } = matched.value;
        req.params = Params::from_captures(matched.params);
        Ok((std::sync::Arc::clone(handler), *limit))
    }
}
