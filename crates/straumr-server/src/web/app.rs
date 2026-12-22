use super::{Params, Reply, Request, Threads, cors, sync};
use crate::{BodyLimit, Response, router::Router};
use std::{future::Future, pin::Pin, sync::Arc};

pub(super) type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Handler = Arc<dyn Fn(Request, sync::Leave, sync::Whose) -> Task<Reply> + Send + Sync>;
type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;
/// The remainder of the middleware chain. The first registered layer runs first.
pub struct Next {
    layers: std::vec::IntoIter<Layer>,
    handler: Handler,
    /// Where the rest of the chain may block. It belongs to the chain and not
    /// to the request, which a layer may replace, or give to another app with
    /// a limit of its own.
    pub(super) leave: sync::Leave,
    /// Where a synchronous body of the reply runs if somebody has to start it
    /// on a worker. It belongs to the chain for the same reason.
    pub(super) offload: sync::Offload,
}
impl Next {
    pub fn run(mut self, mut req: Request) -> impl Future<Output = Reply> + Send {
        // The request moves into the boxed task now, so the returned future
        // holds a pointer rather than a second copy of the request.
        let upload = Arc::clone(&req.body.state);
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
                (self.handler)(req, self.leave, self.offload.whose),
                self.offload,
            ),
        };
        async move {
            let mut reply = task.await;
            // Before any layer sees it, since one may start the body itself.
            reply.attach(offload);
            // Logging middleware runs before App::call makes its final override.
            if let Some(error) = upload.failure() {
                reply.failure = Some(super::RequestFailure::Upload(error.cause()));
            }
            reply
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
    pub(super) workers: Arc<sync::Workers>,
}
impl App {
    /// Allow all origins without credentials. Preflight bypasses application
    /// authentication. Actual requests still pass through the layers.
    pub fn permissive_cors(&mut self) {
        self.cors = true;
    }
    pub fn layer<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        layer: impl Fn(Request, Next) -> F + Send + Sync + 'static,
    ) {
        self.layers
            .push(Arc::new(move |req, next| Box::pin(layer(req, next))));
    }
    /// Register a method and raw path with optional :param and final *rest.
    /// Each request has its own decoded byte budget. Capture shared state
    /// in the closure. A duplicate route shape is a configuration error.
    pub fn route<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        method: crate::Method,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) {
        self.routes.insert_app(
            method,
            path,
            RouteEntry {
                limit,
                handler: Arc::new(move |req, _, _| Box::pin(handler(req))),
            },
        );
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
        if refusal.is_none()
            && self.cors
            && let Some(reply) = cors::preflight(&head)
        {
            return reply.into();
        }
        let upload = Arc::clone(&req.body.state);
        let handler: Handler =
            match refusal.map_or_else(|| self.dispatch(&mut req), |r| Err(Box::new(r))) {
                Ok(handler) => handler,
                Err(response) => {
                    // Logging and request taps also see misses. No layer may
                    // demand an upload we refused at its head.
                    req.body.refuse();
                    Arc::new(move |_, _, _| {
                        let response = (*response).clone();
                        Box::pin(async move { response.into() })
                    })
                }
            };
        let next = Next {
            layers: self.layers.clone().into_iter(),
            handler,
            leave,
            offload: sync::Offload {
                workers: Arc::clone(&self.workers),
                threads: req.threads.clone().unwrap_or_else(Threads::shared),
                whose: (&req.info).into(),
                ambient: sync::Ambient::here(),
            },
        };
        let mut reply = next.run(req).await;
        // Everything below, and the driver after it, sees the upload as it is
        // now, whoever still holds the body.
        upload.close();
        if let Some(failure) = upload.failure() {
            // Preserve only deliberate buffered error replies. An upload
            // failure always rules out reuse, streaming and handoff.
            let deliberate = reply.buffered()
                && reply.response.status().as_u16() >= 400
                && reply.error.is_none();
            // Such an answer cannot fail any more, so its filters are done
            // with here.
            let settled = if deliberate {
                reply.settle().await
            } else {
                reply.error.take().map_or(Ok(()), Err)
            };
            if !deliberate || settled.is_err() {
                reply = Response::new(failure.status()).into();
                reply.error = settled.err();
            }
            reply.failure = Some(super::RequestFailure::Upload(failure.cause()));
            reply.response = reply.response.close();
        }
        self.decorate(reply)
    }
    pub(super) fn decorate(&self, mut reply: Reply) -> Reply {
        if self.cors {
            reply.response = cors::permissive_origin(reply.response).header("vary", "Origin");
        }
        reply
    }
    fn dispatch(&self, req: &mut Request) -> Result<Handler, Box<Response>> {
        let head = req.head.view();
        if head.header("content-encoding").is_some() {
            return Err(Box::new(Response::new(
                crate::FinalStatus::UNSUPPORTED_MEDIA_TYPE,
            )));
        }
        let matched = self.routes.resolve(&head).map_err(Box::new)?;
        let RouteEntry { limit, handler } = matched.value;
        let budget = crate::exchange::BodyBudget::streaming(*limit);
        budget
            .admit(head.framing(), req.body.known)
            .map_err(|_| Box::new(Response::new(crate::FinalStatus::CONTENT_TOO_LARGE)))?;
        req.body.budget = budget;
        req.params = Params::from_captures(matched.params);
        Ok(std::sync::Arc::clone(handler))
    }
}
