use super::{Params, Reply, ReplyBody, Request, Source, Threads, cors, sync};
use crate::{BodyLimit, Response, router::Router};
use std::{future::Future, pin::Pin, sync::Arc};

pub(super) type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Handler = Arc<dyn Fn(Request, sync::Leave) -> Task<Reply> + Send + Sync>;
type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;
/// The remainder of the middleware chain. The first registered layer runs first.
pub struct Next {
    layers: std::vec::IntoIter<Layer>,
    handler: Handler,
    /// Where the rest of the chain may block. It belongs to the chain and not
    /// to the request, which a layer may replace, or give to another app with
    /// a limit of its own.
    pub(super) leave: sync::Leave,
}
impl Next {
    pub fn run(mut self, req: Request) -> impl Future<Output = Reply> + Send {
        // The request moves into the boxed task now, so the returned future
        // holds a pointer rather than a second copy of the request.
        let upload = Arc::clone(&req.body.state);
        let task = match self.layers.next() {
            Some(layer) => layer(req, self),
            None => (self.handler)(req, self.leave),
        };
        async move {
            let mut reply = task.await;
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
                handler: Arc::new(move |req, _| Box::pin(handler(req))),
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
        let ambient = sync::Ambient::here();
        let head = req.head.view();
        let refusal = crate::exchange::expectation_refusal(&head, req.route_unknown_expectations);
        if refusal.is_none()
            && self.cors
            && let Some(reply) = cors::preflight(&head)
        {
            return reply.into();
        }
        let upload = Arc::clone(&req.body.state);
        let next =
            match refusal.map_or_else(|| self.dispatch(&mut req, leave), |r| Err(Box::new(r))) {
                Ok(next) => next,
                Err(response) => {
                    // Logging and request taps also see misses. No layer may
                    // demand an upload we refused at its head.
                    req.body.source = None;
                    Next {
                        layers: self.layers.clone().into_iter(),
                        handler: Arc::new(move |_, _| {
                            let response = (*response).clone();
                            Box::pin(async move { response.into() })
                        }),
                        leave,
                    }
                }
            };
        let info = req.info.clone();
        let threads = req.threads.clone();
        let mut reply = next.run(req).await;
        // Everything below, and the driver after it, sees the upload as it is
        // now, whoever still holds the body.
        upload.close();
        if let Some(failure) = upload.failure() {
            // Preserve only deliberate buffered error replies. An upload
            // failure always rules out reuse, streaming and handoff.
            match (&reply.body, reply.response.status().as_u16(), &reply.error) {
                (ReplyBody::Buffered, 400.., None) => {}
                _ => {
                    let error = reply.error.take();
                    reply = Response::new(failure.status()).into();
                    reply.error = error;
                }
            }
            reply.failure = Some(super::RequestFailure::Upload(failure.cause()));
            reply.response = reply.response.close();
        }
        if let ReplyBody::Stream(source) = &reply.body
            && !matches!(source, Source::Async(_))
            // A reply passed on from another app keeps that one's limit.
            && reply.offload.is_none()
        {
            reply.offload = Some(sync::Offload {
                workers: Arc::clone(&self.workers),
                threads: threads.unwrap_or_else(Threads::shared),
                info,
                ambient,
            });
        }
        self.decorate(reply)
    }
    pub(super) fn decorate(&self, mut reply: Reply) -> Reply {
        if self.cors {
            reply.response = cors::permissive_origin(reply.response).header("vary", "Origin");
        }
        reply
    }
    pub(super) fn dispatch(
        &self,
        req: &mut Request,
        leave: sync::Leave,
    ) -> Result<Next, Box<Response>> {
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
        Ok(Next {
            layers: self.layers.clone().into_iter(),
            handler: std::sync::Arc::clone(handler),
            leave,
        })
    }
}
