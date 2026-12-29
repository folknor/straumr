//! The layer cursors and the terminal action for one dispatch.
use super::{Miss, Params, Reply, Request, Route, Task, sync};
use crate::{
    BodyError, BodyLimit,
    exchange::UploadState,
    web::routes::{CodingPolicy, Handler, Layer, Layers},
};
use std::sync::{Arc, Weak};

pub(super) struct Matched {
    pub(super) params: Params,
    pub(super) route: Route,
}

struct Cursor {
    layers: Layers,
    at: usize,
}
impl Cursor {
    fn new(layers: Layers) -> Self {
        Self { layers, at: 0 }
    }
    fn next(&mut self) -> Option<Layer> {
        let layer = self.layers.get(self.at)?;
        self.at += 1;
        Some(layer)
    }
}

enum Endpoint {
    Matched {
        limit: BodyLimit,
        collection: Arc<crate::web::CollectionLimits>,
        layers: Cursor,
        action: Action,
    },
    Miss(Miss),
}
enum Action {
    Call {
        handler: Handler,
        coding: CodingPolicy,
    },
    TooLarge(Weak<UploadState>),
}
impl Endpoint {
    fn next(&mut self) -> Option<Layer> {
        match self {
            Self::Matched { layers, .. } => layers.next(),
            Self::Miss(_) => None,
        }
    }

    fn call(self, req: Request, leave: sync::Leave, offload: &sync::Offload) -> Task<Reply> {
        let reply = match self {
            Self::Miss(miss) => miss.reply(),
            Self::Matched { action, .. } => match action {
                Action::TooLarge(upload) => Reply::too_large(upload),
                Action::Call { handler, coding } => {
                    // A layer may have decoded the upload.
                    if matches!(coding, CodingPolicy::Any)
                        || req.body.is_empty()
                        || !crate::web::is_coded(&req.head.view())
                    {
                        return handler(req, leave, offload);
                    }
                    BodyError::UnsupportedCoding.into()
                }
            },
        };
        drop(req);
        Box::pin(async move { reply })
    }
}

/// The remainder of the middleware chain: the layers of the app, those of each set
/// that the route is in from the outermost to the innermost, those of the route, and
/// its handler. In each of these the first registered layer runs first.
///
/// It keeps layers that have run alive as well: what one of the app has captured until
/// the last of the app has run, and what one of a set or the route has until this is gone.
pub struct Next {
    layers: Cursor,
    endpoint: Endpoint,
    /// Where the rest of the chain may block. It belongs to the chain and not
    /// to the request, which a layer may replace, or give to another app with
    /// a limit of its own.
    pub(in crate::web) leave: sync::Leave,
    /// A replacement request must not upgrade the driver's capabilities.
    pub(in crate::web) blocking: bool,
    /// That of the driver, whatever a layer has made of the request's.
    #[cfg(feature = "tokio")]
    pub(in crate::web) clock: Arc<dyn straumr_time::Clock>,
    /// Where a synchronous body of the reply runs if somebody has to start it
    /// on a worker. It belongs to the chain for the same reason.
    pub(in crate::web) offload: sync::Offload,
}
impl Next {
    pub(super) fn new(
        app: Layers,
        matched: Result<Matched, Miss>,
        leave: sync::Leave,
        #[cfg(feature = "tokio")] clock: Arc<dyn straumr_time::Clock>,
        offload: sync::Offload,
        req: &mut Request,
    ) -> Self {
        let endpoint = match matched {
            Ok(Matched {
                params,
                route:
                    Route {
                        limit,
                        collection,
                        layers,
                        handler,
                        coding,
                    },
            }) => {
                req.params = params;
                Endpoint::Matched {
                    limit,
                    collection,
                    layers: Cursor::new(layers),
                    action: Action::Call { handler, coding },
                }
            }
            Err(miss) => {
                // Nested calls may still carry the outer route's captures.
                req.params = Params::default();
                req.body.refuse();
                Endpoint::Miss(miss)
            }
        };
        Self {
            blocking: req.blocking(),
            layers: Cursor::new(app),
            endpoint,
            leave,
            #[cfg(feature = "tokio")]
            clock,
            offload,
        }
    }

    /// If the upload has failed by the time the reply is there, that has the
    /// status the client is going to get, unless a layer further out makes
    /// another, was given another upload that has failed itself, or the reply
    /// turns out to be one that cannot be sent. See
    /// [`Reply::upload_failure`].
    ///
    /// The request may be another one than the layer was given. Its body is held
    /// to the limit of the route all the same, see [`super::App::route`].
    pub fn run(mut self, mut req: Request) -> impl Future<Output = Reply> + Send {
        // The request moves into the boxed task now, so the returned future
        // holds a pointer rather than a second copy of the request.
        self.blocking |= req.blocking();
        if self.blocking {
            req.restrict_to_blocking();
        }
        let upload = Arc::clone(&req.body.state);
        // The only way in for any body, be it the first or one that a layer has
        // put in its place. One that was let in before is so again.
        if let Endpoint::Matched {
            limit,
            collection,
            action,
            ..
        } = &mut self.endpoint
        {
            req.body.set_collection(collection);
            if req.body.enter(*limit).is_err() {
                // Logging and request taps also see this. No layer may demand an
                // upload we refused, and whatever they pass on instead, the
                // handler is out of reach.
                req.body.refuse();
                *action = Action::TooLarge(Arc::downgrade(&upload));
            }
        }
        // A layer may have chosen other threads, or replaced the request with
        // one that has none.
        match &req.threads {
            Some(threads) => self.offload.workers.threads = threads.clone(),
            None => req.threads = Some(self.offload.workers.threads.clone()),
        }
        let (task, offload) = match self.layers.next().or_else(|| self.endpoint.next()) {
            Some(layer) => {
                let offload = self.offload.clone();
                (layer(req, self), offload)
            }
            None => {
                let task = self.endpoint.call(req, self.leave, &self.offload);
                (task, self.offload)
            }
        };
        async move {
            let mut reply = task.await;
            // Before any layer sees it, since one may start the body itself.
            // And one that turns this into a page of its own must not hide that there was no
            // room.
            reply.report_refusal(&offload.whose);
            reply.attach(offload);
            let failure = upload.failure().cloned();
            match reply.settled(upload, failure) {
                Ok(reply) => reply,
                Err(task) => task.await,
            }
        }
    }
}
