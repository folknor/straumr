use super::{Params, Reply, Request, Route, Routes, Threads, sync};
use crate::{Response, UsageError, router::is_path};
use std::{borrow::Cow, future::Future};

use super::Task;
type Rewrite = Box<dyn for<'a> Fn(&'a str) -> Cow<'a, str> + Send + Sync>;
pub use crate::issues::RewriteError;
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
                Reply::application(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
            }
        }
    }
}
mod dispatch;
mod exchange;
mod outer;
#[cfg(feature = "tokio")]
mod timeout;
use dispatch::Matched;
pub use dispatch::Next;

/// An application: [`Routes`], with the settings and layers for all of its requests.
/// A server or [`call`](Self::call) runs it.
#[derive(Default)]
pub struct App {
    /// Its layers are those of the app, which see the misses as well.
    pub routes: Routes,
    rewrites: Vec<Rewrite>,
    pub(super) outer: outer::Outer,
    pub(super) workers: sync::Permits,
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
        self.outer.cors = Some(super::cors::Cors::PERMISSIVE);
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
    /// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::blocking(|_| FinalStatus::NO_CONTENT));
    /// app.routes.add(Method::POST, "/news", BodyLimit(9), straumr_server::web::Handler::blocking(|_| FinalStatus::CREATED));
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
    /// reason in [`Reply::outcome`].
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
                crate::exchange::expectation_refusal(&head, req.unknown_expectations)
                    .map(|response| Miss::Answer(Box::new(response)))
            };
            let upload = req.content().answer();
            let pass = match self.outer.begin(&req, refusal.is_none()) {
                Ok(pass) => pass,
                Err(reply) => {
                    return match upload.finish(reply) {
                        Ok(reply) => reply,
                        Err(task) => task.await,
                    };
                }
            };
            let matched = refusal.map_or_else(|| self.dispatch(&req), Err);
            let next = Next::new(
                self.routes.layers.clone(),
                matched,
                leave,
                #[cfg(feature = "tokio")]
                req.info().clocks.clock().clone(),
                sync::Offload {
                    workers: sync::Workers {
                        permits: self.workers.clone(),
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
            let reply = match upload.finish(reply) {
                Ok(reply) => reply,
                Err(task) => task.await,
            };
            pass.finish(reply)
        }
    }
    pub(super) fn decorate(&self, reply: Reply) -> Reply {
        self.outer.decorate(reply)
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

#[cfg(test)]
mod tests;
