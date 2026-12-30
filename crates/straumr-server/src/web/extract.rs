//! Handlers whose arguments say what they need of the request.
//!
//! [`typed`] turns such an async function into one for [`App::route`](super::App::route),
//! and [`typed_blocking`] a plain one into one for
//! [`App::blocking_route`](super::App::blocking_route) and
//! [`App::sync_route`](super::App::sync_route). Those of [`Routes`](super::Routes) take
//! them as well.
//!
//! ```
//! # #[cfg(feature = "json")] {
//! use std::sync::Arc;
//! use straumr_server::{BodyError, BodyLimit, FinalStatus, Method};
//! use straumr_server::web::{App, NoValue, Reply, Request, headers};
//! use straumr_server::web::extract::{FromRequestParts, Json, Parts, Path, State, typed};
//!
//! struct Shop { names: Vec<String> }
//!
//! /// Attached by a layer of the application.
//! #[derive(Clone)]
//! struct Claims { user: String }
//!
//! /// An argument of your own.
//! struct User(String);
//! impl<S: Sync> FromRequestParts<S> for User {
//!     type Rejection = NoValue;
//!     async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, NoValue> {
//!         Ok(Self(parts.values.get::<Claims>()?.user.clone()))
//!     }
//! }
//!
//! async fn rename(
//!     State(shop): State<Arc<Shop>>,
//!     User(user): User,
//!     Path(id): Path<usize>,
//!     // With the `Result` it is up to the handler what to say to bad JSON.
//!     name: Result<Json<String>, BodyError>,
//! ) -> Result<Json<String>, FinalStatus> {
//!     let old = shop.names.get(id).ok_or(FinalStatus::NOT_FOUND)?;
//!     match name {
//!         Ok(Json(new)) => Ok(Json(format!("{user} calls {old} {new}"))),
//!         Err(BodyError::Content(error)) if !error.is_malformed() => {
//!             Err(FinalStatus::CONFLICT)
//!         }
//!         Err(_) => Err(FinalStatus::BAD_REQUEST),
//!     }
//! }
//!
//! let shop = Arc::new(Shop { names: vec!["tea".into()] });
//! let mut app = App::default();
//! app.route(Method::PUT, "/goods/:id", BodyLimit(1 << 16), typed(&shop, rename))
//!     .layer(|mut req, next| async move {
//!         if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
//!             return reply;
//!         }
//!         req.values.insert(Claims { user: "eve".into() });
//!         next.run(req).await
//!     });
//!
//! let put = |path, body: &str| -> Reply {
//!     let request = Request::build(Method::PUT, path).header("host", "localhost");
//!     let request = request.header("content-type", "application/json");
//!     app.call_blocking(request.header("authorization", "Bearer secret").body(body).unwrap())
//! };
//! let reply = put("/goods/0", "\"chai\"");
//! assert_eq!(reply.body_bytes(), Some(&b"\"eve calls tea chai\""[..]));
//! assert_eq!(put("/goods/0", "7").response().status(), 409);
//! assert_eq!(put("/goods/0", "\"").response().status(), 400);
//! assert_eq!(put("/goods/tea", "\"chai\"").response().status(), 400);
//! # }
//! ```
//!
//! # Arguments
//!
//! There can be twelve. Each is a [`FromRequestParts`], and the last can be a
//! [`FromRequest`] instead, which gets all of the request and so the body. They are made
//! from left to right, so put a check of who is asking before whatever is not to happen
//! without it. The first that fails answers, by its `Rejection`, and neither the arguments
//! behind it nor the handler run. A [`Result`] of an argument and its `Rejection` never
//! fails: the handler gets what there is, and the arguments behind it are made all the
//! same, a body received.
//!
//! | Argument | What it is | If it fails |
//! |---|---|---|
//! | [`State<S>`](State) | a clone of the state | |
//! | [`Path<T>`](Path) | the captures of the route | 400 for the content, 500 for the route (see [`PathError`]) |
//! | `Query<T>` (`form`) | the query | 400 |
//! | [`Extension<T>`](Extension) | a clone of a value that a layer has attached | 500 |
//! | [`OwnedRequestHead`], [`ContextInfo`], [`Peer`] | a copy of that of the request | |
//! | `Json<T>` (`json`) | the body, last | [`BodyError::status`](crate::BodyError::status) |
//! | `Form<T>` (`form`) | the body, last | [`BodyError::status`](crate::BodyError::status) |
//! | `Multipart` (`multipart`) | the body as a form with the route's multipart limits, last | 415 or 400 |
//! | [`Body`] | the body, still to be read, last | |
//! | [`Request`] | all of it, last | |
//!
//! Bodies have no limit but the [`BodyLimit`](crate::BodyLimit) of the route. One that is
//! declared to be longer is refused before the handler is called, so a `Result` does not get to
//! see that, and only a layer can put the 413 into words of its own. A `Result` gets the
//! [`TooLarge`](crate::BodyError::TooLarge) of one that turns out to be longer as it is
//! read. As with any failed upload, the handler's answer to that is sent if it is a buffered
//! 4xx or 5xx.
//!
//! What a handler has not asked for is dropped before it starts, the body included.
//!
//! # Synchronous handlers
//!
//! With [`typed_blocking`] the arguments are made where the handler runs, on a thread that may
//! block. So the code behind them may block there too, and what awaits holds the
//! thread up for as long. In an async route it must not block. The place of a
//! [`sync_route`](super::App::sync_route) is taken before. Nobody can interrupt that thread:
//! if the time of the request is up, or its client has left, while an argument is made, the
//! handler runs all the same once it is there.
//!
//! [`App::collected_route`](super::App::collected_route) has received the body by the time
//! it calls. Give it back to the request for a handler that wants it as an argument:
//!
//! ```
//! # #[cfg(feature = "json")] {
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Method, web::{App, Concurrency}};
//! use straumr_server::web::extract::{Json, typed_blocking};
//!
//! let sum = typed_blocking(&(), |Json(numbers): Json<Vec<u32>>| Json(numbers.iter().sum::<u32>()));
//! let few = Concurrency::new(4).queue(64, straumr_server::Timeout::After(Duration::from_secs(10)));
//! let mut app = App::default();
//! app.collected_route(Method::POST, "/sum", BodyLimit(1 << 20), &few, move |mut req, body| {
//!     req.replace_content(body,None).unwrap();
//!     sum(req)
//! });
//! # }
//! ```
use super::{Body, ContextInfo, NoValue, Params, Reply, Request, Task, Values};
use crate::{OwnedRequestHead, Peer};
use futures_lite::future::block_on;
use std::{any::Any, convert::Infallible, sync::Arc};

mod path;

// Extracted data and application state may both contain credentials.
macro_rules! opaque_extractors {
    ($($(#[$attr:meta])* $name:ident),+) => {
        $($(#[$attr])*
        impl<T> std::fmt::Debug for $name<T> {
            fn fmt(&self,f:&mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name),"(..)"))
            }
        })+

        #[test]
        fn extractor_debug_omits_values() {
            $($(#[$attr])*
            {
                let value = $name("private-marker");
                assert!(!format!("{value:?} {value:#?}").contains("private-marker"));
            })+
        }
    }
}

opaque_extractors!(
    State,
    Extension,
    Path,
    #[cfg(feature = "form")]
    Query,
    #[cfg(feature = "form")]
    Form,
    #[cfg(feature = "json")]
    Json
);
pub use path::{Path, PathError, TypeName};

/// A request without its body, from [`Request::parts`].
///
/// [`Values`] is not [`Sync`], so an async function of your own that holds a `&Parts` over an
/// `await` cannot be sent to another thread. Pass on what it needs, such as `parts.head`, or
/// clone the value first. A `&mut Parts` can be held.
#[non_exhaustive]
pub struct Parts<'a> {
    pub head: &'a OwnedRequestHead,
    pub info: &'a ContextInfo,
    pub params: &'a Params,
    /// What layers have attached. What an argument attaches is there for those behind it.
    pub values: &'a mut Values,
}
/// An argument that needs no body. `S` is the state given to [`typed`], and an
/// argument that needs something of it asks for that with a bound, such as
/// `S: AsRef<Database> + Sync`.
///
/// Write it as an `async fn`, also if it awaits nothing. A type can have this or
/// [`FromRequest`]. With both, the compiler does not know which one is meant.
pub trait FromRequestParts<S>: Sized {
    /// The answer if there is no such argument.
    type Rejection: Into<Reply>;
    fn from_request_parts(
        parts: &mut Parts<'_>,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send;
}

/// An argument that takes the whole request, for its body. It is the last one, see
/// [`FromRequestParts`] for any other.
///
/// ```
/// # #[cfg(feature = "json")] {
/// use straumr_server::{BodyError, FinalStatus, web::{Reply, Request}};
/// use straumr_server::web::extract::{FromRequest, Json};
///
/// trait Check { fn is_good(&self) -> bool; }
///
/// /// JSON that has passed a check of its own.
/// struct Checked<T>(T);
/// impl<S: Sync, T: serde::de::DeserializeOwned + Check> FromRequest<S> for Checked<T> {
///     type Rejection = Reply;
///     async fn from_request(req: Request, state: &S) -> Result<Self, Reply> {
///         let Json(value) = Json::<T>::from_request(req, state).await?;
///         if value.is_good() { Ok(Self(value)) } else { Err(FinalStatus::CONFLICT.into()) }
///     }
/// }
/// # }
/// ```
pub trait FromRequest<S>: Sized {
    /// The answer if there is no such argument.
    type Rejection: Into<Reply>;
    fn from_request(
        req: Request,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send;
    /// The same for a synchronous handler, on a thread that may block. Unless you write
    /// it, it waits for the other one. That is right for any argument, but for HTTP/1.1 on
    /// [`blocking::Server`](super::blocking::Server) a body that is awaited needs one more
    /// thread, which waits for the client.
    fn from_request_blocking(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        block_on(Self::from_request(req, state))
    }
}

/// An async handler for [`route`](super::App::route), from a function of [typed
/// arguments](self). It is given a clone of `state`, which is most often an [`Arc`]. A handler
/// that needs none has `&()`.
///
/// Each handler can have another state. In a closure the types of the arguments have to be
/// written out.
pub fn typed<S, A, H: Handler<S, A>>(
    state: &S,
    handler: H,
) -> impl Fn(Request) -> Task<Reply> + Send + Sync + 'static + use<S, A, H>
where
    S: Clone + Send + Sync + 'static,
{
    let shared = Arc::new((state.clone(), handler));
    move |req| H::call(Arc::clone(&shared), req)
}
/// [`typed`] for a synchronous handler, in a [`blocking_route`](super::App::blocking_route) or
/// a [`sync_route`](super::App::sync_route).
pub fn typed_blocking<S, A, H: BlockingHandler<S, A>>(
    state: &S,
    handler: H,
) -> impl Fn(Request) -> Reply + Send + Sync + 'static + use<S, A, H>
where
    S: Clone + Send + Sync + 'static,
{
    let state = state.clone();
    move |req| handler.call(req, &state)
}

/// What [`typed`] takes: an async function of up to twelve [arguments](self) that returns
/// what turns into a [`Reply`], as any handler does. `A` stands for the arguments and is found
/// by the compiler.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is no typed handler for the state `{S}`",
    note = "every argument has to be a `FromRequestParts<{S}>` and `Send`, but for the last, which can be a `FromRequest<{S}>`",
    note = "it has to be async and `Send`, and return what turns into a `Reply`, or a `Result` of two such types"
)]
pub trait Handler<S, A>: Send + Sync + 'static {
    #[doc(hidden)]
    fn call(shared: Arc<(S, Self)>, req: Request) -> Task<Reply>
    where
        Self: Sized;
}
/// What [`typed_blocking`] takes: the same as a plain function.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is no typed synchronous handler for the state `{S}`",
    note = "every argument has to be a `FromRequestParts<{S}>`, but for the last, which can be a `FromRequest<{S}>`",
    note = "it has to return what turns into a `Reply`, or a `Result` of two such types"
)]
pub trait BlockingHandler<S, A>: Send + Sync + 'static {
    #[doc(hidden)]
    fn call(&self, req: Request, state: &S) -> Reply;
}

/// The arguments of a handler that has none for the body.
#[doc(hidden)]
pub struct NoBody<A>(A);
/// Those of one whose last gets the request.
#[doc(hidden)]
pub struct WithBody<A>(A);

macro_rules! handlers {
    ($($arg:ident)*) => {
        handlers!(@one NoBody ($($arg)*) ());
        handlers!(@last () $($arg)*);
    };
    // With the last one apart.
    (@last ($($arg:ident)*)) => {};
    (@last ($($arg:ident)*) $last:ident) => {
        handlers!(@one WithBody ($($arg)*) ($last));
    };
    (@last ($($arg:ident)*) $next:ident $($more:ident)+) => {
        handlers!(@last ($($arg)* $next) $($more)+);
    };
    (@one $kind:ident ($($arg:ident)*) ($($last:ident)?)) => {
        // An argument is named after its type, and not every handler has one.
        #[allow(non_snake_case, unused_mut, unused_variables)]
        impl<S, H, F, $($arg,)* $($last)?> Handler<S, $kind<($($arg,)* $($last,)?)>> for H
        where
            S: Send + Sync + 'static,
            H: Fn($($arg,)* $($last)?) -> F + Send + Sync + 'static,
            F: Future<Output: Into<Reply>> + Send + 'static,
            $($arg: FromRequestParts<S> + Send,)*
            $($last: FromRequest<S> + Send,)?
        {
            fn call(shared: Arc<(S, Self)>, mut req: Request) -> Task<Reply> {
                Box::pin(async move {
                    let (state, handler) = &*shared;
                    let mut parts = req.parts();
                    $(let $arg = match $arg::from_request_parts(&mut parts, state).await {
                        Ok(arg) => arg,
                        Err(rejection) => return rejection.into(),
                    };)*
                    handlers!(@body req $(state $last)?);
                    handler($($arg,)* $($last)?).await.into()
                })
            }
        }
        // An argument is named after its type, and not every handler has one.
        #[allow(non_snake_case, unused_mut, unused_variables)]
        impl<S, H, R, $($arg,)* $($last)?> BlockingHandler<S, $kind<($($arg,)* $($last,)?)>> for H
        where
            H: Fn($($arg,)* $($last)?) -> R + Send + Sync + 'static,
            R: Into<Reply>,
            $($arg: FromRequestParts<S>,)*
            $($last: FromRequest<S>,)?
        {
            fn call(&self, mut req: Request, state: &S) -> Reply {
                let mut parts = req.parts();
                $(let $arg = match block_on($arg::from_request_parts(&mut parts, state)) {
                    Ok(arg) => arg,
                    Err(rejection) => return rejection.into(),
                };)*
                handlers!(@body_blocking req $(state $last)?);
                self($($arg,)* $($last)?).into()
            }
        }
    };
    // Whoever does not ask for it does not keep the upload waiting either.
    (@body $req:ident) => { drop($req); };
    (@body $req:ident $state:ident $last:ident) => {
        let $last = match $last::from_request($req, $state).await {
            Ok(arg) => arg,
            Err(rejection) => return rejection.into(),
        };
    };
    (@body_blocking $req:ident) => { drop($req); };
    (@body_blocking $req:ident $state:ident $last:ident) => {
        let $last = match $last::from_request_blocking($req, $state) {
            Ok(arg) => arg,
            Err(rejection) => return rejection.into(),
        };
    };
}
handlers!();
handlers!(A1);
handlers!(A1 A2);
handlers!(A1 A2 A3);
handlers!(A1 A2 A3 A4);
handlers!(A1 A2 A3 A4 A5);
handlers!(A1 A2 A3 A4 A5 A6);
handlers!(A1 A2 A3 A4 A5 A6 A7);
handlers!(A1 A2 A3 A4 A5 A6 A7 A8);
handlers!(A1 A2 A3 A4 A5 A6 A7 A8 A9);
handlers!(A1 A2 A3 A4 A5 A6 A7 A8 A9 A10);
handlers!(A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11);
handlers!(A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11 A12);

/// The handler gets the failure in place of the answer to it.
impl<S: Sync, T: FromRequestParts<S>> FromRequestParts<S> for Result<T, T::Rejection> {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts<'_>, state: &S) -> Result<Self, Infallible> {
        Ok(T::from_request_parts(parts, state).await)
    }
}
/// The handler gets the failure in place of the answer to it.
impl<S: Sync, T: FromRequest<S>> FromRequest<S> for Result<T, T::Rejection> {
    type Rejection = Infallible;
    async fn from_request(req: Request, state: &S) -> Result<Self, Infallible> {
        Ok(T::from_request(req, state).await)
    }
    fn from_request_blocking(req: Request, state: &S) -> Result<Self, Infallible> {
        Ok(T::from_request_blocking(req, state))
    }
}

/// A clone of the state that was given to [`typed`].
#[derive(Clone, Copy)]
pub struct State<S>(pub S);
impl<S: Clone + Send + Sync> FromRequestParts<S> for State<S> {
    type Rejection = Infallible;
    async fn from_request_parts(_: &mut Parts<'_>, state: &S) -> Result<Self, Infallible> {
        Ok(Self(state.clone()))
    }
}

/// A clone of the value of this type that a layer has attached to
/// [`Request::values`]. A missing one is a [`NoValue`], a 500.
#[derive(Clone, Copy)]
pub struct Extension<T>(pub T);
impl<S: Sync, T: Any + Clone + Send> FromRequestParts<S> for Extension<T> {
    type Rejection = NoValue;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, NoValue> {
        parts.values.get().cloned().map(Self)
    }
}

/// The query as a `T`, see [`Request::query`].
#[cfg(feature = "form")]
#[derive(Clone, Copy)]
pub struct Query<T>(pub T);
#[cfg(feature = "form")]
impl<S: Sync, T: serde::de::DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = crate::ContentError;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, crate::ContentError> {
        super::query(parts.head).map(Self)
    }
}

impl<S: Sync> FromRequestParts<S> for OwnedRequestHead {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, Infallible> {
        Ok(parts.head.clone())
    }
}
impl<S: Sync> FromRequestParts<S> for ContextInfo {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, Infallible> {
        Ok(parts.info.clone())
    }
}
impl<S: Sync> FromRequestParts<S> for Peer {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, Infallible> {
        Ok(parts.info.connection.peer)
    }
}

impl<S: Sync> FromRequest<S> for Request {
    type Rejection = Infallible;
    async fn from_request(req: Request, _: &S) -> Result<Self, Infallible> {
        Ok(req)
    }
}
impl<S: Sync> FromRequest<S> for Body {
    type Rejection = Infallible;
    async fn from_request(req: Request, _: &S) -> Result<Self, Infallible> {
        Ok(req.body())
    }
}

/// The body as JSON, see [`Request::json`], up to both route limits.
///
/// As a reply it is a 200 with this content. [`Reply::json`] has any other status. If the
/// value cannot be written that becomes a 500, with the reason in [`Reply::error`].
#[cfg(feature = "json")]
#[derive(Clone, Copy)]
pub struct Json<T>(pub T);
/// The body as a form in the encoding of a query, see [`Request::form`], up to both route limits.
#[cfg(feature = "form")]
#[derive(Clone, Copy)]
pub struct Form<T>(pub T);
#[cfg(any(feature = "json", feature = "form"))]
use super::decode::Decoder as _;
#[cfg(feature = "json")]
impl<S: Sync, T: serde::de::DeserializeOwned> FromRequest<S> for Json<T> {
    type Rejection = crate::BodyError;
    async fn from_request(mut req: Request, _: &S) -> Result<Self, crate::BodyError> {
        super::decode::Json
            .read(
                &mut req,
                super::body::Cap::Route,
                super::decode::Declaration::Declared,
            )
            .await
            .map(Self)
    }
    fn from_request_blocking(mut req: Request, _: &S) -> Result<Self, crate::BodyError> {
        super::decode::Json
            .blocking(
                &mut req,
                super::body::Cap::Route,
                super::decode::Declaration::Declared,
            )
            .map(Self)
    }
}
#[cfg(feature = "json")]
impl<T: serde::Serialize> From<Json<T>> for Reply {
    fn from(Json(value): Json<T>) -> Self {
        match Self::json(crate::FinalStatus::OK, &value) {
            Ok(reply) => reply,
            Err(error) => std::io::Error::other(error).into(),
        }
    }
}
#[cfg(feature = "form")]
impl<S: Sync, T: serde::de::DeserializeOwned> FromRequest<S> for Form<T> {
    type Rejection = crate::BodyError;
    async fn from_request(mut req: Request, _: &S) -> Result<Self, crate::BodyError> {
        super::decode::Form
            .read(
                &mut req,
                super::body::Cap::Route,
                super::decode::Declaration::Declared,
            )
            .await
            .map(Self)
    }
    fn from_request_blocking(mut req: Request, _: &S) -> Result<Self, crate::BodyError> {
        super::decode::Form
            .blocking(
                &mut req,
                super::body::Cap::Route,
                super::decode::Declaration::Declared,
            )
            .map(Self)
    }
}
/// With the route's [`CollectionLimits`](super::CollectionLimits). For others take the
/// [`Request`] and call [`Request::multipart`].
#[cfg(feature = "multipart")]
impl<S: Sync> FromRequest<S> for super::multipart::Multipart {
    type Rejection = crate::BodyError;
    async fn from_request(mut req: Request, _: &S) -> Result<Self, crate::BodyError> {
        req.open_multipart(None)
    }
}
