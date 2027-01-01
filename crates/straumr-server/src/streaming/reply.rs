mod handoff;
mod settlement;
mod source;
mod trailers;
use super::{
    MetadataOnly, NoValue, Refusal, SettledErrorTooLarge, Upgraded, Values, blocking,
    blocks::Owed,
    chunks::Chunks,
    filter::{Awaited, BodyFilter, BodyReader, Chain, Destination, Filtered, Work},
    producer::Outcome,
    sse, sync,
};
use crate::{
    BodyError, Bytes, Handoff, Head, Method, OutgoingBody, Response, failure::Failed,
    streaming::upload::UploadState,
};
use futures_lite::{AsyncRead, Stream, io::Cursor};
#[cfg(feature = "tokio")]
pub(crate) use handoff::TokioTakeover;
pub(crate) use handoff::{Opening, Takeover, Upgrade};
pub(crate) use settlement::Rejected;
pub(super) use settlement::{Decision, Trouble};
pub use settlement::{ReplyDecision, ReplyOutcome};
pub(super) use source::Source;
use source::pour;
pub(crate) use source::{Home, Origin, Producer, Reader, Streamed, SyncReader, run_empty};
use std::{
    any::Any,
    io::{self, Write as _},
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};
use straumr_http_core::fields::validate_trailer;
pub use trailers::Trailers;
pub(crate) use trailers::{CheckedTrailers, Closing, Pending};

// Each source owns its declaration. Filtering a promise can lose the
// length, but can never turn it into a source of bytes.
pub(crate) enum ReplyBody {
    Unsaid,
    Whole(Bytes, Origin),
    Promised(Option<u64>),
    Stream(Box<Streamed>),
    Upgrade(Box<Upgrade>),
}

impl ReplyBody {
    pub(super) fn offers_takeover(&self) -> bool {
        matches!(self, Self::Upgrade(_))
    }
    /// Give the takeover, if there is one, to the driver. One that it has no use for stays
    /// here until the failure has been reported.
    pub(super) fn transfer<T>(
        &mut self,
        accept: impl FnOnce(Upgrade) -> Result<T, Upgrade>,
    ) -> Result<Option<T>, crate::HandoffRefused> {
        match std::mem::replace(self, Self::Unsaid) {
            Self::Upgrade(upgrade) => match accept(*upgrade) {
                Ok(handoff) => Ok(Some(handoff)),
                Err(returned) => {
                    *self = Self::Upgrade(Box::new(returned));
                    Err(crate::HandoffRefused::WrongDriver)
                }
            },
            other => {
                *self = other;
                Ok(None)
            }
        }
    }
    pub(super) fn stream(&mut self) -> Option<&mut Streamed> {
        match self {
            Self::Stream(stream) => Some(stream),
            _ => None,
        }
    }
}

/// What few replies have.
#[derive(Default)]
struct Beside {
    write_timeout: Option<straumr_base::time::Timeout>,
    /// The default is none.
    trouble: Trouble,
    trailers: Option<Pending>,
    values: Values,
}
/// A buffered response, a stream, a representation length for HEAD or 304,
/// or a protocol handoff.
/// Use [Self::header] to add fields without replacing the body or its framing.
///
/// It is small enough for the error of a [`Result`], so a check can return its own
/// refusal:
///
/// ```
/// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Reply, Request, headers}};
///
/// fn authorized(req: &Request) -> Result<(), Reply> {
///     headers::require_bearer(&req.head(), b"secret")
/// }
/// let mut app = App::default();
/// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::future(|req| async move {
///     authorized(&req)?;
///     Ok::<_, Reply>(Response::text(FinalStatus::OK, "hello"))
/// }));
/// ```
pub struct Reply {
    response: crate::AnswerHead,
    body: ReplyBody,
    beside: Option<Box<Beside>>,
}
// Clippy warns of an `Err` from 128 bytes on, and all replies are moved around. A
// buffered one has no allocation of its own for that.
const _: () = assert!(size_of::<Reply>() < 128);
impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        let (head, body) = response.into_parts();
        Self::new(
            head,
            body.map_or(ReplyBody::Unsaid, |b| ReplyBody::Whole(b, Origin::Declared)),
        )
    }
}
impl From<Head> for Reply {
    fn from(head: Head) -> Self {
        Self::new(head.into(), ReplyBody::Unsaid)
    }
}
impl From<crate::FinalStatus> for Reply {
    fn from(status: crate::FinalStatus) -> Self {
        Response::new(status).into()
    }
}
/// A [`Response::new`] with this status.
impl From<crate::RefusalStatus> for Reply {
    fn from(status: crate::RefusalStatus) -> Self {
        Response::from(status).into()
    }
}
/// A [refusal](Refusal::of) gives a 503 with its reason in [`Reply::outcome`].
/// Otherwise a [body error](BodyError::of) gives its [status](BodyError::status)
/// and everything else a 500. Both keep the error in [`Reply::outcome`].
impl From<io::Error> for Reply {
    fn from(error: io::Error) -> Self {
        use crate::issues::HandlerError;
        match HandlerError::of(&error) {
            HandlerError::Refused(reason) => reason.into(),
            HandlerError::Body(body) => {
                if let Some(reason) = Refusal::upload(body) {
                    return reason.into();
                }
                Self::failed(body.response(), error)
            }
            _ => Self::application(error),
        }
    }
}
/// Its [status](BodyError::status). The [outcome](Reply::outcome) records
/// [a thread shortage](BodyError::NoThread) as a refusal and every other error as a failure. A
/// [`BodyError::UnsupportedCoding`] has `accept-encoding: identity` as well.
impl From<BodyError> for Reply {
    fn from(error: BodyError) -> Self {
        if let Some(reason) = Refusal::upload(&error) {
            return reason.into();
        }
        Self::failed(error.response(), error.into())
    }
}
impl From<std::convert::Infallible> for Reply {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}
impl<T: Into<Reply>, E: Into<Reply>> From<Result<T, E>> for Reply {
    fn from(result: Result<T, E>) -> Self {
        result.map_or_else(E::into, T::into)
    }
}
impl Reply {
    fn new(response: crate::AnswerHead, body: ReplyBody) -> Self {
        Self {
            response,
            body,
            beside: None,
        }
    }
    /// Override the transport write timeout for this reply alone.
    /// The allowance renews every 16 KiB, and with the next bytes once the client has taken all there
    /// was, as [`TransportConfig::write_timeout`](crate::TransportConfig::write_timeout) says. On HTTP/2 the shortest allowance
    /// waiting for shared output applies. The kernel timer accommodates the
    /// longest outstanding reply, including an indefinite pause.
    /// Connection lifetime and shutdown still apply.
    #[must_use]
    pub fn write_timeout(mut self, timeout: impl Into<straumr_base::time::Timeout>) -> Self {
        self.beside().write_timeout = Some(timeout.into());
        self
    }

    pub(super) fn write_limit(&self, cfg: &super::Config) -> straumr_base::time::Timeout {
        self.beside
            .as_ref()
            .and_then(|b| b.write_timeout)
            .unwrap_or(cfg.transport.write_timeout)
    }

    fn beside(&mut self) -> &mut Beside {
        self.beside.get_or_insert_default()
    }
    /// Send fields after the body, which its source has only settled by then: a
    /// digest, or the status of a call as gRPC has it. The future is awaited once
    /// the body has come to a good end, and may take as long as
    /// [`Config::silence`](super::Config::silence). An error breaks the reply
    /// off, so whoever only wants to say that something went wrong does so in a
    /// field.
    ///
    /// Attach trailers before asking for compression. Compression skips replies
    /// with pending trailers because a digest may describe the original bytes.
    /// Trailers added after compression must describe the encoded bytes.
    ///
    /// On HTTP/2 they follow any body, but not a reply that is known to have
    /// none, which ends with its head. A buffered error kept after a failed
    /// upload also loses its trailers, so it cannot fail after its head goes
    /// out. HTTP/1.1 has room for trailers only behind a
    /// body of unknown length. Wherever they cannot go, and wherever a layer
    /// reads the body itself, the future is dropped. Nobody has to look at
    /// trailers, so they must not be the only place for what matters to a
    /// client in general.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Config, Reply, Trailers}};
    /// use futures_lite::future::block_on;
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::future(|_| async {
    ///     let body = &b"rows"[..];
    ///     let done = async { Ok(Trailers::new().field("server-timing", "db;dur=53")) };
    ///     Reply::stream(FinalStatus::OK, None, body).trailers(done)
    /// }));
    /// let bytes = block_on(app.exchange(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", Config::default()));
    /// assert!(bytes.unwrap().ends_with(b"rows\r\n0\r\nserver-timing: db;dur=53\r\n\r\n"));
    /// ```
    #[must_use]
    pub fn trailers(
        mut self,
        trailers: impl Future<Output = io::Result<Trailers>> + Send + 'static,
    ) -> Self {
        self.beside().trailers = Some(Box::pin(trailers));
        self
    }
    pub(crate) fn take_trailers(&mut self, allowed: bool) -> Option<Pending> {
        self.beside.as_mut()?.trailers.take().filter(|_| allowed)
    }
    #[cfg(feature = "compression")]
    pub(crate) fn has_trailers(&self) -> bool {
        self.beside.as_ref().is_some_and(|b| b.trailers.is_some())
    }
    /// Announce the size of the corresponding GET on HEAD or 304.
    /// No reader is attached. Reading the reply locally fails with [MetadataOnly].
    /// If the exchange requires bytes, the app returns a 500 with that same
    /// cause in [Self::outcome].
    pub fn promised(head: impl Into<Head>, length: u64) -> Self {
        Self::new(head.into().into(), ReplyBody::Promised(Some(length)))
    }
    pub(crate) fn for_method(&mut self, method: &Method) {
        match &self.body {
            ReplyBody::Promised(_) if *method != Method::HEAD && self.response.status() != 304 => {
                self.replace(crate::exchange::invalid_response());
                self.trouble().decision = Decision::Failed(
                    io::Error::new(io::ErrorKind::InvalidInput, MetadataOnly).into(),
                );
            }
            ReplyBody::Whole(_, Origin::Unspecified) if *method == Method::HEAD => {
                self.body = ReplyBody::Unsaid;
            }
            ReplyBody::Stream(body)
                if body.origin == Origin::Unspecified && *method == Method::HEAD =>
            {
                self.body = ReplyBody::Unsaid;
            }
            _ => {}
        }
    }
    pub(super) fn trouble(&mut self) -> &mut Trouble {
        &mut self.beside().trouble
    }
    /// The same if there can be any.
    pub(super) fn some_trouble(&mut self) -> Option<&mut Trouble> {
        self.beside.as_mut().map(|beside| &mut beside.trouble)
    }
    pub(crate) fn application(error: io::Error) -> Self {
        Self::failed(
            Response::new(crate::FinalStatus::INTERNAL_SERVER_ERROR),
            error,
        )
    }
    pub(crate) fn failed(response: Response, error: io::Error) -> Self {
        let mut reply = Self::from(response);
        reply.trouble().decision = Decision::Failed(error.into());
        reply
    }
    /// The answer to a request whose time is over. What still runs for it must not hold
    /// up another one, so this closes.
    #[cfg(feature = "tokio")]
    pub(crate) fn late() -> Self {
        const REQUEST_EXPIRED: crate::FinalStatus = crate::FinalStatus::SERVICE_UNAVAILABLE;
        let mut reply = Self::from(Response::new(REQUEST_EXPIRED).close());
        reply.trouble().decision = Decision::TimedOut;
        reply
    }
    /// The answer to an `upload` that is over the limit of its route. That is no
    /// failure of the upload, but this does not answer for another one either.
    pub(crate) fn too_large(Rejected(upload): Rejected) -> Self {
        let mut reply = Self::from(BodyError::Receive(crate::ReceiveError::TooLarge).response());
        reply.trouble().replaced = Some(upload);
        reply
    }
    /// Say where a synchronous body runs. A reply passed on from another app
    /// keeps that one's limit, and is reported for whoever has it now.
    pub(crate) fn attach(&mut self, mut offload: sync::Offload) {
        let ReplyBody::Stream(body) = &mut self.body else {
            return;
        };
        let Source::Work(_, home) = &mut body.source else {
            return;
        };
        match home {
            Home::App(inner) => inner.whose = offload.whose,
            Home::Unclaimed(workers) => {
                if let Some(workers) = workers.take() {
                    offload.workers = workers;
                }
                *home = Home::App(offload);
            }
        }
    }
    /// Have a synchronous body, a [`reader`](Self::reader) or a [`writer`](Self::writer), run
    /// on these if it needs a worker, in place of those of the app and its
    /// [`max_workers`](crate::web::App::max_workers), or of [`Workers::shared`](super::Workers::shared)
    /// where there is no app. This is for whoever makes the reply. One that has come out of an
    /// app, with [`Next::run`](crate::web::Next::run) for one, keeps what it has, and so does any
    /// other body.
    ///
    /// It does not say that there has to be a worker: [`write_to`](Self::write_to) and
    /// HTTP/1.1 on [`blocking::Server`](crate::web::blocking::Server) run such a body in place.
    ///
    /// ```
    /// use std::{io::{Read, Write}, time::Duration};
    /// use straumr_server::{FinalStatus, Response, web::{Reply, Threads, Workers}};
    ///
    /// // Two at once, whatever else goes on in the process.
    /// let exports = Workers::new(2, Threads::new(straumr_server::Timeout::After(Duration::from_secs(60))));
    /// let export = || {
    ///     let ok = FinalStatus::OK;
    ///     Reply::writer(ok, None, |out| out.write_all(b"a,b\n")).with_workers(&exports)
    /// };
    /// let (mut first, second) = (export().into_blocking_reader()?, export().into_blocking_reader()?);
    /// let mut text = String::new();
    /// first.read_to_string(&mut text)?;
    /// assert_eq!(text, "a,b\n");
    /// # drop(second);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn with_workers(mut self, workers: &super::Workers) -> Self {
        if let ReplyBody::Stream(body) = &mut self.body
            && let Source::Work(_, Home::Unclaimed(given)) = &mut body.source
        {
            *given = Some(workers.clone());
        }
        self
    }
    fn handoff(response: Response<Handoff>, upgrade: Upgrade) -> Self {
        Self::new(response.into_head(), ReplyBody::Upgrade(Box::new(upgrade)))
    }
    #[cfg(any(feature = "h2", feature = "compression"))]
    pub(crate) fn takes_over(&self) -> bool {
        self.body.offers_takeover()
    }
    /// The head for the engine, and the body apart from it, which a driver can take what it
    /// needs from while the head is prepared.
    pub(super) fn http1(&mut self) -> (straumr_http_core::h1::ResponseSource<'_>, &mut ReplyBody) {
        let source =
            straumr_http_core::h1::ResponseSource::built(&self.response, self.outgoing_body());
        (source, &mut self.body)
    }
    #[cfg(feature = "h2")]
    pub(super) fn http2(
        &self,
        reply_to: crate::h2::conn::ReplyTo,
        date: Option<&straumr_http_core::HttpDate>,
    ) -> Result<crate::h2::conn::ReplyHead, crate::UsageError> {
        // Even a tunnel offered on an ordinary GET must be refused.
        if self.takes_over() {
            return Err(crate::UsageError::InvalidState(
                straumr_http_core::InvalidState::Http2HandOff,
            ));
        }
        crate::h2::conn::ReplyHead::from_head(reply_to, &self.response, self.outgoing_body(), date)
    }
    #[cfg(any(feature = "h2", test))]
    pub(super) fn stream_mut(&mut self) -> Option<&mut Streamed> {
        self.body.stream()
    }
    pub(super) fn close(&mut self) {
        self.response.set_close();
    }
    pub(crate) fn map_head(
        mut self,
        change: impl FnOnce(crate::AnswerHead) -> crate::AnswerHead,
    ) -> Self {
        self.response = change(self.response);
        self
    }
    #[cfg(feature = "compression")]
    pub(crate) fn whole_mut(&mut self) -> Option<&mut Bytes> {
        match &mut self.body {
            ReplyBody::Whole(bytes, _) => Some(bytes),
            _ => None,
        }
    }
    #[cfg(any(feature = "h2", test))]
    pub(super) fn into_body(self) -> ReplyBody {
        self.body
    }
    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn source(&self) -> Option<&Source> {
        if let ReplyBody::Stream(body) = &self.body {
            Some(&body.source)
        } else {
            None
        }
    }
    /// Buffered bytes, when available.
    pub fn body_bytes(&self) -> Option<&[u8]> {
        match &self.body {
            ReplyBody::Whole(bytes, _) => Some(bytes),
            ReplyBody::Unsaid | ReplyBody::Upgrade(_) => Some(&[]),
            ReplyBody::Promised(_) | ReplyBody::Stream(_) => None,
        }
    }
    /// The declaration both HTTP engines receive.
    pub fn outgoing_body(&self) -> OutgoingBody {
        match &self.body {
            ReplyBody::Unsaid | ReplyBody::Upgrade(_) => OutgoingBody::Empty,
            ReplyBody::Whole(bytes, _) => OutgoingBody::Full(bytes.len() as u64),
            ReplyBody::Promised(n) => n.map_or(OutgoingBody::Empty, OutgoingBody::Length),
            ReplyBody::Stream(stream) => stream
                .announced()
                .map_or(OutgoingBody::Chunked, OutgoingBody::Length),
        }
    }
    /// Inspect the status and fields.
    pub fn response(&self) -> &crate::AnswerHead {
        &self.response
    }
    /// Append a response header with the same checks as [Response::header].
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.response = self.response.header(name, value);
        self
    }
    /// Discard the old coding, validators, range and digests before replacing
    /// the representation. Also drops the entire pending trailer future,
    /// including unrelated fields and any work it has not performed yet.
    /// This does not change the bytes, media type, status or declared length.
    #[must_use]
    pub fn without_representation_fields(mut self) -> Self {
        for name in straumr_http_core::fields::representation_fields() {
            self = self.without_header(name);
        }
        if let Some(beside) = &mut self.beside {
            beside.trailers = None;
        }
        self
    }

    /// Remove every response header of this name. A layer that changes a body
    /// takes away what described the old one, such as an `etag` or a digest.
    #[must_use]
    pub fn without_header(mut self, name: &str) -> Self {
        self.response = self.response.without_header(name);
        self
    }
    /// Attach a value for the layers around this reply, in place of one of the same
    /// type. The client never sees it.
    ///
    /// It tells of what was decided here and not of what is sent: it stays if the
    /// answer to a failed upload or a 406 of `App::compress`
    /// takes the place of the response. A layer that makes another reply moves the
    /// [`values_mut`](Self::values_mut) over.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Reply}};
    ///
    /// struct Delta;
    ///
    /// let mut app = App::default();
    /// app.routes.sync_layer(|req, next| {
    ///     let reply = next.run(req);
    ///     let _delta = reply.value::<Delta>().is_ok();
    ///     reply
    /// });
    /// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::blocking(|_| {
    ///     Reply::from(Response::new(FinalStatus::OK)).with_value(Delta)
    /// }));
    /// ```
    #[must_use]
    pub fn with_value<T: Any + Send>(mut self, value: T) -> Self {
        self.values_mut().insert(value);
        self
    }
    /// The value of this type that the handler or an inner layer has attached.
    pub fn value<T: Any + Send>(&self) -> Result<&T, NoValue> {
        match &self.beside {
            Some(beside) => beside.values.get(),
            None => Err(NoValue::of::<T>()),
        }
    }
    /// All values that are attached.
    pub fn values_mut(&mut self) -> &mut Values {
        &mut self.beside().values
    }
    /// The handler failure before any filter or encoder error.
    pub fn handler_error(&self) -> Option<crate::issues::HandlerError<'_>> {
        self.outcome()
            .decision
            .failure()
            .map(crate::issues::HandlerError::of)
    }
    /// Send this buffered response in its place. What is known of the request, its
    /// trouble and the values, stays. So does a request to close the connection.
    pub(super) fn replace(&mut self, response: Response) {
        self.substitute(response.into());
    }
    pub(crate) fn substitute(&mut self, mut replacement: Self) {
        if self.response.closes() {
            replacement.response.set_close();
        }
        self.response = replacement.response;
        self.body = replacement.body;
        if let Some(beside) = &mut self.beside {
            beside.trailers = None;
        }
    }
    /// It could not be made ready to be sent, by no fault of the handler's.
    #[cfg(feature = "compression")]
    pub(crate) fn spoil(&mut self, error: io::Error) {
        self.trouble().spoiled.get_or_insert(error.into());
        self.replace(Response::new(crate::FinalStatus::INTERNAL_SERVER_ERROR));
    }
    pub(super) fn body(head: impl Into<Head>, len: Option<u64>, source: Source) -> Self {
        Self::new(
            head.into().into(),
            ReplyBody::Stream(Streamed::new(source, len, Origin::Declared)),
        )
    }
    /// A stream starts with a status or a head.
    ///
    /// ```compile_fail
    /// use straumr_server::{FinalStatus, Head, web::Reply};
    /// Reply::from(Head::new(FinalStatus::OK).chunked());
    /// ```
    /// ```compile_fail
    /// use straumr_server::{Response, web::Reply};
    /// Reply::from(Response::switching_protocols("ws"));
    /// ```
    /// ```compile_fail
    /// use straumr_server::{FinalStatus, Response, web::Reply};
    /// Reply::upgrade(Response::text(FinalStatus::OK, "body"), ());
    /// ```
    ///
    /// ```compile_fail
    /// use straumr_server::{FinalStatus, Response, web::Reply};
    /// Reply::writer(Response::text(FinalStatus::OK, "held"), None, |_| Ok(()));
    /// ```
    /// ```compile_fail
    /// use straumr_server::{Response, web::Reply};
    /// Reply::writer(Response::switching_protocols("chat"), None, |_| Ok(()));
    /// ```
    /// A known-length source must reach EOF immediately after its last byte.
    /// The driver verifies EOF before writing the final block, so a late
    /// source error leaves the download incomplete. HEAD never reads the source.
    ///
    /// Small reads that find something at once go out together, in blocks of up to
    /// [`BLOCK`](crate::BLOCK) bytes, and nothing waits for that: what there is goes out as soon as
    /// the source has nothing, or takes long. The source is read again once the server has sent
    /// that block. So it can wait for the recipient to have seen what it gave before, but not
    /// for the end of a known length: the last byte of that, or all of the last block, is held
    /// until the source has ended.
    pub fn stream(
        head: impl Into<Head>,
        len: Option<u64>,
        reader: impl AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        Self::reading(head, len, Reader::plain(reader))
    }
    pub(super) fn reading(head: impl Into<Head>, len: Option<u64>, reader: Reader) -> Self {
        Self::body(head, len, Source::Async(reader))
    }
    /// The same from a stream of pieces, of whatever has bytes: `Vec<u8>`,
    /// `String`, `Bytes` and so on. The rules are those of a
    /// [`stream`](Self::stream), and an error cuts the body off, or gives a 500
    /// if it was declared empty. So pieces that are ready go out together, a block at a
    /// time, and only those of one block are taken ahead of what is sent, unless a
    /// [`BodyFilter`] keeps them. An empty piece is nothing, and not the end.
    ///
    /// ```
    /// use futures_lite::{future::block_on, stream};
    /// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Config, Reply}};
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::future(|_| async {
    ///     let pieces = stream::unfold(0, |n| async move {
    ///         // This would fetch it from somewhere.
    ///         (n < 3).then(|| (Ok(format!("part {n}\n")), n + 1))
    ///     });
    ///     Reply::chunks(FinalStatus::OK, Some(21), pieces)
    /// }));
    /// let bytes = block_on(app.exchange(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", Config::default()));
    /// assert!(bytes.unwrap().ends_with(b"\r\n\r\npart 0\npart 1\npart 2\n"));
    /// ```
    pub fn chunks<S, B>(head: impl Into<Head>, len: Option<u64>, stream: S) -> Self
    where
        S: Stream<Item = io::Result<B>> + Send + 'static,
        B: AsRef<[u8]> + Send + 'static,
    {
        Self::stream(head, len, Chunks::new(stream))
    }
    /// Stream from a synchronous reader. [`blocking::Server`](crate::web::blocking::Server) reads it on the
    /// connection's thread for HTTP/1. Both HTTP/2 servers and the Tokio
    /// HTTP/1 driver use a worker from the thread pool.
    /// What a read gives goes out while the next one waits, but for the last
    /// bytes of a known length: they are held until EOF, as for a
    /// [`stream`](Self::stream). A thread pool joins small pieces that come
    /// faster than they are sent.
    /// A blocking read in progress must eventually return even on cancellation.
    pub fn reader(
        head: impl Into<Head>,
        len: Option<u64>,
        reader: impl io::Read + Send + 'static,
    ) -> Self {
        let work = Work::Read(Box::new(reader));
        Self::body(head, len, Source::Work(work, Home::default()))
    }
    /// Write the body from a closure, which runs once the head is accepted. Bytes
    /// leave in blocks, or earlier with `flush`. If the closure fails, panics
    /// or writes another length than `len`, the client sees a cut-off body. One
    /// declared empty runs before the head, so the client gets a 500 instead,
    /// or nothing after a panic. A panic ends the HTTP/1 connection or resets
    /// just this stream on HTTP/2.
    /// HEAD requests never run it, unless a layer has asked for it with
    /// [`into_reader`](Self::into_reader), which always takes a thread.
    ///
    /// On [`blocking::Server`](crate::web::blocking::Server) with HTTP/1 it runs on the connection's thread,
    /// compressed or not. On HTTP/2 and on the Tokio HTTP/1 driver it gets a
    /// worker of its own. Either way it
    /// learns from a failing write or flush that nobody takes the rest, so write a
    /// heartbeat during quiet periods. If the connection or the request has
    /// ended, the error says why: the client may have left, or a time of this
    /// server's be up, which is a [`Cancelled`](crate::Cancelled). For a worker that is so
    /// if its body still has a reader by then, also one that a layer has taken out of the
    /// reply of [`Next::run`](crate::web::Next::run) with [`into_reader`](Self::into_reader) and
    /// given to [`stream`](Self::stream) or [`sse`](Self::sse) as it is. If the
    /// reader has gone before, the error is a bare
    /// [`BrokenPipe`](io::ErrorKind::BrokenPipe). It may have failed in the hands of the
    /// application, or of synchronous code: where a layer reads an unfiltered body itself,
    /// only that layer hears that there was more than `len`, but with
    /// [`write_to`](Self::write_to) the closure does too. Nor is there an exchange to tell a worker anything that
    /// [`into_reader`](Self::into_reader) has started for a reply that no app had yet. The heartbeat only
    /// helps if a [`BodyFilter`] around it lets something of it through. A
    /// thread of its own takes a worker: with every
    /// one of [`App::max_workers`](crate::web::App::max_workers) busy, or of those
    /// that [`with_workers`](Self::with_workers) has given it, or no thread
    /// to be had from the system, the client gets a 503 instead.
    ///
    /// ```
    /// use std::io::Write;
    /// use straumr_server::{BodyLimit, Response, web::{App, Reply}};
    ///
    /// let mut app = App::default();
    /// app.routes.add(straumr_server::Method::GET, "/numbers", BodyLimit(0), straumr_server::web::Handler::blocking(|_| {
    ///     Reply::writer(straumr_server::FinalStatus::OK, None, |out| {
    ///         (0..3).try_for_each(|n| writeln!(out, "{n}"))
    ///     })
    /// }));
    /// ```
    pub fn writer(
        head: impl Into<Head>,
        len: Option<u64>,
        producer: impl FnOnce(&mut dyn io::Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        let work = Work::Write(Box::new(producer));
        Self::body(head, len, Source::Work(work, Home::default()))
    }
    #[cfg(feature = "tokio")]
    pub fn tokio(
        head: impl Into<Head>,
        len: Option<u64>,
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        Self::stream(head, len, reader.compat())
    }
    /// Have [`serve_connection`](crate::web::serve_connection), or the one of the `runtime`
    /// module, return the connection once the handshake response is sent, with this state
    /// for whoever drives it to downcast. A route can choose the type at run time.
    /// A single key on the connection could not establish which route answered. The servers have nobody to return it to and
    /// answer 500. For them the reply says what is to be done with the connection:
    /// [`takeover`](Self::takeover) or [`session`](Self::session) on [`blocking::Server`](crate::web::blocking::Server),
    /// and `takeover_tokio` on Tokio.
    ///
    /// The caller validates the protocol handshake and constructs the 101
    /// with [`Response::switching_protocols`].
    ///
    /// The state is dropped if the connection never comes back with it: with this reply, if
    /// another one takes its place, if a body of the request was not read to its end, and if
    /// the connection ends before the response is out.
    pub fn upgrade(response: Response<Handoff>, state: impl Any + Send) -> Self {
        Self::handoff(response, Upgrade::State(Box::new(state)))
    }
    /// Let a closure take the connection over on [`blocking::Server`](crate::web::blocking::Server). It runs
    /// on the connection's thread once the handshake response is sent. The
    /// caller validates the request and constructs the 101 with
    /// Response::switching_protocols. Other drivers answer 500.
    ///
    /// The timers of a blocking WebSocket run in here, with no timeout set on the stream. Once
    /// the server stops, one read of it says so with a timeout: see
    /// [`Stream`](blocking::Stream).
    ///
    /// If the connection is never handed over, `session` is dropped without a call, with all
    /// that it has captured, a permit for one. That is so once the reply itself is gone,
    /// which another may have taken the place of, if the server cannot do it (HTTP/2, or a
    /// request body that was not read to its end), and if the connection ends before the
    /// response is out or the stream is given away.
    ///
    /// ```
    /// use std::io;
    /// use straumr_server::{BodyLimit, web::{App, Reply}};
    /// use straumr_ws::{AcceptPolicy, Endpoint, Transport, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// app.routes.add(straumr_server::Method::GET, "/ws", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     let Some(wire) = req.http1() else {
    ///         return straumr_server::Response::new(straumr_server::FinalStatus::BAD_REQUEST).into();
    ///     };
    ///     let (head, connection) = match policy.upgrade(&wire, req.info().connection.id) {
    ///         Ok(upgrade) => upgrade.into_parts(),
    ///         Err(refused) => return refused.response().into(),
    ///     };
    ///     Reply::takeover(head, move |up| {
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
    ///         ws.send_text("welcome").map_err(io::Error::other)?;
    ///         ws.shutdown().map_err(io::Error::other)
    ///     })
    /// }));
    /// ```
    pub fn takeover(
        response: Response<Handoff>,
        session: impl FnOnce(Upgraded<blocking::Stream>) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::handoff(response, Upgrade::Takeover(Box::new(session)))
    }
    /// Let a closure take the connection over on [`runtime::Server`](crate::web::runtime::Server),
    /// whichever listener it came from. Its future is awaited in the task of the connection
    /// once the handshake response is sent, and keeps the place of the connection until it is
    /// done. It is dropped when `connection_timeout` or the time to drain is over: watch
    /// [`ContextInfo::stop`](super::ContextInfo::stop) to say goodbye before. The
    /// caller validates the request and constructs the 101 with
    /// [`Response::switching_protocols`]. Other drivers answer 500.
    ///
    /// If the connection is never handed over, `session` is dropped without a call, with all
    /// that it has captured, a permit for one. That is so once the reply itself is gone,
    /// which another may have taken the place of, if the server cannot do it (HTTP/2, or a
    /// request body that was not read to its end), and if the connection ends before the
    /// response is out or the stream is given away.
    ///
    /// ```
    /// use std::io;
    /// use straumr_server::{BodyLimit, Method, web::{App, Reply}};
    /// use straumr_ws::{AcceptPolicy, Endpoint, Transport, tokio::WebSocket};
    ///
    /// let mut app = App::default();
    /// app.routes.add(Method::GET, "/ws", BodyLimit(0), straumr_server::web::Handler::future(|req| async move {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     let Some(wire) = req.http1() else {
    ///         return straumr_server::Response::new(straumr_server::FinalStatus::BAD_REQUEST).into();
    ///     };
    ///     let (head, connection) = match policy.upgrade(&wire, req.info().connection.id) {
    ///         Ok(upgrade) => upgrade.into_parts(),
    ///         Err(refused) => return refused.response().into(),
    ///     };
    ///     Reply::takeover_tokio(head, |up| async move {
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection).map_err(std::io::Error::other)?;
    ///         while let Some(message) = ws.recv().await {
    ///             let message = message.map_err(io::Error::other)?;
    ///             if message.is_data() {
    ///                 ws.send(message).await.map_err(io::Error::other)?;
    ///             }
    ///         }
    ///         Ok(())
    ///     })
    /// }));
    /// ```
    #[cfg(feature = "tokio")]
    pub fn takeover_tokio<F>(
        response: Response<Handoff>,
        session: impl FnOnce(Upgraded<super::runtime::Stream>) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let session: TokioTakeover = Box::new(move |up| Box::pin(session(up)));
        Self::handoff(response, Upgrade::Tokio(session))
    }
    /// Keep the connection on [`blocking::Server`](crate::web::blocking::Server) without a thread of its
    /// own. `open` runs once the handshake response is sent, and returns the
    /// [`Session`](blocking::Session) that is then called whenever the peer
    /// sends something, the [`Notify`](blocking::Notify) is rung, or the
    /// server stops. In between it waits on the server's poller. Reads on
    /// its stream never wait for the peer to send something: they say
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) when nothing has arrived.
    /// Writes do not wait for the peer to take it either, up to
    /// [`session_output`](crate::web::blocking::Server::session_output) in one call. The
    /// server keeps what there is no room for, sends it when there is, and
    /// calls the session again once the system has all of it. A peer that
    /// fails to take a block or the rest of the queue in time has lost the connection. Other
    /// drivers answer 500, and `open` is dropped as the closure of a
    /// [`takeover`](Self::takeover) is.
    ///
    /// ```
    /// use std::{io, sync::{Arc, Mutex}};
    /// use straumr_server::{BodyLimit, web::{App, Reply, blocking::{Event, Next, Notify}}};
    /// use straumr_ws::{AcceptPolicy, Endpoint, Transport, Message, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// let subscribers = Arc::new(Mutex::new(Vec::<Notify>::new()));
    /// app.routes.add(straumr_server::Method::GET, "/ws", BodyLimit(0), straumr_server::web::Handler::blocking(move |req| {
    ///     let subscribers = subscribers.clone();
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     let Some(wire) = req.http1() else {
    ///         return straumr_server::Response::new(straumr_server::FinalStatus::BAD_REQUEST).into();
    ///     };
    ///     let (head, connection) = match policy.upgrade(&wire, req.info().connection.id) {
    ///         Ok(upgrade) => upgrade.into_parts(),
    ///         Err(refused) => return refused.response().into(),
    ///     };
    ///     Reply::session(head, move |up, notify| {
    ///         subscribers.lock().unwrap().push(notify);
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
    ///         Ok(move |event: Event| {
    ///             if event == Event::Notified {
    ///                 ws.send_text("news").map_err(io::Error::other)?;
    ///             }
    ///             // Read until nothing more has arrived.
    ///             loop {
    ///                 match ws.read() {
    ///                     Ok(Message::Text(text)) => ws.send_text(&text).map_err(io::Error::other)?,
    ///                     Ok(_) => {}
    ///                     Err(e) if e.is_timeout() => return Ok(Next::Wait),
    ///                     Err(_) => return Ok(Next::Close),
    ///                 }
    ///             }
    ///         })
    ///     })
    /// }));
    /// ```
    pub fn session<S: blocking::Session>(
        response: Response<Handoff>,
        open: impl FnOnce(Upgraded<blocking::Stream>, blocking::Notify) -> io::Result<S>
        + Send
        + 'static,
    ) -> Self {
        let open: Opening = Box::new(move |up, notify| {
            open(up, notify).map(|s| Box::new(s) as Box<dyn blocking::Session>)
        });
        Self::handoff(response, Upgrade::Session(open))
    }
    /// Have the body go through `filter` when it is sent. Nothing starts here,
    /// so the filter sees nothing of a reply that answers HEAD, is refused or
    /// is thrown away. The rest of the reply stays as it is, and the body runs
    /// where it would have: a filter takes no worker.
    ///
    /// ```
    /// use std::{io, sync::{Arc, atomic::{AtomicU64, Ordering}}};
    /// use straumr_server::web::{App, BodyFilter};
    ///
    /// struct Count(Arc<AtomicU64>);
    /// impl BodyFilter for Count {
    ///     fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    ///         self.0.fetch_add(data.len() as u64, Ordering::Relaxed);
    ///         out.extend_from_slice(data);
    ///         Ok(())
    ///     }
    ///     // It changes nothing, so a known length stays known.
    ///     fn length(&self, source: Option<u64>) -> Option<u64> {
    ///         source
    ///     }
    /// }
    /// let sent = Arc::new(AtomicU64::new(0));
    /// let mut app = App::default();
    /// app.routes.layer(move |req, next| {
    ///     let count = Count(Arc::clone(&sent));
    ///     async move { next.run(req).await.filter_body(count) }
    /// });
    /// ```
    ///
    /// A 204, 205 or 304 and a handoff have no body to filter and come back
    /// unchanged. A buffered body is filtered when it is sent as well, so
    /// [`Reply::body_bytes`] finds none afterwards. The head has the length
    /// that [`BodyFilter::length`] gives, or none. A filter that takes
    /// everything away announces a length of zero, which goes into the head
    /// only if the body was declared empty to begin with. Otherwise the head
    /// would have to wait for all of it. In answer to HEAD nothing is said of
    /// the length if the response said nothing of a body, see
    /// [`Response::new`].
    ///
    /// The source is held to what it declared, and every filter to what it
    /// announced. A failure cuts the body off, which a peer on HTTP/1.0
    /// cannot tell from its end if the length is unknown. What fails ahead of
    /// the head gives a 500: a body declared empty that is not, or a filter
    /// that adds to an empty one after it has announced that it will not.
    ///
    /// The other headers are the caller's. One that changes the bytes removes
    /// what described them, with [`without_header`](Self::without_header), and
    /// leaves alone a 206, which is a part of the original ones. A 304 or 412
    /// was decided by the original validators, and nothing here undoes that. A
    /// layer that needs them for its own representation decides before the
    /// handler does.
    ///
    /// One case runs the filters early. An application that answers a failed
    /// upload with a buffered error of its own has it filtered before
    /// [`App`](crate::web::App) returns it, whatever becomes of the reply or of
    /// the connection. At most 1 MiB of filtered output is collected here.
    /// If filtering fails or exceeds that limit, the reply is the ordinary one for the upload, with the reason in
    /// [`error`](Self::outcome), unless the handler has left one there.
    #[must_use]
    pub fn filter_body(mut self, filter: impl BodyFilter) -> Self {
        if !self.response.status().as_status().allows_content() {
            return self;
        }
        let mut body = match self.body {
            ReplyBody::Upgrade(_) => return self,
            ReplyBody::Promised(n) => {
                self.body = ReplyBody::Promised(filter.length(n));
                return self;
            }
            ReplyBody::Unsaid => {
                Streamed::new(Source::Held(Bytes::new()), Some(0), Origin::Unspecified)
            }
            ReplyBody::Whole(bytes, origin) => {
                let len = bytes.len() as u64;
                Streamed::new(Source::Held(bytes), Some(len), origin)
            }
            ReplyBody::Stream(body) => body,
        };
        let declared = body.declared();
        match &mut body.chain {
            Some(chain) => chain.add(Box::new(filter)),
            None => body.chain = Some(Box::new(Chain::new(declared, Box::new(filter)))),
        }
        self.body = ReplyBody::Stream(body);
        self
    }
    /// How long the body is as it stands, if that is known.
    #[cfg(feature = "compression")]
    pub(crate) fn length(&self) -> Option<u64> {
        match &self.body {
            ReplyBody::Stream(body) => body.length(),
            ReplyBody::Promised(n) => *n,
            _ => self.body_bytes().map(|bytes| bytes.len() as u64),
        }
    }
    /// Whether an application has made this as an answer that is complete by
    /// itself.
    pub(super) fn buffered(&self) -> bool {
        match &self.body {
            ReplyBody::Whole(..) | ReplyBody::Unsaid => true,
            ReplyBody::Stream(body) => matches!(body.source, Source::Held(_)),
            ReplyBody::Promised(_) | ReplyBody::Upgrade(_) => false,
        }
    }
    /// Take the body out, to be read right here. This starts a synchronous
    /// one now, whatever the request's method was. A layer that only passes a
    /// reply on should leave it alone, and one that changes the bytes as they
    /// go by has [`filter_body`](Self::filter_body). This is for one that
    /// wants them itself, or has to wait for something in between. Synchronous
    /// code has [`write_to`](Self::write_to) and
    /// [`into_blocking_reader`](Self::into_blocking_reader).
    ///
    /// A [promised length](Self::promised) alone gives [MetadataOnly].
    /// Read it to the end to check the declared length. After an error the
    /// reader releases its source and further nonempty reads fail. Nothing puts
    /// heartbeats into an event stream that is read here. [`sse`](Self::sse)
    /// does it again for a body that is sent on as one, from the start of an
    /// event.
    ///
    /// A synchronous body needs a worker for that, also on
    /// [`blocking::Server`](crate::web::blocking::Server). It counts against
    /// [`App::max_workers`](crate::web::App::max_workers) of the app the reply came
    /// through, unless it was made [`with_workers`](Self::with_workers), and a synchronous layer that calls this may hold one of those
    /// already. A reply that has not been through an app yet and was given none has the
    /// [`Workers::shared`](super::Workers::shared) of the process. That goes for one that a
    /// handler or a layer has made itself, too. A read passes on a panic of the
    /// body's producer, as if that ran right there. Without a worker the error has
    /// [`NoWorker`](super::NoWorker) as its cause and turns into a 503 as a
    /// reply:
    ///
    /// ```
    /// use straumr_server::{Response, web::{App, Reply}};
    ///
    /// let mut app = App::default();
    /// app.routes.layer(|req, next| async move {
    ///     let reply = next.run(req).await;
    ///     if reply.response().status() != 200 {
    ///         return reply;
    ///     }
    ///     match reply.into_forwarded_reader() {
    ///         Ok(reader) => Reply::stream(straumr_server::FinalStatus::OK, None, reader),
    ///         Err(error) => error.into(),
    ///     }
    /// });
    /// ```
    pub fn into_reader(self) -> io::Result<impl AsyncRead + Unpin + Send> {
        self.pull_body()
    }
    /// Take the body for a new reply, including when wrapping it in a byte adapter.
    /// Like [local reads](Self::into_reader), this starts a synchronous worker now.
    /// On failure this keeps the source until the adapter drops the reader so the
    /// driver can first tell that worker why the exchange ended. Keep the reader
    /// in the adapter even after an error. Use `into_reader` for local consumption.
    pub fn into_forwarded_reader(self) -> io::Result<impl AsyncRead + Unpin + Send> {
        let mut body = self.pull_body()?;
        body.send_on();
        Ok(body)
    }
    fn pull_body(self) -> io::Result<BodyReader> {
        let body = match self.body {
            ReplyBody::Unsaid | ReplyBody::Upgrade(_) => {
                return Ok(BodyReader::new(
                    Reader::plain(Cursor::new(Bytes::new())),
                    None,
                ));
            }
            ReplyBody::Whole(bytes, _) => {
                return Ok(BodyReader::new(Reader::plain(Cursor::new(bytes)), None));
            }
            ReplyBody::Promised(_) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, MetadataOnly));
            }
            ReplyBody::Stream(body) => body,
        };
        let length = body.length();
        let Streamed { source, chain, .. } = *body;
        let reader = match source {
            Source::Async(reader) => reader.through(chain),
            Source::Held(bytes) => Reader::held(bytes, chain),
            Source::Work(work, home) => {
                let admitted = home.into_offload().admit()?;
                sync::pipe(work, chain, length, admitted)
            }
        };
        Ok(BodyReader::new(reader, length))
    }
    /// [`into_reader`](Self::into_reader) for synchronous code. Each read
    /// blocks until there is something, so this is not for a task of an
    /// asynchronous runtime.
    ///
    /// It is for whoever has to pull the bytes, such as a decoder, or wants
    /// something of a body before the rest exists. A synchronous body needs a
    /// worker for that, and without one the error has
    /// [`NoWorker`](super::NoWorker) as its cause.
    /// [`write_to`](Self::write_to) does without.
    ///
    /// Read to the end to learn whether the body was good. What
    /// [`take`](io::Read::take) cuts off is not looked at, so a cap has to let
    /// one byte more through to tell a body that is too long.
    pub fn into_blocking_reader(self) -> io::Result<impl io::Read + Send> {
        self.into_reader().map(Awaited)
    }
    /// Write the whole body to `out`, on this thread. It starts whatever the
    /// request's method was, and `Ok` means that it came to a good end and had
    /// the length that was declared. For the bytes themselves `out` is a
    /// `Vec<u8>`.
    ///
    /// This starts no worker: a [`reader`](Self::reader) or a
    /// [`writer`](Self::writer) runs right here with its filters, in the Tokio
    /// runtime its request was called in, if any. A panic of theirs comes out
    /// of this call. An asynchronous body is polled here. All of that blocks, so
    /// it is not for a task of an asynchronous runtime, nor for a thread that
    /// the body needs to get on.
    ///
    /// What a reader or an asynchronous body gives is written and flushed
    /// before the next read, and what a writer writes goes on in blocks, or when
    /// it flushes. An error of `out` ends the body, so that is the way to stop
    /// one that is too long. After any error, how much has been written is not
    /// specified. None is a `WouldBlock` or an `Interrupted`, which would
    /// call for another try: they come as the cause of another kind.
    ///
    /// Nothing puts heartbeats into an event stream here, and the takeover of
    /// an upgrade is dropped.
    ///
    /// ```
    /// use std::io::Write;
    /// use straumr_server::{FinalStatus, Response, web::Reply};
    ///
    /// let reply = Reply::writer(FinalStatus::OK, Some(6), |out| {
    ///     (0..3).try_for_each(|n| writeln!(out, "{n}"))
    /// });
    /// let mut body = Vec::new();
    /// reply.write_to(&mut body)?;
    /// assert_eq!(body, b"0\n1\n2\n");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn write_to(mut self, out: &mut dyn io::Write) -> io::Result<()> {
        let mut out = Destination(out);
        let work = match &mut self.body {
            ReplyBody::Stream(body) => {
                let declared = body.declared();
                match std::mem::take(&mut body.source) {
                    Source::Work(work, home) => Some((work, home, body.chain.take(), declared)),
                    source => {
                        body.source = source;
                        None
                    }
                }
            }
            ReplyBody::Whole(..)
            | ReplyBody::Unsaid
            | ReplyBody::Promised(_)
            | ReplyBody::Upgrade(_) => None,
        };
        let done = if let Some((work, home, chain, declared)) = work {
            // Without an app there is no other runtime than the one here.
            let ambient = match home {
                Home::App(offload) => offload.ambient,
                Home::Unclaimed(_) => sync::Ambient::default(),
            };
            ambient.run(|| work.checked(chain, declared, &mut out))
        } else {
            self.into_blocking_reader()
                .and_then(|reader| pour(reader, &mut out))
        };
        done.and_then(|()| out.flush()).map_err(sync::terminal)
    }
}
