use super::drive;
use crate::{
    BodyError, BodyLimit,
    exchange::{BodyBudget, TooLarge},
    streaming::upload::{UploadState, Waiting},
};
use futures_lite::{
    AsyncRead, Stream,
    future::{block_on, poll_fn},
    io::Cursor,
};
use std::{
    io::{self, Read},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

pub(super) type Packet = Result<Piece, BodyError>;
/// Some of an upload.
#[derive(Default)]
pub(super) struct Piece {
    pub data: Vec<u8>,
    /// The parser has seen the end of the body behind it.
    pub last: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadMode {
    Async,
    Blocking,
}

/// The wish for the next packet.
pub(super) struct Demand {
    /// The packet that was emptied, to be filled again. So packets alternate between a few
    /// buffers instead of being freed here, often on another thread than the
    /// one that allocated them.
    pub spent: Vec<u8>,
    /// Whoever reads has a thread for itself, and sleeps on it until the packet is there. That
    /// is worth more in one go.
    pub mode: ReadMode,
}
pub(super) type Receiver = Pin<Box<async_channel::Receiver<Packet>>>;

/// The upload a driver feeds, packet by packet.
pub(super) struct Incoming {
    pub(super) demand: async_channel::Sender<Demand>,
    pub(super) data: Receiver,
    pub(super) pending: bool,
    /// Nothing comes behind the current packet.
    pub(super) last: bool,
    pub(super) current: Cursor<Vec<u8>>,
}
impl Feed for Incoming {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut [u8],
        mode: ReadMode,
    ) -> Poll<Result<usize, BodyError>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let n = take(&mut self.current, out);
            if n > 0 || self.last {
                return Poll::Ready(Ok(n));
            }
            if !self.pending {
                let mut spent = std::mem::take(self.current.get_mut());
                self.current.set_position(0);
                spent.clear();
                self.demand
                    .try_send(Demand { spent, mode })
                    .map_err(|_| BodyError::Unavailable)?;
                self.pending = true;
            }
            let Piece { data, last } =
                ready!(self.data.as_mut().poll_next(cx)).ok_or(BodyError::Unavailable)??;
            self.pending = false;
            self.last = last;
            self.current = Cursor::new(data);
        }
    }
}

fn take(from: &mut Cursor<Vec<u8>>, out: &mut [u8]) -> usize {
    let at = usize::try_from(from.position()).unwrap_or(usize::MAX);
    let rest = from.get_ref().get(at..).unwrap_or_default();
    let n = rest.len().min(out.len());
    out[..n].copy_from_slice(&rest[..n]);
    from.set_position((at + n) as u64);
    n
}

/// Where the bytes of a request body come from.
pub(super) trait Feed: Send {
    /// As [`AsyncRead::poll_read`]. In blocking mode the caller waits for the
    /// result on a thread of its own, so the peer may be waited for right here.
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        mode: ReadMode,
    ) -> Poll<Result<usize, BodyError>>;
    /// Nobody reads it for now, or somebody may again. For a source that shares
    /// what it has room for with those of other requests.
    fn park(&mut self, _on: bool) {}
}
/// A body that is all there.
impl Feed for Cursor<Vec<u8>> {
    fn poll_feed(
        &mut self,
        _: &mut Context<'_>,
        buf: &mut [u8],
        _: ReadMode,
    ) -> Poll<Result<usize, BodyError>> {
        Poll::Ready(Ok(take(self, buf)))
    }
}

/// Sees the bytes of a request body as they are read, without changing them. A layer
/// adds one with [`Body::watch`]. For the body of a reply there is
/// [`BodyFilter`](super::BodyFilter).
///
/// It runs where the body is read: in an async task, on a worker or on the
/// connection's thread. So it must not block, and cannot count on a runtime.
///
/// It is dropped once it has [finished](Self::finish), and without that if a read fails,
/// if the limit of a route refuses the body, or with the body itself, which need not have
/// been read to its end. So what it has counted is best passed on when it is dropped.
/// That can be long after the handler has answered, or without anybody who reads on, for
/// as long as something still has the body.
pub trait BodyWatch: Send + 'static {
    /// The next bytes, never none, that a read has given to the application. What
    /// nobody reads is not seen here, whether the client has sent it or not. Neither is
    /// a byte over the limit.
    ///
    /// A panic is one of the read. The bytes are lost to the reader then, and all watchers
    /// that the body has are dropped.
    fn push(&mut self, data: &[u8]);
    /// The application has got all of the body. With a `content-length` that is so once
    /// it has the last byte, and otherwise once it has seen the end. What it makes of the
    /// content is another matter.
    fn finish(&mut self) {}
}

enum Source {
    Feed(Box<dyn Feed>),
    Empty,
    Taken,
    Refused,
}

/// Owned futures-io reader, suitable for forwarding directly to straumr-http.
/// It never blocks the thread that polls it, whichever that is.
///
/// Every error of a read has a [`BodyError`] in it, which says what became of
/// the body and has the status for it: see [`BodyError::of`]. The methods here
/// that read all of it return that itself.
pub struct Body {
    declaration: Option<Arc<Declaration>>,
    source: Source,
    /// It goes wherever the body goes, and so do the limits it has met.
    budget: BodyBudget,
    collection: Option<Arc<CollectionLimits>>,
    /// The original length, including bytes a layer already read.
    length: Option<u64>,
    pub(super) state: Arc<UploadState>,
    /// Set for good by [`blocking`](Self::blocking).
    mode: ReadMode,
    /// A read waits, and is woken when the state is closed, which its source
    /// may know nothing of.
    waits: bool,
    /// Gone once there is nothing more to tell them.
    watchers: Vec<Box<dyn BodyWatch>>,
}
struct Declaration {
    codings: Vec<Box<[u8]>>,
    media: Result<Option<Box<str>>, crate::FieldError>,
}
impl Body {
    pub(crate) fn described(mut self, head: &crate::RequestMessage<'_>) -> Self {
        let media = super::field::unique(head, "content-type");
        let codings: Vec<_> = head.header_all("content-encoding").map(Box::from).collect();
        self.declaration = if media == Ok(None) && codings.is_empty() {
            None
        } else {
            Some(Arc::new(Declaration {
                codings,
                media: media.map(|v| v.map(Box::from)),
            }))
        };
        self
    }
    /// Total content length, including bytes already consumed.
    pub fn length(&self) -> Option<u64> {
        self.length
    }
    /// Coding tokens in application order, including unfamiliar codings.
    pub fn codings(&self) -> impl Iterator<Item = &[u8]> {
        self.declaration
            .iter()
            .flat_map(|d| d.codings.iter())
            .flat_map(|field| straumr_http_core::grammar::list_elements(field))
    }
    pub fn is_coded(&self) -> bool {
        straumr_http_core::ContentCoding::is_coded(self.codings())
    }
    /// The single Content-Type field, including parameters.
    pub fn media_type(&self) -> Result<Option<&str>, crate::FieldError> {
        self.declaration.as_ref().map_or(Ok(None), |d| {
            d.media.as_ref().map(|s| s.as_deref()).map_err(|e| *e)
        })
    }
}
impl Drop for Body {
    /// Nobody can ask for the rest, so nobody waits for it any longer, and a
    /// peer that is late with it has not failed the request.
    fn drop(&mut self) {
        // No need to wake whoever drops it.
        self.stop_waiting();
        self.state.close();
    }
}
impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_body(cx, buf).map_err(Into::into)
    }
}
impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        let len = data.len() as u64;
        Self::new(
            Box::new(Cursor::new(data)),
            Arc::new(UploadState::held(len)),
        )
    }
}
impl Body {
    /// No content was framed. The driver has already marked the exchange read.
    pub(super) fn empty(state: Arc<UploadState>) -> Self {
        Self {
            source: Source::Empty,
            budget: BodyBudget::unlimited(),
            collection: None,
            declaration: None,
            length: Some(0),
            state,
            mode: ReadMode::Async,
            waits: false,
            watchers: Vec::new(),
        }
    }

    /// Nothing of it may have been read yet.
    pub(super) fn new(source: Box<dyn Feed>, state: Arc<UploadState>) -> Self {
        Self {
            source: Source::Feed(source),
            budget: BodyBudget::unlimited(),
            collection: None,
            declaration: None,
            length: state.left(),
            state,
            mode: ReadMode::Async,
            waits: false,
            watchers: Vec::new(),
        }
    }
    /// Have `watcher` see what is read from here on, wherever the body goes: into JSON or
    /// the parts of a form, to a handler that wants all of it, or to another app. Those
    /// that are there already stay, and are called first.
    ///
    /// If the body has ended before this, since the request has no content or all of it
    /// was read, the watcher [finishes](BodyWatch::finish) at once. If there is nothing
    /// more to come of it for another reason, such as an unknown path, it is dropped.
    ///
    /// ```
    /// use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, BodyWatch, Request}};
    ///
    /// struct Count(Arc<AtomicU64>);
    /// impl BodyWatch for Count {
    ///     fn push(&mut self, data: &[u8]) {
    ///         self.0.fetch_add(data.len() as u64, Ordering::Relaxed);
    ///     }
    /// }
    /// let received = Arc::new(AtomicU64::new(0));
    /// let count = Arc::clone(&received);
    /// let mut app = App::default();
    /// app.layer(move |mut req, next| {
    ///     req.watch(Count(Arc::clone(&count)));
    ///     next.run(req)
    /// });
    /// app.blocking_route(Method::POST, "/", BodyLimit(9), |req| {
    ///     let _data = req.body().blocking().collect(BodyLimit(9))?;
    ///     Ok::<_, BodyError>(FinalStatus::NO_CONTENT)
    /// });
    /// let request = Request::build(Method::POST, "/").header("host", "localhost").body("hello")?;
    /// app.call_blocking(request);
    /// assert_eq!(received.load(Ordering::Relaxed), 5);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn watch(&mut self, mut watcher: impl BodyWatch) {
        // First, since a request without content that no route gets has lost its body
        // as well, and there was nothing to lose.
        if self.state.finished() {
            watcher.finish();
        } else if matches!(self.source, Source::Feed(_)) && !self.state.is_unwanted() {
            self.watchers.push(Box::new(watcher));
        }
    }
    fn tell(&mut self, data: &[u8], ended: bool) {
        if self.watchers.is_empty() {
            return;
        }
        // They come back only from a good call, so none is called after a panic.
        let mut watchers = std::mem::take(&mut self.watchers);
        for watcher in &mut watchers {
            if !data.is_empty() {
                watcher.push(data);
            }
            if ended {
                watcher.finish();
            }
        }
        if !ended {
            self.watchers = watchers;
        }
    }
    fn poll_body(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, BodyError>> {
        let result = self.poll_source(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.watchers = Vec::new();
        }
        // A failed upload can never yield another byte. Release its feed now,
        // even if the handler keeps the Body. On HTTP/2 this returns unread
        // bytes to the connection window, including on a local limit or timeout.
        // The state is closed first, as when the Body is dropped: the driver of
        // HTTP/1 takes a feed that is gone for a demand unless that says that
        // nobody wants the rest, and would go on reading from the peer.
        if matches!(result, Poll::Ready(Err(_))) && self.state.failure().is_some() {
            self.refuse();
        }
        result
    }
    fn poll_source(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<usize, BodyError>> {
        // Whoever polled last need not be the one who does now.
        self.stop_waiting();
        let Source::Feed(source) = &mut self.source else {
            if matches!(self.source, Source::Taken) && !buf.is_empty() {
                return Poll::Ready(Err(BodyError::Unavailable));
            }
            if let Some(error) = self.state.failure() {
                return Poll::Ready(Err(error.clone()));
            }
            return Poll::Ready(if buf.is_empty() || self.state.finished() {
                Ok(0)
            } else {
                Err(self.state.gone())
            });
        };
        if !self.state.open(!buf.is_empty())? {
            return Poll::Ready(Ok(0));
        }
        let cap = self.budget.read_size(buf.len());
        // At the limit, distinguish EOF from overflow without putting the
        // probe byte in application memory. An empty read returned above.
        let mut probe = [0];
        let out = if cap == 0 {
            &mut probe[..]
        } else {
            &mut buf[..cap]
        };
        let polled = source.poll_feed(cx, out, self.mode);
        if polled.is_pending() {
            self.waits = true;
            ready!(self.state.poll_closed(Waiting::Reader, cx));
            return Poll::Ready(Err(self.state.gone()));
        }
        let n = match ready!(polled) {
            Ok(n) => n,
            // The source may have ended before it could say why.
            Err(BodyError::Unavailable) => return Poll::Ready(Err(self.state.gone())),
            Err(error) => return Poll::Ready(Err(error)),
        };
        if self.budget.take(n).is_err() {
            return Poll::Ready(Err(self.state.fail(BodyError::TooLarge)));
        }
        let ended = self.state.delivered(n)?;
        // Without any lock held, as this is somebody else's code.
        self.tell(&buf[..n], ended);
        Poll::Ready(Ok(n))
    }
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> Result<usize, BodyError> {
        poll_fn(|cx| self.poll_body(cx, buf)).await
    }
    /// Take the body for whoever is to have all of it. What stays has nothing to
    /// give and says [`BodyError::Unavailable`]. Its state is another one, since
    /// dropping it must not end the upload.
    pub(crate) fn take(&mut self) -> Self {
        let spent = Self {
            source: Source::Taken,
            budget: BodyBudget::unlimited(),
            collection: None,
            declaration: self.declaration.clone(),
            length: self.length,
            state: Arc::default(),
            mode: ReadMode::Async,
            waits: false,
            watchers: Vec::new(),
        };
        std::mem::replace(self, spent)
    }
    /// Whether the peer is waited for on the calling thread from here on, and
    /// whether it was before.
    #[cfg(feature = "multipart")]
    pub(crate) fn set_mode(&mut self, mode: ReadMode) -> ReadMode {
        std::mem::replace(&mut self.mode, mode)
    }
    /// See [`Feed::park`].
    pub(crate) fn park(&mut self, on: bool) {
        if let Source::Feed(source) = &mut self.source {
            source.park(on);
        }
    }
    fn stop_waiting(&mut self) {
        if std::mem::take(&mut self.waits) {
            self.state.stop_waiting(Waiting::Reader);
        }
    }
    pub(super) fn set_collection(&mut self, limits: &Arc<CollectionLimits>) {
        match &mut self.collection {
            None => self.collection = Some(Arc::clone(limits)),
            Some(previous) if Arc::ptr_eq(previous, limits) => {}
            Some(previous) => Arc::make_mut(previous).tighten(limits),
        }
    }

    #[cfg(feature = "multipart")]
    pub(crate) fn multipart_limits(&self) -> multipart::Limits {
        self.collection().multipart
    }

    fn collection(&self) -> CollectionLimits {
        self.collection.as_deref().copied().unwrap_or_default()
    }

    /// Hold the body to the limit of a route, along with those it has met
    /// before. This is about all of it, with what was read elsewhere, so a
    /// chunked upload gets no further than one with a declared length.
    pub(super) fn enter(&mut self, limit: BodyLimit) -> Result<(), TooLarge> {
        self.budget.restrict(limit, self.length)
    }
    /// Whether there never was any content. One that was read is not empty, and neither is
    /// one of unknown length, which may turn out to be.
    pub fn is_empty(&self) -> bool {
        self.length == Some(0)
    }
    /// Take the body away from whoever holds it, as if they had dropped it.
    pub(crate) fn refuse(&mut self) {
        self.stop_waiting();
        self.state.close();
        match self.source {
            Source::Taken => {}
            _ => self.source = Source::Refused,
        }
        self.watchers = Vec::new();
    }
    /// Read synchronously, in a synchronous handler or layer, or on a thread
    /// of your own. Never block the task driving a Tokio connection, which
    /// supplies this reader's input.
    pub fn blocking(mut self) -> BlockingBody {
        self.mode = ReadMode::Blocking;
        BlockingBody(self)
    }
    /// Collect only up to the route limit and the caller's independent cap. The
    /// cap is on what this call reads, the route limit on the whole body. A body
    /// passed on to another app has the limits of all its routes.
    pub async fn collect(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        self.collect_with(Cap::Bytes(cap)).await
    }

    fn restrict(&mut self, cap: Cap) {
        let limit = match cap {
            Cap::Route => self.collection().bytes,
            Cap::Bytes(limit) => limit,
        };
        self.budget.restrict_collection(limit);
    }

    pub(crate) async fn collect_with(mut self, cap: Cap) -> Result<Vec<u8>, BodyError> {
        self.restrict(cap);
        self.rest().await
    }
    /// Receive all that is still to come, and keep the body, which has ended
    /// then. In blocking mode it is waited for on the calling thread.
    pub(crate) async fn receive(&mut self, mode: ReadMode) -> Result<Vec<u8>, BodyError> {
        self.restrict(Cap::Route);
        struct Restore<'a>(&'a mut Body, ReadMode);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                self.0.mode = self.1;
            }
        }
        let before = self.mode;
        if mode == ReadMode::Blocking {
            self.mode = mode;
        }
        let guard = Restore(self, before);
        guard.0.rest().await
    }
    async fn rest(&mut self) -> Result<Vec<u8>, BodyError> {
        let mut data = Vec::new();
        // Incoming yields between packets. Growing the read buffer to its
        // capacity on each poll would repeatedly clear the same spare bytes.
        let mut buf = vec![0; self.budget.read_size(drive::BLOCK).max(1)];
        loop {
            let n = self.read(&mut buf).await?;
            if n == 0 {
                return Ok(data);
            }
            data.extend_from_slice(&buf[..n]);
        }
    }
}

/// A [`Body`] for synchronous code, from [`Body::blocking`].
pub struct BlockingBody(Body);
impl Read for BlockingBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(block_on(self.0.read(buf))?)
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Cap {
    Route,
    Bytes(BodyLimit),
}

impl BlockingBody {
    /// The whole body, up to the route limit and this cap.
    pub fn collect(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        block_on(self.0.collect(cap))
    }

    #[cfg(any(feature = "json", feature = "form"))]
    pub(crate) fn collect_with(self, cap: Cap) -> Result<Vec<u8>, BodyError> {
        block_on(self.0.collect_with(cap))
    }
}

/// Limits on automatic buffering, independent of the streaming body limit.
/// The tighter limit wins when handing a body to another app. Manual readers
/// specify their own collection cap.
#[derive(Clone, Copy)]
pub struct CollectionLimits {
    /// Remaining bytes for a collected route or the JSON and form extractors.
    /// Defaults to the callback server's collection limit (1 MiB).
    pub bytes: crate::BodyLimit,
    /// The streaming multipart extractor has its own per-part and total bounds.
    #[cfg(feature = "multipart")]
    pub multipart: multipart::Limits,
}
impl Default for CollectionLimits {
    fn default() -> Self {
        Self {
            bytes: crate::tuning::DEFAULT_COLLECTION,
            #[cfg(feature = "multipart")]
            multipart: Default::default(),
        }
    }
}
impl CollectionLimits {
    pub(crate) fn tighten(&mut self, other: &Self) {
        self.bytes.0 = self.bytes.0.min(other.bytes.0);
        #[cfg(feature = "multipart")]
        self.multipart.tighten(&other.multipart);
    }
}

#[cfg(feature = "multipart")]
pub(crate) mod multipart {
    use crate::BodyLimit;
    use crate::tuning::streaming::{
        DEFAULT_FORM, DEFAULT_PART, DEFAULT_PART_HEADER, DEFAULT_PARTS,
    };
    /// Maximum number of parts.
    #[derive(Clone, Copy)]
    pub struct PartCount(pub usize);

    /// Maximum header bytes per part.
    #[derive(Clone, Copy)]
    pub struct HeaderBytes(pub usize);

    impl Limits {
        pub(crate) fn tighten(&mut self, other: &Self) {
            let Self {
                parts,
                header,
                part,
                total,
            } = self;
            let Self {
                parts: count,
                header: head,
                part: each,
                total: form,
            } = other;
            parts.0 = parts.0.min(count.0);
            header.0 = header.0.min(head.0);
            part.0 = part.0.min(each.0);
            total.0 = total.0.min(form.0);
        }
    }

    /// The route body limit applies independently. The first limit reached
    /// wins. To allow the default 50 MiB part plus framing, give the route
    /// room for the full 52 MiB form.
    #[derive(Clone, Copy)]
    pub struct Limits {
        pub parts: PartCount,
        pub header: HeaderBytes,
        pub part: BodyLimit,
        /// Entire encoded form, including headers and boundaries. What is within it is read as if it
        /// were all, so parts come out and mistakes are found before this limit is told.
        pub total: BodyLimit,
    }
    impl Default for Limits {
        fn default() -> Self {
            Self {
                parts: PartCount(DEFAULT_PARTS),
                header: HeaderBytes(DEFAULT_PART_HEADER),
                part: BodyLimit(DEFAULT_PART),
                total: BodyLimit(DEFAULT_FORM),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::system;
    use crate::{BodyFraming, time::Deadline};
    use std::sync::Mutex;

    #[test]
    fn cancelling_receive_restores_the_read_mode() {
        struct WaitingFeed;
        impl Feed for WaitingFeed {
            fn poll_feed(
                &mut self,
                _: &mut Context<'_>,
                _: &mut [u8],
                mode: ReadMode,
            ) -> Poll<Result<usize, BodyError>> {
                assert_eq!(mode, ReadMode::Blocking);
                Poll::Pending
            }
        }
        let state = Arc::new(UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &system(),
        ));
        let mut body = Body::new(Box::new(WaitingFeed), state);
        assert!(
            block_on(futures_lite::future::poll_once(
                body.receive(ReadMode::Blocking)
            ))
            .is_none()
        );
        assert_eq!(body.mode, ReadMode::Async);
    }

    #[test]
    fn a_watcher_added_after_the_upload_closed_is_dropped_at_once() {
        struct Watch(Arc<()>);
        impl BodyWatch for Watch {
            fn push(&mut self, _: &[u8]) {
                panic!("closed upload");
            }
            fn finish(&mut self) {
                panic!("unread upload");
            }
        }
        let state = Arc::new(UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &system(),
        ));
        let mut body = Body::new(Box::new(Cursor::new(vec![1])), state);
        body.state.close();
        let watcher = Watch(Arc::new(()));
        let kept = Arc::downgrade(&watcher.0);
        body.watch(watcher);
        assert!(kept.upgrade().is_none());
    }

    /// The driver of HTTP/1 asks the state whether anybody wants the rest once
    /// the feed is gone, and reads on from the peer if that does not say no.
    #[test]
    fn a_failed_read_closes_the_upload_before_it_lets_go_of_the_feed() {
        struct Source(Arc<UploadState>, Arc<Mutex<Vec<bool>>>);
        impl Feed for Source {
            fn poll_feed(
                &mut self,
                _: &mut Context<'_>,
                out: &mut [u8],
                _: ReadMode,
            ) -> Poll<Result<usize, BodyError>> {
                out.fill(1);
                Poll::Ready(Ok(out.len()))
            }
        }
        impl Drop for Source {
            fn drop(&mut self) {
                self.1.lock().unwrap().push(self.0.closed());
            }
        }
        let state = Arc::new(UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &system(),
        ));
        let gone = Arc::default();
        let source = Source(Arc::clone(&state), Arc::clone(&gone));
        let mut body = Body::new(Box::new(source), state);
        body.enter(BodyLimit(1)).unwrap();
        assert_eq!(block_on(body.read(&mut [0; 2])).unwrap(), 1);
        assert!(gone.lock().unwrap().is_empty());
        for _ in 0..2 {
            let error = block_on(body.read(&mut [0])).unwrap_err();
            assert!(matches!(error, BodyError::TooLarge));
            // The body is still held, and says why it failed.
            assert_eq!(*gone.lock().unwrap(), [true]);
        }
    }
}
