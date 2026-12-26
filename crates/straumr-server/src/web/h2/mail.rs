//! What a request and the connection it came on have to say to each other. The
//! two run apart, on different threads maybe, and only the connection touches
//! the engine and the socket.
//!
//! No code of anybody else's runs under a lock: wakers are cloned, dropped and
//! called outside, and so is a body let go of.
use crate::{
    BodyError, Phase, UploadLimit,
    exchange::{BLOCK, UploadState},
    time::Deadline,
    web::{Trailers, body::Feed},
};
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use straumr_http_core::h2::conn::ResponseHead;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Rung by the mail of each stream that has something for the connection.
#[derive(Default)]
pub(super) struct Bell(Mutex<Rung>);
#[derive(Default)]
struct Rung {
    /// Each at most once, which its mail sees to.
    streams: Vec<u32>,
    owner: Option<Waker>,
}
impl Bell {
    fn ring(&self, stream: u32) {
        let mut rung = lock(&self.0);
        rung.streams.push(stream);
        let owner = rung.owner.take();
        drop(rung);
        if let Some(owner) = owner {
            owner.wake();
        }
    }
    /// The streams that have rung since. If there are none, `cx` is woken by
    /// the next.
    pub fn answer(&self, cx: &Context<'_>) -> Vec<u32> {
        let waker = cx.waker().clone();
        let mut rung = lock(&self.0);
        let old = if rung.streams.is_empty() {
            rung.owner.replace(waker)
        } else {
            rung.owner.take()
        };
        let streams = std::mem::take(&mut rung.streams);
        drop(rung);
        drop(old);
        streams
    }
}

/// The next part of a response, in this order: a head, bytes and an end.
#[derive(Default)]
pub(super) struct Part {
    pub head: Option<ResponseHead>,
    pub block: Vec<u8>,
    pub end: Option<End>,
}
pub(super) enum End {
    /// All of it is there.
    Whole(Option<Trailers>),
    /// There will be no more, and what there was is not all.
    Broken,
}

/// What the connection learns from a look at the mail.
pub(super) struct Look {
    /// Whoever works on the request is to be polled.
    pub due: bool,
    /// Bytes that the application has taken.
    pub taken: usize,
    /// Bytes that nobody will take any more.
    pub dropped: usize,
    /// It waits for the body, and has nothing of it yet.
    pub wanted: bool,
    /// The body is left alone from now on, or no longer.
    pub parks: Option<bool>,
    /// The work on the request is over.
    pub done: bool,
    /// When to [tick](Mail::tick).
    pub until: Deadline,
}

pub(super) struct Mail {
    stream: u32,
    bell: Arc<Bell>,
    pub state: Arc<UploadState>,
    clock: fn() -> Instant,
    /// Time for each [`crate::BLOCK`] bytes of the body.
    pace: Duration,
    inner: Mutex<Inner>,
}
struct Inner {
    listed: bool,
    due: bool,
    done: bool,
    /// The connection wakes nobody before this unless it is told to.
    armed: Deadline,
    phase: Phase,
    /// The stream is over: nothing comes in, and nothing goes out.
    over: bool,

    data: Vec<u8>,
    at: usize,
    ended: bool,
    /// Nobody can read it any more.
    unwanted: bool,
    /// Why there is less of it than came in, if the reader has yet to hear that.
    lost: Option<BodyError>,
    taken: usize,
    dropped: usize,
    /// If the connection has yet to hear of that.
    parks: Option<bool>,
    reader: Option<Waker>,
    /// Since when a read has found nothing, what was waited for before that, and
    /// what has come of it. This goes on until something comes, also if that read
    /// was given up: a source is not told of that, and cannot tell a reader that is
    /// gone from one that has yet to be polled again. All that is charged is the
    /// silence of a client that could have sent. HTTP/1.1 counts in the same way.
    waits: Option<Instant>,
    waited: Duration,
    progress: usize,
    give_up: Deadline,

    part: Option<Part>,
    /// The connection has taken a block and has yet to ask for more.
    sending: bool,
    spare: Vec<u8>,
    writer: Option<Waker>,
    alarm: Deadline,
}
impl Inner {
    fn until(&self) -> Deadline {
        self.give_up.min(self.alarm)
    }
    /// The reader is done waiting, for whatever reason.
    fn stop_waiting(&mut self) -> Option<Waker> {
        self.give_up = Deadline::NEVER;
        self.reader.take()
    }
    /// Nobody takes what is left, and it goes back to the client's window.
    fn discard(&mut self) -> Vec<u8> {
        self.dropped += self.data.len() - self.at;
        self.at = 0;
        std::mem::take(&mut self.data)
    }
}

impl Mail {
    pub fn new(
        stream: u32,
        bell: Arc<Bell>,
        state: Arc<UploadState>,
        clock: fn() -> Instant,
        pace: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            stream,
            bell,
            state,
            clock,
            pace,
            inner: Mutex::new(Inner {
                listed: false,
                due: false,
                done: false,
                armed: Deadline::NEVER,
                phase: Phase::Handler,
                over: false,
                data: Vec::new(),
                at: 0,
                ended: false,
                unwanted: false,
                lost: None,
                taken: 0,
                dropped: 0,
                parks: None,
                reader: None,
                waits: None,
                waited: Duration::ZERO,
                progress: 0,
                give_up: Deadline::NEVER,
                part: None,
                sending: false,
                spare: Vec::new(),
                writer: None,
                alarm: Deadline::NEVER,
            }),
        })
    }
    /// The last thing under the lock for whoever has something for the
    /// connection.
    fn ring(&self, mut inner: MutexGuard<'_, Inner>) {
        if std::mem::replace(&mut inner.listed, true) {
            return;
        }
        drop(inner);
        self.bell.ring(self.stream);
    }

    // The connection's side.

    /// What there is to tell since the last look. The mark goes under the same
    /// lock, so whatever comes after this rings again.
    pub fn look(&self) -> Look {
        let mut inner = lock(&self.inner);
        inner.listed = false;
        inner.armed = inner.until();
        Look {
            due: std::mem::take(&mut inner.due),
            taken: std::mem::take(&mut inner.taken),
            dropped: std::mem::take(&mut inner.dropped),
            parks: inner.parks.take(),
            wanted: inner.reader.is_some() && !inner.ended && inner.at == inner.data.len(),
            done: inner.done,
            until: inner.armed,
        }
    }
    /// Bytes of the body, and whether these were the last. False if nobody
    /// wants them.
    pub fn deliver(&self, data: &[u8], last: bool) -> bool {
        // Whoever keeps a body that has failed cannot read it, and is not to
        // hold up the others with it.
        if self.state.failure().is_some() {
            self.stir();
            return false;
        }
        let now = (self.clock)();
        let mut inner = lock(&self.inner);
        // A wake at the deadline does not guarantee a poll before the
        // next delivery. Settle the wait before a block or EOF erases it.
        if let Some(since) = inner.waits.take() {
            let (end, limit) = self.read_deadline(since, inner.waited);
            if end.passed(now) {
                drop(inner);
                let _told = self.state.fail(BodyError::Timeout(limit));
                self.stir();
                return false;
            }
            inner.waited += now.saturating_duration_since(since);
        }
        inner.ended |= last;
        let wanted = !inner.unwanted;
        if wanted {
            // Not after every read: that would move all that is left each time.
            if inner.at >= inner.data.len() / 2 {
                let at = std::mem::take(&mut inner.at);
                inner.data.drain(..at);
            }
            inner.data.extend_from_slice(data);
        }
        inner.progress += data.len();
        if inner.progress >= BLOCK {
            inner.progress %= BLOCK;
            inner.waited = Duration::ZERO;
        }
        let reader = inner.stop_waiting();
        drop(inner);
        reader.into_iter().for_each(Waker::wake);
        wanted
    }
    /// The body has failed, and its state knows of that, unless nobody has the
    /// body any more.
    pub fn stir(&self) {
        let mut inner = lock(&self.inner);
        let data = inner.discard();
        let reader = inner.stop_waiting();
        if inner.dropped > 0 {
            self.ring(inner);
        } else {
            drop(inner);
        }
        drop(data);
        reader.into_iter().for_each(Waker::wake);
    }
    /// The next part of the response. There is room for another one then.
    pub fn collect(&self) -> Option<Part> {
        let mut inner = lock(&self.inner);
        // Stream::refill only calls again when the engine has accepted the
        // entire block, even if that took several window updates.
        let part = inner.part.take();
        if part.is_none() && !inner.sending {
            return None;
        }
        inner.sending = part.as_ref().is_some_and(|part| !part.block.is_empty());
        let writer = inner.writer.take();
        drop(inner);
        writer.into_iter().for_each(Waker::wake);
        part
    }
    /// Give the buffer of a part back.
    pub fn recycle(&self, mut block: Vec<u8>) {
        block.clear();
        let mut inner = lock(&self.inner);
        if inner.spare.capacity() == 0 && !inner.over {
            std::mem::swap(&mut inner.spare, &mut block);
        }
    }
    /// Wake whoever has waited for long enough. When to come back.
    pub fn tick(&self, now: Instant) -> Deadline {
        let mut inner = lock(&self.inner);
        let reader = if inner.give_up.passed(now) {
            inner.stop_waiting()
        } else {
            None
        };
        let writer = if inner.alarm.passed(now) {
            inner.alarm = Deadline::NEVER;
            inner.writer.take()
        } else {
            None
        };
        inner.armed = inner.until();
        let until = inner.armed;
        drop(inner);
        reader.into_iter().chain(writer).for_each(Waker::wake);
        until
    }
    /// The stream has ended before its reply, and the work on the request goes on.
    /// The body has come in whole and stays, unless more is left of it than there
    /// is `room` for. Then only a read of the rest finds that it is `lost`: whoever
    /// does not ask for it has no failed upload.
    pub fn leave(&self, room: Option<usize>, lost: &BodyError) {
        let mut inner = lock(&self.inner);
        inner.over = true;
        let at = std::mem::take(&mut inner.at);
        inner.data.drain(..at);
        inner.data.shrink_to_fit();
        let mut data = Vec::new();
        if room.is_some_and(|room| inner.data.capacity() > room) {
            data = std::mem::take(&mut inner.data);
            inner.lost = Some(lost.clone());
        }
        let writer = inner.writer.take();
        let buffers = (data, std::mem::take(&mut inner.spare), inner.part.take());
        drop(inner);
        drop(buffers);
        writer.into_iter().for_each(Waker::wake);
    }
    /// What the body takes up.
    pub fn held(&self) -> usize {
        lock(&self.inner).data.capacity()
    }
    /// The stream has ended, and so has the body. Everybody who
    /// waits for something is told. Again once the request is gone as well, whose
    /// waker is not to stay here.
    pub fn over(&self) {
        let mut inner = lock(&self.inner);
        inner.over = true;
        inner.unwanted = true;
        let wakers = [inner.stop_waiting(), inner.writer.take()];
        let buffers = (
            std::mem::take(&mut inner.data),
            std::mem::take(&mut inner.spare),
            inner.part.take(),
            inner.lost.take(),
        );
        inner.at = 0;
        drop(inner);
        drop(buffers);
        // This wakes a reader too, whose request looks here for the reason.
        self.state.close();
        wakers.into_iter().flatten().for_each(Waker::wake);
    }
    pub fn phase(&self) -> Phase {
        lock(&self.inner).phase
    }

    // The request's side.

    pub fn set_phase(&self, phase: Phase) {
        lock(&self.inner).phase = phase;
    }
    pub fn is_over(&self) -> bool {
        lock(&self.inner).over
    }
    /// A buffer to fill.
    pub fn buffer(&self) -> Vec<u8> {
        std::mem::take(&mut lock(&self.inner).spare)
    }
    /// Hand over the next part, once the connection has taken the last one. An
    /// error means that nobody will.
    pub async fn publish(&self, part: Part) -> Result<(), Over> {
        let mut part = Some(part);
        std::future::poll_fn(move |cx| {
            let waker = cx.waker().clone();
            let mut inner = lock(&self.inner);
            if inner.over {
                return Poll::Ready(Err(Over));
            }
            if inner.part.is_some() {
                let old = inner.writer.replace(waker);
                drop(inner);
                drop(old);
                return Poll::Pending;
            }
            inner.part = part.take();
            self.ring(inner);
            Poll::Ready(Ok(()))
        })
        .await
    }
    /// Wait for the last published block to pass both flow-control windows
    /// before asking a streamed source for more and starting its silence timer.
    pub async fn flushed(&self) -> Result<(), Over> {
        std::future::poll_fn(|cx| {
            let waker = cx.waker().clone();
            let mut inner = lock(&self.inner);
            if inner.over {
                return Poll::Ready(Err(Over));
            }
            if inner.part.is_none() && !inner.sending {
                return Poll::Ready(Ok(()));
            }
            let old = inner.writer.replace(waker);
            drop(inner);
            drop(old);
            Poll::Pending
        })
        .await
    }
    /// Have the task of `cx` woken at `end` at the latest.
    pub fn wake_at(&self, cx: &Context<'_>, end: Deadline) {
        let waker = cx.waker().clone();
        let mut inner = lock(&self.inner);
        let old = inner.writer.replace(waker);
        inner.alarm = end;
        let sooner = inner.until() < inner.armed;
        if sooner {
            self.ring(inner);
        } else {
            drop(inner);
        }
        drop(old);
    }
    /// There is nothing more to come from here.
    pub fn done(&self) {
        let mut inner = lock(&self.inner);
        inner.done = true;
        self.ring(inner);
    }
    /// Have the connection poll the request.
    pub fn call(&self) {
        let mut inner = lock(&self.inner);
        inner.due = true;
        self.ring(inner);
    }

    fn read_deadline(&self, since: Instant, waited: Duration) -> (Deadline, UploadLimit) {
        let total = self.state.total();
        // The reply is under way, and only the total holds for the rest.
        if self.state.answered() {
            (total, UploadLimit::Total)
        } else {
            let left = match straumr_time::limit(self.pace) {
                Some(pace) => pace.saturating_sub(waited),
                None => Duration::MAX,
            };
            let end = Deadline::after(since, left);
            if end < total {
                (end, UploadLimit::Progress)
            } else {
                (total, UploadLimit::Total)
            }
        }
    }

    fn poll_data(&self, cx: &Context<'_>, out: &mut [u8]) -> Poll<Result<usize, BodyError>> {
        let waker = cx.waker().clone();
        let now = (self.clock)();
        let mut inner = lock(&self.inner);
        if inner.unwanted {
            return Poll::Ready(Err(BodyError::Unavailable));
        }
        // Body checked before entering the feed. Under the same lock as
        // stir, either we see the failure or stir will see our reader.
        if let Some(error) = self.state.failure() {
            return Poll::Ready(Err(error.clone()));
        }
        if let Some(lost) = inner.lost.take() {
            drop(inner);
            self.state.lose(lost);
            return Poll::Ready(Err(self.state.gone()));
        }
        let n = out.len().min(inner.data.len() - inner.at);
        if n > 0 {
            out[..n].copy_from_slice(&inner.data[inner.at..inner.at + n]);
            inner.at += n;
            inner.taken += n;
            let empty = inner.at == inner.data.len();
            // A body that comes slowly keeps no large buffer.
            let old = (empty && inner.data.capacity() > BLOCK).then(|| {
                inner.at = 0;
                std::mem::take(&mut inner.data)
            });
            // Several short reads on different streams can exhaust the
            // connection window. Ring even if the reader never polls again.
            // The bell coalesces reads until the next look.
            self.ring(inner);
            drop(old);
            return Poll::Ready(Ok(n));
        }
        if inner.ended {
            return Poll::Ready(Ok(0));
        }
        let since = *inner.waits.get_or_insert(now);
        let (end, limit) = self.read_deadline(since, inner.waited);
        if end.passed(now) {
            drop(inner);
            return Poll::Ready(Err(self.state.fail(BodyError::Timeout(limit))));
        }
        inner.give_up = end;
        let waited = inner.reader.replace(waker);
        // It may be the first to ask, or have made room.
        if waited.is_none() || inner.until() < inner.armed {
            self.ring(inner);
        } else {
            drop(inner);
        }
        drop(waited);
        Poll::Pending
    }
    fn park(&self, on: bool) {
        let mut inner = lock(&self.inner);
        inner.parks = Some(on);
        self.ring(inner);
    }
    /// Nobody reads the body, now or later.
    pub fn let_go(&self) {
        let mut inner = lock(&self.inner);
        inner.unwanted = true;
        let data = (inner.discard(), inner.lost.take());
        let reader = inner.stop_waiting();
        if inner.dropped + inner.taken > 0 {
            self.ring(inner);
        } else {
            drop(inner);
        }
        drop((data, reader));
    }
}
/// The stream has ended.
#[derive(Debug)]
pub(super) struct Over;

/// Has the connection poll a request that has no task of its own.
pub(super) struct Caller(pub Arc<Mail>);
impl Wake for Caller {
    fn wake(self: Arc<Self>) {
        self.0.call();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.call();
    }
}

/// The body of a request, as it comes in.
pub(super) struct Incoming(pub Arc<Mail>);
impl Feed for Incoming {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut [u8],
        _: bool,
    ) -> Poll<Result<usize, BodyError>> {
        self.0.poll_data(cx, out)
    }
    fn park(&mut self, on: bool) {
        self.0.park(on);
    }
}
impl Drop for Incoming {
    fn drop(&mut self) {
        self.0.let_go();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BodyFraming, BodyLimit, web::Body};
    use futures_lite::future::block_on;

    #[test]
    fn a_failed_read_returns_unread_credit_before_the_body_is_dropped() {
        for expired in [false, true] {
            let clock = Instant::now;
            let total = if expired {
                Deadline::at(clock())
            } else {
                Deadline::NEVER
            };
            let state = Arc::new(UploadState::duplex(BodyFraming::Chunked, total, clock));
            let mail = Mail::new(1, Arc::default(), Arc::clone(&state), clock, Duration::MAX);
            let mut body = Body::new(Box::new(Incoming(Arc::clone(&mail))), state);
            body.enter(BodyLimit(0)).unwrap();
            assert!(mail.deliver(&[1; BLOCK], false));
            for _ in 0..2 {
                let error = block_on(body.read(&mut [0])).unwrap_err();
                if expired {
                    assert!(matches!(error, BodyError::Timeout(UploadLimit::Total)));
                } else {
                    assert!(matches!(error, BodyError::TooLarge));
                }
            }
            let look = mail.look();
            // A route limit consumes one probe byte. A timeout consumes none.
            assert_eq!(look.taken, usize::from(!expired));
            assert_eq!(look.dropped, BLOCK - look.taken);
            drop(body);
            assert_eq!(mail.look().dropped, 0);
        }
    }
}
