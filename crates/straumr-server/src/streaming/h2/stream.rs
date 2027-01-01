//! What the connection has of each request. While its stream is open that is a [`Stream`].
//! After that it is a [`Retained`], for as long as the work on it goes on: that has nothing
//! to send, and the engine has no more events for it, since whatever ends a stream here has
//! ended it there too, or ends the connection. [`Outlived`] has all of those.
use super::{
    Urgency,
    mail::{End, Look, Mail, Part},
};
use crate::{
    Phase,
    pace::Pace,
    streaming::{OnDisconnect, Whose, config::WorkPhase},
    time::Deadline,
    tuning::streaming::KEPT_UPLOADS,
};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Waker},
};
use straumr_base::panics::discard;
use straumr_http_core::{
    HeaderField,
    h2::{
        conn::{
            AfterHeaders, DataOffer, ReplyHead, ReplyTo, ResponsePlan, SendError, SendProgress,
            SendState, ServerConn,
        },
        frame::StreamId,
    },
};

/// How much of a completed upload may outlive its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Retention {
    ConnectionLost,
    FirstReset,
    Remaining(usize),
}
impl Retention {
    pub fn reset(kept: usize) -> Self {
        if kept == 0 {
            Self::FirstReset
        } else {
            Self::Remaining(KEPT_UPLOADS.saturating_sub(kept))
        }
    }

    pub fn holds(self, capacity: usize) -> bool {
        match self {
            Self::ConnectionLost | Self::FirstReset => true,
            Self::Remaining(bytes) => capacity <= bytes,
        }
    }
}

pub(super) enum Running<'a> {
    /// Polled by the connection.
    Here(Pin<Box<dyn Future<Output = ()> + Send + 'a>>),
    #[cfg(feature = "tokio")]
    Task(tokio::task::JoinHandle<()>),
}
impl Drop for Running<'_> {
    fn drop(&mut self) {
        match self {
            // What it holds is the application's, and may panic.
            Self::Here(work) => {
                let work = std::mem::replace(work, Box::pin(async {}));
                discard(work);
            }
            #[cfg(feature = "tokio")]
            Self::Task(task) => task.abort(),
        }
    }
}

/// A request, from its head until neither its stream nor its work is left.
pub(super) struct Request<'a> {
    pub mail: Arc<Mail>,
    pub whose: Whose,
    pub waker: Waker,
    pub work: Option<Running<'a>>,
    /// The synchronous work there is for it, which nobody can drop.
    pub busy: Arc<AtomicUsize>,
    pub until: Deadline,
}
impl Request<'_> {
    /// Go on with the work, if it is this connection that polls it.
    pub fn advance(&mut self, look: &Look) {
        self.until = look.until;
        if look.due
            && let Some(Running::Here(work)) = &mut self.work
        {
            let done = work.as_mut().poll(&mut Context::from_waker(&self.waker));
            if done.is_ready() {
                // It may have been called once more than it takes to finish.
                self.work = None;
            }
        }
    }
    /// Wake whoever has waited for long enough. When to come back.
    pub fn tick(&mut self, now: straumr_base::time::Reading) -> Deadline {
        if self.until.passed(now).unwrap_or(true) {
            self.until = self.mail.tick(now);
        }
        self.until
    }
    /// Its stream is over, and whoever works on it is told.
    pub fn shut(&self) {
        self.mail.over();
        // The upload cannot fail any more, and the work may never come back.
        self.whose.upload_over();
    }
    /// The body goes as well. Whoever still reads it hears why, so this comes
    /// before the work on the request is dropped.
    pub fn lose(&self, lost: &crate::failure::Loss) {
        self.mail.state.lose(lost);
    }
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.work = None;
        // Now that nobody leaves another waker there.
        self.shut();
    }
}

/// A request whose stream is over.
pub(super) struct Retained<'a> {
    pub request: Request<'a>,
    /// The connection has let go of it, or its client has, before its work was done. So
    /// synchronous code that it has called can go on behind the work.
    cut: bool,
}
impl Retained<'_> {
    /// Drop the work.
    pub fn halt(&mut self) {
        self.cut |= self.request.work.take().is_some();
    }
}

/// The requests without a stream. Each keeps its place among the concurrent ones.
#[derive(Default)]
pub(super) struct Outlived<'a> {
    /// Those whose work goes on. Boxed, as the streams of the connection are.
    requests: BTreeMap<StreamId, Box<Retained<'a>>>,
    /// The synchronous work of those that were cut and have no other left.
    left: Vec<(StreamId, Arc<AtomicUsize>)>,
}
impl<'a> Outlived<'a> {
    /// Take what is left of a request. This alone decides what stays of it.
    pub fn take(&mut self, number: StreamId, retained: Retained<'a>) {
        if retained.request.work.is_some() {
            self.requests.insert(number, Box::new(retained));
        } else if retained.cut {
            self.left.push((number, Arc::clone(&retained.request.busy)));
        }
    }
    /// See what one of them has to say, if it is still there.
    pub fn hear(&mut self, number: StreamId) {
        let Some(retained) = self.requests.get_mut(&number) else {
            return;
        };
        let look = retained.request.mail.look();
        retained.request.advance(&look);
        // It may have rung again by now, to say that it is done.
        if look.done
            && let Some(mut retained) = self.requests.remove(&number)
        {
            retained.request.work = None;
            self.take(number, *retained);
        }
    }
    /// Whether any work goes on. Synchronous code alone does not count: nobody waits for it.
    pub fn has_work(&self) -> bool {
        !self.requests.is_empty()
    }
    /// Those that still have a place.
    pub fn places(&mut self) -> impl Iterator<Item = StreamId> + '_ {
        // Whoever still has the counter can begin something.
        self.left.retain(|(_, busy)| Arc::strong_count(busy) > 1);
        self.left
            .iter()
            .filter(|(_, busy)| busy.load(Ordering::Acquire) > 0)
            .map(|(id, _)| *id)
            .chain(self.requests.keys().copied())
    }
    /// How much of another upload may stay. What there is of these is asked each time, and
    /// not counted along: their readers let go of it on threads of their own, and it only
    /// gets less, so the sum is never too small.
    pub fn room(&self) -> Retention {
        let held = self.requests.values().map(|kept| kept.request.mail.held());
        Retention::reset(held.sum())
    }
    /// As [`Request::tick`], for all of them.
    pub fn tick(&mut self, now: straumr_base::time::Reading) -> Deadline {
        let mut end = Deadline::Never;
        for retained in self.requests.values_mut() {
            end = end
                .earlier(retained.request.tick(now))
                .unwrap_or(Deadline::At(now));
        }
        end
    }
    pub fn lose(&self, lost: &crate::failure::Loss) {
        for retained in self.requests.values() {
            retained.request.lose(lost);
        }
    }
    #[cfg(test)]
    pub fn requests(&self) -> impl Iterator<Item = &Request<'a>> {
        self.requests.values().map(|retained| &retained.request)
    }
    /// As if a request had been cut off with this synchronous work.
    #[cfg(test)]
    pub fn leave(&mut self, number: StreamId, busy: Arc<AtomicUsize>) {
        self.left.push((number, busy));
    }
    /// End what work there is.
    pub fn clear(&mut self) {
        self.requests.clear();
    }
}

/// A request whose stream the engine still has.
pub(super) struct Stream<'a> {
    pub request: Request<'a>,
    pub reply_to: ReplyTo,
    /// All of the request is there.
    pub complete: bool,
    /// It wants to be told to send its body.
    pub interim: Continue,
    pub urgency: Urgency,
    pub head: Option<ReplyHead>,
    pub block: Vec<u8>,
    pub at: usize,
    pub end: Option<End>,
    pub stall: Pace,
    /// Behind it among those that can send, while the connection goes through them.
    pub next: Option<StreamId>,
}

/// What [`Stream::send`] has come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Sent {
    /// There is more to come, now or later.
    More,
    /// That was the end of the reply.
    Ended,
}
/// Why there is no more of a reply.
pub(super) enum SendFailure {
    /// It could not be made. Whoever has found that has reported it.
    Reported,
    /// The engine does not take it, and nobody knows of that yet.
    Engine(SendError),
}
impl From<SendError> for SendFailure {
    fn from(error: SendError) -> Self {
        Self::Engine(error)
    }
}

impl<'a> Stream<'a> {
    pub fn pending(&self) -> usize {
        self.block.len() - self.at
    }
    /// Whether the client has let through all there is so far, and there is no more by now.
    pub fn rests(&self) -> bool {
        self.head.is_none()
            && self.end.is_none()
            && self.pending() == 0
            && self.request.mail.rests()
    }
    /// Get the next part of the reply, if there is nothing left of the last.
    pub fn refill(&mut self) {
        if self.head.is_some() || self.end.is_some() || self.pending() > 0 {
            return;
        }
        let Some(Part { head, block, end }) = self.request.mail.collect() else {
            return;
        };
        let head = head.map(|(head, timeout)| {
            self.stall = Pace::new(timeout);
            head
        });
        (self.head, self.end, self.at) = (head, end, 0);
        let old = std::mem::replace(&mut self.block, block);
        if old.capacity() > 0 {
            self.request.mail.recycle(old);
        }
    }
    /// Whether it has something that can go out now.
    pub fn is_ready(&self, engine: &ServerConn) -> bool {
        if self.head.is_some() || self.interim == Continue::Due {
            true
        } else if self.pending() > 0 {
            // An invalid offer must reach send_data for its error.
            matches!(
                engine.send_state(self.reply_to.stream()),
                SendState::Ready(_) | SendState::NoContent
            )
        } else {
            self.end.is_some()
        }
    }
    /// Bytes of the body, and whether that is all of it. False if the bytes are
    /// not wanted.
    pub fn take(&mut self, data: &[u8], last: bool) -> bool {
        self.complete |= last;
        // It has begun by itself.
        self.interim = Continue::None;
        self.request.mail.deliver(data, last)
    }
    /// The next block, or whatever else is due.
    pub fn send(&mut self, engine: &mut ServerConn) -> Result<Sent, SendFailure> {
        let stream = self.reply_to.stream();
        // A final reply or a failed job supersedes an unsent 100.
        if self.interim == Continue::Due {
            self.interim = Continue::None;
            if self.head.is_none() && self.end.is_none() {
                let plan = engine.send_headers(
                    stream,
                    straumr_http_core::status::CONTINUE,
                    &[],
                    AfterHeaders::More,
                )?;
                debug_assert_eq!(plan, ResponsePlan::Interim);
                return Ok(Sent::More);
            }
        }
        if let Some(head) = self.head.take() {
            self.interim = Continue::None;
            if head.send(engine)? == ResponsePlan::Ended {
                return Ok(Sent::Ended);
            }
        }
        let last = matches!(self.end, Some(End::Whole(None)));
        if self.pending() > 0 {
            let rest = &self.block[self.at..];
            let progress = engine.send_data(
                stream,
                if last {
                    DataOffer::End(rest)
                } else {
                    DataOffer::More(rest)
                },
            )?;
            let n = progress.accepted();
            self.at += n;
            self.stall.moved(n);
            match progress {
                SendProgress::Partial(_) => return Ok(Sent::More),
                SendProgress::Ended(_) => {
                    self.end = None;
                    return Ok(Sent::Ended);
                }
                SendProgress::Taken(_) => {}
            }
        } else if last {
            engine.send_data(stream, DataOffer::End(&[]))?;
        }
        match self.end.take() {
            None => Ok(Sent::More),
            Some(End::Whole(None)) => Ok(Sent::Ended),
            Some(End::Whole(Some(trailers))) => {
                let fields: Vec<_> = trailers
                    .fields()
                    .map(|(name, value)| HeaderField::new(name.as_bytes(), value))
                    .collect();
                match engine.send_trailers(stream, &fields) {
                    Ok(()) => Ok(Sent::Ended),
                    // The head or last body block in this turn can have
                    // filled the output. Keep the trailers until fill runs
                    // again after the transport drains it.
                    Err(SendError::OutputFull) => {
                        self.end = Some(End::Whole(Some(trailers)));
                        Ok(Sent::More)
                    }
                    Err(error) => Err(error.into()),
                }
            }
            Some(End::Broken) => Err(SendFailure::Reported),
        }
    }
    /// The stream is over, and its reply goes. Nobody is told here: in which order that
    /// happens, and if the work is dropped, is for whoever ends it.
    pub fn into_retained(self: Box<Self>) -> Retained<'a> {
        Retained {
            request: self.request,
            cut: false,
        }
    }
    /// The client has left it, or all of them, or the connection is over. If the
    /// work goes on, it can still read an upload that has come in whole, unless
    /// more than `room` is left of that.
    pub fn abandon(
        self: Box<Self>,
        lost: &crate::failure::Loss,
        policy: OnDisconnect,
        room: impl FnOnce() -> Retention,
    ) -> Retained<'a> {
        let complete = self.complete;
        let mut retained = self.into_retained();
        let request = &retained.request;
        request.mail.state.reports.reply.end(lost);
        let phase = request.mail.disconnect();
        let ends = policy.watches(if phase == Phase::Response {
            WorkPhase::Source
        } else {
            WorkPhase::Handler
        });
        // Also if the work is let go on. It can end before synchronous code does
        // that it has called.
        retained.cut = request.work.is_some();
        if complete && !ends && retained.cut {
            request.whose.upload_over();
            request.mail.leave(room(), lost);
            return retained;
        }
        request.lose(lost);
        request.shut();
        if ends {
            retained.halt();
        }
        retained
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Continue {
    None,
    Expected,
    Due,
}
