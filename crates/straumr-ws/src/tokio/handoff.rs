//! A poll owns the boxed connection. Only the handoff and the last
//! observations are shared. In particular a sleep can run its destructor
//! or a transport can open another socket without holding either lock.
#[cfg(test)]
use std::time::Instant;

use super::wakers::Notify;
use super::*;

pub(super) struct Shared<S> {
    parked: ParkedLock<Parked<S>>,
    pub(super) wakers: Arc<Wakers>,
    clock: straumr_base::Shared<dyn Clock>,
    start: crate::driver::epoch::Epoch,
    role: Role,
    limits: Limits,
}

struct Parked<S> {
    core: Option<Box<Core<S>>>,
    stats: Stats,
    state: State,
    // A setter can retire the clock while a poll owns Core. This can
    // precede Core::abort, which only that owner can perform.
    panicked: Option<crate::driver::DriverAborted>,
    admission: Admission,
}

// start_send has no Context and cannot wait behind a receive. Keep the
// reservation until publication, including while a mask source runs.
// The sender must see any refusal even during a subsequent receive.
#[derive(Default)]
pub(super) enum Admission {
    #[default]
    Vacant,
    Encoding,
    Deferred(Box<Deferred>),
}

// Reuse the reservation to report a failure. In particular, telling the
// sender that allocation failed must not require a second allocation.
pub(super) enum Deferred {
    Waiting(Message),
    Failed(Error),
}

impl Admission {
    fn take_failure(&mut self) -> Option<Error> {
        if let Self::Deferred(item) = self
            && matches!(**item, Deferred::Failed(_))
            && let Self::Deferred(item) = core::mem::take(self)
            && let Deferred::Failed(error) = *item
        {
            return Some(error);
        }
        None
    }

    fn take_waiting(&mut self) -> Option<Box<Deferred>> {
        if let Self::Deferred(item) = self
            && matches!(**item, Deferred::Waiting(_))
            && let Self::Deferred(item) = core::mem::replace(self, Self::Encoding)
        {
            return Some(item);
        }
        None
    }
}

/// Exclusive ownership from removal under Parked through publication.
/// A concurrent setter can interrupt the owner but cannot retire its core.
struct Checkout<'a, S> {
    held: Option<Held<'a, S>>,
    wakers: &'a Arc<Wakers>,
}
enum Held<'a, S> {
    Whole(&'a mut Core<S>),
    Split(&'a Shared<S>, Box<Core<S>>),
}

/// Collected while publishing. All foreign code runs after unlocking.
struct Afterwards {
    own: Option<CallerWaker>,
    other: Option<CallerWaker>,
    timer: Option<Timer>,
    cancelled: Option<Admission>,
}
impl Afterwards {
    fn finish(self, wake_owner: bool) {
        discard(self.cancelled);
        discard(self.timer);
        if wake_owner {
            wake_all(self.own);
        }
        wake_all(self.other);
    }
}

impl<'a, S> Checkout<'a, S> {
    fn new(shared: &'a Shared<S>, core: Box<Core<S>>) -> Self {
        Self {
            held: Some(Held::Split(shared, core)),
            wakers: &shared.wakers,
        }
    }
    fn whole(ws: &'a mut WebSocket<S>) -> Self {
        Self {
            held: Some(Held::Whole(&mut ws.core)),
            wakers: &ws.wakers,
        }
    }
    fn core(&mut self) -> &mut Core<S> {
        match self.held.as_mut().expect("checked out until publication") {
            Held::Whole(core) => core,
            Held::Split(_, core) => core,
        }
    }
    fn publish(&mut self, place: Option<&mut Parked<S>>) {
        if let (Some(Held::Split(shared, mut core)), Some(place)) = (self.held.take(), place) {
            if core.panicked.is_none() {
                core.apply_change(&shared.wakers);
            }
            place.stats = core.driver.phase.conn.stats();
            place.state = core.driver.phase.conn.state();
            place.panicked = core.panicked;
            if matches!(place.admission, Admission::Encoding) {
                place.admission = Admission::Vacant;
            }
            place.core = Some(core);
        }
    }

    // Announce the failure before releasing the lock to abort the engine.
    // Another setter can have failed first while this poll was inside a callback.
    fn retire(&mut self, side: Side, cause: crate::driver::DriverAborted) -> Afterwards {
        let shared = match &self.held {
            Some(Held::Split(shared, _)) => Some(*shared),
            _ => None,
        };
        let cause = shared.map_or(cause, |s| *s.parked.lock().panicked.get_or_insert(cause));
        let timer = self.core().abort(cause);
        let mut place = shared.map(|s| s.parked.lock());
        let cancelled = place.as_mut().and_then(|place| {
            let Admission::Deferred(item) = &place.admission else {
                return None;
            };
            if matches!(**item, Deferred::Waiting(_)) {
                Some(core::mem::take(&mut place.admission))
            } else {
                None
            }
        });
        self.publish(place.as_deref_mut());
        let (own, other) = self.wakers.finish(side, Notify::BOTH);
        drop(place);
        Afterwards {
            timer,
            cancelled,
            own,
            other,
        }
    }
}
impl<S> Drop for Checkout<'_, S> {
    fn drop(&mut self) {
        if self.held.is_some() {
            self.retire(Side::Recv, crate::driver::DriverAborted::Poll)
                .finish(true);
        }
    }
}

pub(super) fn set_whole<S>(ws: &mut WebSocket<S>, rules: Keepalive) {
    if ws.core.panicked.is_some() {
        return;
    }
    let mut checkout = Checkout::whole(ws);
    // panic: retire and publish before returning the original panic to the caller.
    match catch_unwind(AssertUnwindSafe(|| checkout.core().session_time())) {
        Ok(now) => {
            checkout.core().driver.phase.conn.set_keepalive(rules, now);
            checkout.publish(None);
            checkout.wakers.fire();
        }
        Err(panic) => {
            checkout
                .retire(Side::Recv, crate::driver::DriverAborted::KeepaliveClock)
                .finish(true);
            // panic: the setter owns its clock failure.
            resume_unwind(panic);
        }
    }
}

impl<S> Shared<S> {
    pub(super) fn new(ws: WebSocket<S>) -> Self {
        let mut core = ws.core;
        // While split, the sender needs access to a refusal even when the
        // receiver owns the core. Only a completed refusal can cross here.
        let admission = core::mem::take(&mut core.admission);
        let conn = &core.driver.phase.conn;
        Self {
            clock: core.clock.clone(),
            start: core.start,
            role: conn.role(),
            limits: *conn.limits(),
            parked: ParkedLock::new(Parked {
                stats: conn.stats(),
                state: conn.state(),
                panicked: core.panicked,
                core: Some(core),
                admission,
            }),
            wakers: ws.wakers,
        }
    }

    #[cfg(test)]
    pub(super) fn unlocked(&self) -> bool {
        self.parked.try_lock().is_some()
    }

    fn clock_failed(&self) {
        let mut parked = self.parked.lock();
        if parked.panicked.is_some() {
            return;
        }
        parked.panicked = Some(crate::driver::DriverAborted::KeepaliveClock);
        let Some(core) = parked.core.take() else {
            // The poll owner publishes the abort and wakes both waiters.
            self.wakers.interrupt();
            return;
        };
        drop(parked);
        Checkout::new(self, core)
            .retire(Side::Recv, crate::driver::DriverAborted::KeepaliveClock)
            .finish(true);
    }

    fn set_keepalive(&self, rules: Keepalive) {
        if self.parked.lock().panicked.is_some() {
            return;
        }
        // panic: publish the failure before the setter unwinds.
        let now = match catch_unwind(AssertUnwindSafe(|| {
            straumr_base::time::now(self.clock.as_ref())
        })) {
            Ok(now) => self.start.elapsed(now),
            Err(panic) => {
                self.clock_failed();
                // panic: goes on in the caller, whose clock it came from.
                resume_unwind(panic);
            }
        };
        let mut parked = self.parked.lock();
        if parked.panicked.is_some() {
            return;
        }
        let Some(core) = &mut parked.core else {
            self.wakers.change(rules, now);
            return;
        };
        core.driver.phase.conn.set_keepalive(rules, now);
        let waiting = self.wakers.signal();
        drop(parked);
        wake_all(waiting.into_iter().flatten());
    }

    fn check_reservation(&self, parked: &Parked<S>, message: &Message) -> Result<(), Error> {
        if let Some(cause) = parked.panicked {
            return Err(io::Error::other(cause).into());
        }
        if !matches!(parked.admission, Admission::Vacant) {
            return Err(Error::Send(crate::engine::SendRefusal::Busy));
        }
        // An OwnedCloseFrame has a code and a reason of the wire
        // and fits the Close headroom. Only the writer checks initiation
        // for this role, so a server's 1010 refusal can still be deferred.
        self.limits.check_reservation(self.role, message)?;
        Ok(())
    }
}

macro_rules! observations {
    ($half:ident) => {
        impl<S> $half<S> {
            /// Counters through the last completed poll, even while the other
            /// task is receiving an unfinished message. See [`WebSocket::split`].
            #[must_use]
            pub fn stats(&self) -> Stats {
                self.0.parked.lock().stats
            }

            /// Closing state through the last completed poll. See [`WebSocket::split`].
            #[must_use]
            pub fn state(&self) -> State {
                self.0.parked.lock().state
            }

            /// The connection's limits. See [`WebSocket::split`].
            #[must_use]
            pub fn limits(&self) -> &Limits {
                &self.0.limits
            }

            /// As [`WebSocket::set_keepalive`], for both halves.
            pub fn set_keepalive(&mut self, keepalive: Keepalive) {
                self.0.set_keepalive(keepalive);
            }
        }
    };
}
observations!(RecvHalf);
observations!(SendHalf);

impl<S> RecvHalf<S> {
    /// Recovers the whole socket, including its stream and buffered data.
    /// A stream reference requires both halves because a poll can be using
    /// the stream and a callback could itself try to drive the other half.
    ///
    /// # Errors
    ///
    /// Returns both halves unchanged if they came from different sockets.
    ///
    /// # Examples
    ///
    /// See [`WebSocket::split`].
    pub fn reunite(self, send: SendHalf<S>) -> Result<WebSocket<S>, (Self, SendHalf<S>)> {
        if !Arc::ptr_eq(&self.0, &send.0) {
            return Err((self, send));
        }
        let shared = Arc::clone(&self.0);
        drop(self);
        drop(send);
        let shared = Arc::into_inner(shared).expect("only the two halves own the connection");
        let mut parked = shared.parked.into_inner();
        let mut core = parked.core.take().expect("both halves are idle");
        core.wanted = [None; 2];
        // Neither half can still be polling. Keep the original reservation
        // through reunite and resplit, including on allocation failure.
        debug_assert!(match &parked.admission {
            Admission::Vacant => true,
            Admission::Deferred(item) => matches!(**item, Deferred::Failed(_)),
            Admission::Encoding => false,
        });
        core.admission = parked.admission;
        Ok(WebSocket {
            core,
            wakers: shared.wakers,
        })
    }
}

pub(super) enum Access<'a, S> {
    Whole(&'a mut WebSocket<S>),
    Split(&'a Shared<S>),
}

trait Job<S, R>: Sized {
    const SIDE: Side;
    fn reservation(&mut self) -> Option<Message> {
        None
    }
    fn run(self, core: &mut Core<S>, turn: &mut Turn<'_, '_>) -> Poll<R>;
}
struct Receive<F>(F);
struct SendTurn<F>(F);
struct Reserve(Message);
impl<S, R, F: FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>> Job<S, R> for Receive<F> {
    const SIDE: Side = Side::Recv;
    fn run(self, core: &mut Core<S>, turn: &mut Turn<'_, '_>) -> Poll<R> {
        (self.0)(core, turn)
    }
}
impl<S, F: FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<Result<(), Error>>>
    Job<S, Result<(), Error>> for SendTurn<F>
{
    const SIDE: Side = Side::Send;
    fn run(self, core: &mut Core<S>, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        (self.0)(core, turn)
    }
}
impl<S> Job<S, Result<(), Error>> for Reserve {
    const SIDE: Side = Side::Send;
    fn reservation(&mut self) -> Option<Message> {
        Some(core::mem::replace(&mut self.0, Message::Close(None)))
    }
    fn run(self, core: &mut Core<S>, turn: &mut Turn<'_, '_>) -> Poll<Result<(), Error>> {
        Poll::Ready(core.enqueue(&self.0, turn))
    }
}

impl<S> Access<'_, S> {
    pub(super) fn receive<R>(
        self,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        self.poll(cx, Receive(run))
            .expect("only a sender can be refused")
    }

    pub(super) fn send(
        self,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<Result<(), Error>>,
    ) -> Poll<Result<(), Error>> {
        self.poll(cx, SendTurn(run))?
    }

    pub(super) fn start_send(self, mut item: Message) -> Result<(), Error> {
        // A split send may be parked. Release excess capacity before taking a lock,
        // even if the receiver takes the core between here and checkout.
        if let Self::Split(shared) = &self {
            let limit = shared.limits.max_output();
            match &mut item {
                Message::Text(text) if text.capacity() as u64 > limit => {
                    *text = core::mem::take(text).into_boxed_str().into_string();
                }
                Message::Binary(bytes) if bytes.capacity() as u64 > limit => {
                    *bytes = core::mem::take(bytes).into_boxed_slice().into_vec();
                }

                _ => {}
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        match self.poll(&mut cx, Reserve(item))? {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(()), // reserved by the receiving turn
        }
    }

    fn poll<R, J: Job<S, R>>(self, cx: &mut Context<'_>, mut job: J) -> Result<Poll<R>, Error> {
        let side = J::SIDE;
        let mine = CallerWaker::new(cx.waker());
        let (mut checkout, shared, registration) = match self {
            Self::Whole(ws) => {
                if side == Side::Send
                    && let Some(error) = ws.core.admission.take_failure()
                {
                    return Err(error);
                }
                let registration = ws.wakers.begin(side, mine);
                (Checkout::whole(ws), None, registration)
            }
            Self::Split(shared) => {
                let wakers = &shared.wakers;
                let mut parked = shared.parked.lock();
                if side == Side::Send
                    && let Some(error) = parked.admission.take_failure()
                {
                    return Err(error);
                }
                let Some(boxed) = parked.core.take() else {
                    if let Some(message) = job.reservation() {
                        if let Err(error) = shared.check_reservation(&parked, &message) {
                            drop(parked);
                            return Err(error);
                        }
                        parked.admission =
                            Admission::Deferred(Box::new(Deferred::Waiting(message)));
                    } else {
                        let old = wakers.contend(side, mine);
                        drop(parked);
                        drop(old);
                    }
                    return Ok(Poll::Pending);
                };
                (
                    Checkout::new(shared, boxed),
                    Some(shared),
                    wakers.begin(side, mine),
                )
            }
        };
        let wakers = checkout.wakers;
        let core = checkout.core();
        let both = Waker::from(Arc::clone(wakers));
        let reports = Reports::begin();
        let (replaced, absent) = registration;
        core.wanted[side.index()] = None;
        if absent {
            core.wanted[side.other().index()] = None;
        }
        let mut turn = Turn {
            cx: &mut Context::from_waker(&both),
            wakers,
            split: shared.is_some(),
            side,
            budget: straumr_host::stream::Budget::default(),
            again: false,
            tell_other: false,
        };
        let (state, abandoned) = (
            core.driver.phase.conn.state(),
            core.driver.phase.conn.output_loss().is_some(),
        );
        let mut result = Poll::Pending;
        // panic: goes on once the peer can see the aborted connection.
        let mut caught = catch_unwind(AssertUnwindSafe(|| {
            result = job.run(core, &mut turn);
            if core.wanted == [None, None] && !wakers.interrupted() {
                core.retire_timer();
            }
        }));

        // Either take the reservation or keep the handoff locked until the
        // core is back. A reservation cannot land between those two steps.
        let mut parked = shared.map(|s| s.parked.lock());
        if let Some(shared) = shared
            && let Some(place) = &mut parked
            && let Some(mut item) = place.admission.take_waiting()
        {
            drop(parked);
            let mut failed = false;
            if caught.is_ok()
                && !wakers.interrupted()
                && let Deferred::Waiting(message) = &*item
            {
                // panic: a deferred send has the same fate as a direct one.
                match catch_unwind(AssertUnwindSafe(|| core.enqueue(message, &turn))) {
                    Ok(Ok(())) => turn.again = true,
                    Ok(Err(error)) => {
                        *item = Deferred::Failed(error);
                        failed = true;
                    }
                    Err(panic) => caught = Err(panic),
                }
            }
            let admission = if failed {
                Admission::Deferred(item)
            } else {
                drop(item);
                Admission::Vacant
            };
            let mut place = shared.parked.lock();
            place.admission = admission;
            turn.tell_other = true;
            parked = Some(place);
        }

        let after = if caught.is_err() || wakers.interrupted() {
            if let Some(place) = &mut parked {
                place
                    .panicked
                    .get_or_insert(crate::driver::DriverAborted::Poll);
            }
            drop(parked);
            checkout.retire(side, crate::driver::DriverAborted::Poll)
        } else {
            // The peer may need to arm a timer this poll used up.
            turn.tell_other |= state != core.driver.phase.conn.state()
                || abandoned != core.driver.phase.conn.output_loss().is_some()
                || (core.timer.is_none() && core.wanted[side.other().index()].is_some());
            checkout.publish(parked.as_deref_mut());
            let (own, other) = wakers.finish(
                side,
                Notify {
                    own: turn.again || result.is_ready(),
                    other: turn.tell_other,
                },
            );
            drop(parked);
            Afterwards {
                own,
                other,
                timer: None,
                cancelled: None,
            }
        };
        drop(replaced);
        if let Err(panic) = caught {
            contain(|| reports.finish());
            after.finish(false);
            discard(result);
            // panic: the task that called the poll owns this panic.
            resume_unwind(panic);
        }
        after.finish(result.is_pending());
        reports.finish();
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
