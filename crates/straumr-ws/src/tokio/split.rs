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
    clock: Arc<dyn Clock>,
    start: crate::keepalive::Epoch,
    role: Role,
    limits: Limits,
}

struct Parked<S> {
    core: Option<Box<Core<S>>>,
    stats: Stats,
    state: State,
    panicked: Option<crate::DriverAborted>,
    admission: Admission,
}

// start_send has no Context and cannot wait behind a receive. Keep the
// reservation until publication, including while a mask source runs.
// The sender must see any refusal even during a subsequent receive.
#[derive(Default)]
enum Admission {
    #[default]
    Vacant,
    Encoding,
    Completed(Error),
    Deferred(Box<Deferred>),
}

// Reuse the reservation to report a failure. In particular, telling the
// sender that allocation failed must not require a second allocation.
enum Deferred {
    Waiting(Message),
    Failed(Error),
}

impl Admission {
    fn take_failure(&mut self) -> Option<Error> {
        if matches!(self, Self::Completed(_))
            && let Self::Completed(e) = core::mem::take(self)
        {
            return Some(e);
        }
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
    fn retire(&mut self, side: Side, cause: crate::DriverAborted) -> Afterwards {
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
            self.retire(Side::Recv, crate::DriverAborted::Poll)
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
                .retire(Side::Recv, crate::DriverAborted::KeepaliveClock)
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
        // budget: fixed: only a completed refusal can cross a split
        let admission = core
            .refusal
            .take()
            .map_or(Admission::Vacant, Admission::Completed);
        let conn = &core.driver.phase.conn;
        Self {
            clock: Arc::clone(&core.clock),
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
        parked.panicked = Some(crate::DriverAborted::KeepaliveClock);
        let Some(core) = parked.core.take() else {
            // The poll owner publishes the abort and wakes both waiters.
            self.wakers.interrupt();
            return;
        };
        drop(parked);
        Checkout::new(self, core)
            .retire(Side::Recv, crate::DriverAborted::KeepaliveClock)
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
            return Err(Error::Send(crate::SendRefusal::Busy));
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
        core.refusal = parked.admission.take_failure();
        debug_assert!(matches!(parked.admission, Admission::Vacant));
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
                    // budget: caller
                    *text = core::mem::take(text).into_boxed_str().into_string();
                }
                Message::Binary(bytes) if bytes.capacity() as u64 > limit => {
                    // budget: caller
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
                    && let Some(error) = ws.core.refusal.take()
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
                // budget: fixed: at most one reservation and one existing
                // boxed connection moved into the local Option.
                let Some(boxed) = parked.core.take() else {
                    if let Some(message) = job.reservation() {
                        if let Err(error) = shared.check_reservation(&parked, &message) {
                            drop(parked);
                            return Err(error);
                        }
                        // budget: fixed: one reservation, moving the bounded message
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
                    // budget: caller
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
                place.panicked.get_or_insert(crate::DriverAborted::Poll);
            }
            drop(parked);
            checkout.retire(side, crate::DriverAborted::Poll)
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
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn parked_send_does_not_retain_spare_capacity() {
        let (stream, _peer) = ::tokio::io::duplex(64);
        let conn = Connection::server().with_limits(Limits::new().with_max_output(16));
        let (recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).unwrap().split();
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = Vec::with_capacity(1 << 20);
        bytes.push(7);
        assert!(
            recv.access()
                .receive(&mut cx, |_, _| {
                    send.start_send_unpin(Message::Binary(bytes)).unwrap();
                    let parked = recv.0.parked.lock();
                    let Admission::Deferred(item) = &parked.admission else {
                        panic!("no reservation")
                    };
                    let Deferred::Waiting(Message::Binary(bytes)) = &**item else {
                        panic!("wrong item")
                    };
                    assert_eq!(bytes.capacity(), 1);
                    Poll::Ready(())
                })
                .is_ready()
        );
    }

    #[tokio::test]
    async fn deferred_refusal_survives_a_new_checkout_and_resplit() {
        for resplit in [false, true] {
            let (stream, _peer) = ::tokio::io::duplex(64);
            let (recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
                .unwrap()
                .split();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                send.poll_ready_unpin(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(
                recv.access()
                    .receive(&mut cx, |_, _| {
                        send.start_send_unpin(Message::Close(Some(
                            crate::OwnedCloseFrame::new(CloseCode::MANDATORY_EXTENSION, "")
                                .unwrap(),
                        )))
                        .unwrap();
                        Poll::Ready(())
                    })
                    .is_ready()
            );
            let (recv, mut send) = if resplit {
                recv.reunite(send).unwrap().split()
            } else {
                (recv, send)
            };
            assert!(
                recv.access()
                    .receive(&mut cx, |_, _| {
                        assert!(matches!(
                            send.start_send_unpin(Message::text("refused")),
                            Err(Error::Send(
                                crate::SendRefusal::ServerCannotInitiateMandatoryExtension
                            ))
                        ));
                        Poll::Ready(())
                    })
                    .is_ready()
            );
            send.send("next").await.unwrap();
            assert_eq!(recv.stats().messages_out, 1);
        }
    }

    /// A Close of the peer in the same turn ends the connection first, and that is told and not
    /// the role.
    #[tokio::test]
    async fn a_peer_close_goes_before_a_deferred_role_refusal() {
        let (stream, _peer) = ::tokio::io::duplex(64);
        let wire = [0x88, 0x80, 0, 0, 0, 0];
        let (recv, mut send) = WebSocket::from_upgraded(stream, &wire, Connection::server())
            .unwrap()
            .split();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            send.poll_ready_unpin(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(
            recv.access()
                .receive(&mut cx, |core, _| {
                    let frame = crate::OwnedCloseFrame::new(CloseCode::MANDATORY_EXTENSION, "");
                    send.start_send_unpin(Message::Close(Some(frame.unwrap())))
                        .unwrap();
                    let conn = &mut core.driver.phase.conn;
                    assert!(matches!(conn.poll(), Ok(crate::Event::Close(None))));
                    Poll::Ready(())
                })
                .is_ready()
        );
        assert!(matches!(send.send("next").await, Err(Error::Closed)));
    }

    #[test]
    fn closing_is_send_for_every_form_of_a_frame() {
        fn is_send<T: Send>(_: T) {}
        fn check<'a>(
            socket: &mut WebSocket<::tokio::io::DuplexStream>,
            half: &mut SendHalf<::tokio::io::DuplexStream>,
            reason: &'a str,
            owned: &'a crate::OwnedCloseFrame,
        ) {
            let frame = crate::CloseFrame::new(CloseCode::NORMAL, reason).unwrap();
            is_send(socket.close(CloseCode::NORMAL));
            is_send(socket.close(frame));
            is_send(socket.close(owned));
            is_send(half.close(CloseCode::NORMAL));
            is_send(half.close(frame));
            is_send(half.close(owned));
        }
        let _ = check;
    }

    /// Each half makes every other call, so it is always the receiver whose flush is done. That is
    /// the sender's too, or it would begin another one for ever.
    #[tokio::test]
    async fn a_flush_that_the_other_half_finishes_is_done() {
        /// Puts off each new flush once.
        struct Lazy {
            put_off: bool,
            flushes: usize,
        }
        impl AsyncRead for Lazy {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Lazy {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.put_off = !self.put_off;
                if self.put_off {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        for sink in [false, true] {
            let stream = Lazy {
                put_off: false,
                flushes: 0,
            };
            let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
                .unwrap()
                .split();
            let mut cx = Context::from_waker(Waker::noop());
            {
                let mut sending = pin!(async {
                    if sink {
                        SinkExt::send(&mut send, Message::text("x")).await
                    } else {
                        send.send("x").await
                    }
                });
                let mut receiving = pin!(recv.recv());
                assert!(sending.as_mut().poll(&mut cx).is_pending());
                assert!(receiving.as_mut().poll(&mut cx).is_pending());
                let sent = sending.as_mut().poll(&mut cx);
                assert!(matches!(sent, Poll::Ready(Ok(()))), "{sent:?}");
            }
            // The next one is a new one, with nothing queued, and so is one behind another that
            // was given up.
            let mut whole = recv.reunite(send).unwrap();
            assert_eq!(whole.get_ref().flushes, 1);
            assert!(pin!(whole.flush()).poll(&mut cx).is_pending());
            whole.flush().await.unwrap();
            assert_eq!(whole.get_ref().flushes, 2);
            whole.flush().await.unwrap();
            assert_eq!(whole.get_ref().flushes, 3);
        }
    }

    /// The first is replaced, and the second woken in its own poll. Neither has a part in what
    /// comes of that poll, nor keeps the sender asleep.
    #[tokio::test]
    async fn a_waker_that_panics_leaves_its_poll_and_the_other_half_alone() {
        use std::sync::atomic::AtomicUsize;

        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (stream, _peer) = ::tokio::io::duplex(64);
        let (recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
            .unwrap()
            .split();
        let (waker, first) = straumr_test_support::hostile::waker();
        let polled = recv
            .access()
            .receive(&mut Context::from_waker(&waker), |_, _| Poll::<()>::Pending);
        assert!(polled.is_pending());
        drop(waker);
        assert_eq!(first.counts(), (0, 0));

        let sender = Arc::new(Count(AtomicUsize::new(0)));
        let (waker, second) = straumr_test_support::hostile::waker();
        let polled = recv
            .access()
            .receive(&mut Context::from_waker(&waker), |_, _| {
                // What the sender leaves here is seen to at the end, for which the receiver
                // comes again.
                send.start_send_unpin(Message::text("x")).unwrap();
                let waits = Waker::from(Arc::clone(&sender));
                let flushed = send.poll_flush_unpin(&mut Context::from_waker(&waits));
                assert!(flushed.is_pending());
                Poll::<()>::Pending
            });
        assert!(polled.is_pending());
        assert_eq!(first.counts(), (0, 1));
        assert_eq!(second.counts(), (1, 0));
        assert_eq!(sender.0.load(Ordering::Relaxed), 1);
        discard(waker);
        assert_eq!(second.counts(), (1, 1));
    }

    struct Brittle(AtomicBool, straumr_host::TokioClock);
    // own clock: the time is Tokio's, and nobody may sleep on it.
    impl Clock for Brittle {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.1.base()
        }
        fn now(&self) -> Instant {
            assert!(!self.0.load(Ordering::Relaxed), "clock retired");
            self.1.now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn a_setter_panic_interrupts_a_checked_out_receiver() {
        struct Woken(AtomicBool);
        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let clock = Arc::new(Brittle(
            AtomicBool::new(false),
            straumr_host::TokioClock::current(),
        ));
        let (stream, _peer) = ::tokio::io::duplex(64);
        let (mut recv, mut send) = WebSocket::from_upgraded_with_clock(
            stream,
            &[],
            Connection::server(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .split();
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let result = recv.access().receive(&mut cx, |core, turn| {
            clock.0.store(true, Ordering::Relaxed);
            let panic = catch_unwind(AssertUnwindSafe(|| send.set_keepalive(Keepalive::new())))
                .unwrap_err();
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"clock retired"));
            core.poll_recv(turn)
        });
        assert!(result.is_pending());
        assert!(woken.0.load(Ordering::Relaxed));
        assert_eq!(recv.state(), State::Closed);
        assert!(matches!(recv.recv().await, Some(Err(Error::Io(_)))));
        assert!(matches!(send.flush().await, Err(Error::Io(_))));
    }

    #[tokio::test]
    async fn a_panic_during_deferred_admission_releases_the_slot_and_retires_the_clock() {
        let clock = Arc::new(Brittle(
            AtomicBool::new(false),
            straumr_host::TokioClock::current(),
        ));
        let (stream, _peer) = ::tokio::io::duplex(64);
        let (recv, mut send) = WebSocket::from_upgraded_with_clock(
            stream,
            &[],
            Connection::server(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )
        .split();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            send.poll_ready_unpin(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let panic = catch_unwind(AssertUnwindSafe(|| {
            recv.access().receive(&mut cx, |_, _| {
                send.start_send_unpin(Message::text("lost")).unwrap();
                clock.0.store(true, Ordering::Relaxed);
                Poll::Ready(())
            })
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"clock retired"));
        assert_eq!(recv.state(), State::Closed);
        assert!(
            recv.access()
                .receive(&mut cx, |_, _| {
                    send.set_keepalive(Keepalive::new());
                    Poll::Ready(())
                })
                .is_ready()
        );
        assert!(matches!(send.flush().await, Err(Error::Io(_))));
    }
}
