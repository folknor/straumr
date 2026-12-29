//! A poll owns the boxed connection. Only the handoff and the last
//! observations are shared. In particular a sleep can run its destructor
//! or a transport can open another socket without holding either lock.

use super::*;

pub(super) struct Shared<S> {
    parked: ParkedLock<Parked<S>>,
    pub(super) wakers: Arc<Wakers>,
    clock: Arc<dyn Clock>,
    start: crate::ending::Epoch,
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

impl<S> Shared<S> {
    pub(super) fn new(ws: WebSocket<S>) -> Self {
        let mut core = ws.core;
        // While split, the sender needs access to a refusal even when the
        // receiver owns the core. Only a completed refusal can cross here.
        let admission = core::mem::take(&mut core.admission);
        let conn = &core.driver.conn;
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
        let Some(mut core) = parked.core.take() else {
            // The poll owner publishes the abort and wakes both waiters.
            self.wakers.interrupt();
            return;
        };
        drop(parked);
        let timer = core.abort(crate::DriverAborted::KeepaliveClock);
        let mut parked = self.parked.lock();
        parked.stats = core.driver.conn.stats();
        parked.state = core.driver.conn.state();
        parked.core = Some(core);
        let waiting = self.wakers.signal();
        drop(parked);
        wake_all(waiting.into_iter().flatten());
        discard(timer);
    }

    fn set_keepalive(&self, rules: Keepalive) {
        if self.parked.lock().panicked.is_some() {
            return;
        }
        // panic: publish the failure before the setter unwinds.
        let now = match catch_unwind(AssertUnwindSafe(|| straumr_time::now(self.clock.as_ref()))) {
            Ok(now) => Millis::from_duration(self.start.elapsed(now)),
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
        core.driver.conn.set_keepalive(rules, now);
        let waiting = self.wakers.signal();
        drop(parked);
        wake_all(waiting.into_iter().flatten());
    }

    fn check_reservation(&self, parked: &Parked<S>, message: &Message) -> Result<(), Error> {
        if let Some(cause) = parked.panicked {
            return Err(io::Error::other(cause).into());
        }
        if !matches!(parked.admission, Admission::Vacant) {
            return Err(Error::Protocol(WsError::OutputFull));
        }
        // Close has its own headroom. Bound the reason even before the
        // engine can validate the code and the state of the connection.
        match message {
            Message::Close(Some(frame)) if frame.reason.len() > crate::frame::MAX_CLOSE_REASON => {
                return Err(Error::refused(WsError::Refused(
                    crate::CallRefusal::ReasonTooLong,
                )));
            }
            Message::Close(_) => {}
            _ if Item::Message(message).size(self.role, &self.limits) as u64
                > self.limits.max_output() =>
            {
                return Err(Error::Protocol(WsError::OutputFull));
            }
            _ => {}
        }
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

impl<S> Access<'_, S> {
    pub(super) fn receive<R>(
        self,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<R>,
    ) -> Poll<R> {
        self.poll(Side::Recv, cx, None, |core, turn, _| run(core, turn))
            .expect("only a sender can be refused")
    }

    pub(super) fn send(
        self,
        cx: &mut Context<'_>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>) -> Poll<Result<(), Error>>,
    ) -> Poll<Result<(), Error>> {
        self.poll(Side::Send, cx, None, |core, turn, _| run(core, turn))?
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
                Message::Close(Some(frame))
                    if frame.reason.capacity() > crate::frame::MAX_CLOSE_REASON =>
                {
                    frame.reason = core::mem::take(&mut frame.reason)
                        .into_boxed_str()
                        .into_string();
                }
                _ => {}
            }
        }
        let mut cx = Context::from_waker(Waker::noop());
        match self.poll(Side::Send, &mut cx, Some(item), |core, turn, item| {
            Poll::Ready(core.enqueue(&item.expect("start_send has one item"), turn))
        })? {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(()), // reserved by the receiving turn
        }
    }

    fn poll<R>(
        self,
        side: Side,
        cx: &mut Context<'_>,
        start: Option<Message>,
        run: impl FnOnce(&mut Core<S>, &mut Turn<'_, '_>, Option<Message>) -> Poll<R>,
    ) -> Result<Poll<R>, Error> {
        let mine = CallerWaker::new(cx.waker());
        let mut owned = None;
        let (core, shared, wakers, registration) = match self {
            Self::Whole(ws) => {
                if side == Side::Send
                    && let Some(error) = ws.core.admission.take_failure()
                {
                    return Err(error);
                }
                (&mut *ws.core, None, &ws.wakers, ws.wakers.begin(side, mine))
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
                    if let Some(message) = start {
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
                    &mut **owned.insert(boxed),
                    Some(shared),
                    wakers,
                    wakers.begin(side, mine),
                )
            }
        };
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
            budget: TURN,
            again: false,
            tell_other: false,
        };
        let (state, abandoned) = (core.driver.conn.state(), core.driver.output_abandoned());
        let mut result = Poll::Pending;
        // panic: goes on once the peer can see the aborted connection.
        let mut caught = catch_unwind(AssertUnwindSafe(|| {
            result = run(core, &mut turn, start);
            if core.wanted == [None, None] && !wakers.interrupted() {
                core.timer = None;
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
            let mut admission = Admission::Vacant;
            if caught.is_ok()
                && !wakers.interrupted()
                && let Deferred::Waiting(message) = &*item
            {
                // panic: a deferred send has the same fate as a direct one.
                match catch_unwind(AssertUnwindSafe(|| core.enqueue(message, &turn))) {
                    Ok(Ok(())) => turn.again = true,
                    Ok(Err(error)) => {
                        *item = Deferred::Failed(error);
                        admission = Admission::Deferred(item);
                    }
                    Err(panic) => caught = Err(panic),
                }
            }
            let mut place = shared.parked.lock();
            if caught.is_ok() {
                place.admission = admission;
            }
            turn.tell_other = true;
            parked = Some(place);
        }

        let mut timer = None;
        if caught.is_err() || wakers.interrupted() {
            turn.again = true;
            turn.tell_other = true;
            // Stop setters and new reservations while the core is out.
            let cause = parked.as_mut().map_or(crate::DriverAborted::Poll, |place| {
                *place.panicked.get_or_insert(crate::DriverAborted::Poll)
            });
            drop(parked);
            timer = core.abort(cause);
            parked = shared.map(|s| s.parked.lock());
            if let Some(place) = &mut parked
                && matches!(place.admission, Admission::Encoding)
            {
                place.admission = Admission::Vacant;
            }
        }

        if let Some(place) = &mut parked {
            core.apply_change(wakers);
            place.stats = core.driver.conn.stats();
            place.state = core.driver.conn.state();
        }
        // The peer may need to arm a timer this poll used up.
        turn.tell_other |= state != core.driver.conn.state()
            || abandoned != core.driver.output_abandoned()
            || (core.timer.is_none() && core.wanted[side.other().index()].is_some());
        if let Some(place) = &mut parked {
            place.core = owned.take();
        }
        let (own, other) = wakers.finish(side, turn.again || result.is_ready(), turn.tell_other);
        drop(parked);
        if timer.is_some() {
            discard(timer);
        }
        if let Err(panic) = caught {
            contain(|| reports.finish());
            wake_all(other);
            drop(own);
            drop(replaced);
            discard(result);
            // panic: goes on.
            resume_unwind(panic);
        }
        drop(replaced);
        if result.is_pending() {
            wake_all(own);
        } else {
            drop(own);
        }
        wake_all(other);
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
        let (recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).split();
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
            let (recv, mut send) =
                WebSocket::from_upgraded(stream, &[], Connection::server()).split();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                send.poll_ready_unpin(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(
                recv.access()
                    .receive(&mut cx, |_, _| {
                        send.start_send_unpin(Message::Close(Some(crate::OwnedCloseFrame {
                            code: CloseCode::ABNORMAL,
                            reason: String::new(),
                        })))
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
                            Err(Error::Protocol(WsError::Refused(
                                crate::CallRefusal::CloseCodeNotSendable
                            )))
                        ));
                        Poll::Ready(())
                    })
                    .is_ready()
            );
            send.send("next").await.unwrap();
            assert_eq!(recv.stats().messages_out, 1);
        }
    }

    /// The first is replaced, and the second woken in its own poll. Neither has a part in what
    /// comes of that poll, nor keeps the sender asleep.
    #[tokio::test]
    async fn a_waker_that_panics_leaves_its_poll_and_the_other_half_alone() {
        use std::sync::atomic::AtomicUsize;

        /// It counts, and panics when it is woken and when it is dropped.
        struct Worst(Arc<[AtomicUsize; 2]>);
        impl Wake for Worst {
            fn wake(self: Arc<Self>) {
                self.0[0].fetch_add(1, Ordering::Relaxed);
                panic!("woken");
            }
        }
        impl Drop for Worst {
            fn drop(&mut self) {
                self.0[1].fetch_add(1, Ordering::Relaxed);
                panic!("dropped");
            }
        }
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (stream, _peer) = ::tokio::io::duplex(64);
        let (recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server()).split();
        let [first, second] = [(); 2].map(|()| Arc::new([0, 0].map(AtomicUsize::new)));
        let seen = |counts: &[AtomicUsize; 2]| counts.each_ref().map(|n| n.load(Ordering::Relaxed));
        let waker = Waker::from(Arc::new(Worst(Arc::clone(&first))));
        let polled = recv
            .access()
            .receive(&mut Context::from_waker(&waker), |_, _| Poll::<()>::Pending);
        assert!(polled.is_pending());
        drop(waker);
        assert_eq!(seen(&first), [0, 0]);

        let sender = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::new(Worst(Arc::clone(&second))));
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
        assert_eq!(seen(&first), [0, 1]);
        assert_eq!(seen(&second), [1, 0]);
        assert_eq!(sender.0.load(Ordering::Relaxed), 1);
        discard(waker);
    }

    struct Brittle(AtomicBool);
    // own clock: the time is Tokio's, and nobody may sleep on it.
    impl Clock for Brittle {
        fn now(&self) -> Instant {
            assert!(!self.0.load(Ordering::Relaxed), "clock retired");
            ::tokio::time::Instant::now().into_std()
        }
        fn sleep_until(&self, _: Instant) -> Sleep {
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

        let clock = Arc::new(Brittle(AtomicBool::new(false)));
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
        let clock = Arc::new(Brittle(AtomicBool::new(false)));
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
