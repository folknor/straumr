//! Delivery and closure have one linearization point. Reports and reply
//! workers can outlive the upload without retaining either waiting task.
use crate::{
    BodyError, ServerConn, UploadLimit,
    exchange::{UploadPump, UploadTime, declared_length},
    failure::{Failed, Loss},
    reports::{Reports, UploadFailure},
    time::Deadline,
};
use std::{
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::time::Clock;
use straumr_base::{
    panics::let_go,
    wakers::{CallerWaker, wake_all},
};
/// What the application did with the body of one request, shared by the body
/// it holds and the driver that feeds it.
///
/// The parser runs ahead of the application by whatever happened to arrive
/// together, so its own progress must not decide whether a connection can be
/// reused or handed over: the answer would depend on packet boundaries.
#[derive(Default)]
pub(crate) struct UploadState {
    #[cfg(test)]
    pub(crate) duplicate_continue: bool,
    flow: crate::locks::UploadLock<UploadFlow>,
    /// The upload's total deadline, for bytes and an end the driver had
    /// already read when it passed.
    total: Option<UploadTime>,
    /// The peer can go on sending it while the answer is under way.
    duplex: bool,
    pub(super) reports: Arc<Reports>,
}

/// Who waits for an upload, and has to hear that nobody wants the rest.
#[derive(Clone, Copy)]
pub(super) enum Waiting {
    /// The application, in a read.
    Reader,
    /// The driver, for the peer.
    Driver,
}
#[derive(Default)]
struct UploadFlow {
    /// Declared bytes not delivered yet. None without a declared length.
    left: Option<u64>,
    /// Every declared byte was delivered, or the end was seen.
    read: bool,
    /// The exchange has moved on to its reply, or the application has dropped
    /// the body. In-process bodies stay open.
    closed: bool,
    /// The application has answered.
    answered: bool,
    /// The connection is lost, so no answer goes out, whatever is made of the
    /// failure.
    lost: bool,
    /// What the blocking driver has to get for a pending read, even while
    /// the thread that will get it has yet to run.
    fetching: Option<crate::Phase>,
    /// One per side to avoid allocating a channel per upload just for
    /// closure. Clone, drop and wake outside the lock since all three can
    /// run the executor's code.
    /// A reader can stop waiting from Body's destructor, before it closes
    /// the upload. A panic dropping the waker must leave that close to run.
    wakers: [Option<CallerWaker>; 2],
}

impl UploadState {
    pub fn wire(
        framing: impl Into<straumr_http_core::BodySize>,
        total: Deadline,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Self {
        let framing = framing.into();
        Self {
            flow: crate::locks::UploadLock::new(UploadFlow {
                left: declared_length(framing),
                read: framing == straumr_http_core::BodySize::Empty,
                ..UploadFlow::default()
            }),
            total: Some(UploadTime::new(total, clock)),
            ..Self::default()
        }
    }
    /// For a body that is all there and has nothing to do with a connection. It ends
    /// with its last byte, as one that comes over the wire with its length does.
    pub fn held(length: u64) -> Self {
        Self {
            flow: crate::locks::UploadLock::new(UploadFlow {
                left: Some(length),
                read: length == 0,
                ..UploadFlow::default()
            }),
            ..Self::default()
        }
    }
    /// For an exchange whose two directions have nothing to do with each other:
    /// whoever has the body can go on reading while the answer is sent.
    #[cfg(any(feature = "h2", test))]
    pub fn duplex(
        framing: impl Into<straumr_http_core::BodySize>,
        total: Deadline,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Self {
        Self {
            duplex: true,
            ..Self::wire(framing, total, clock)
        }
    }
    /// The declared bytes that are still to be delivered. Before the first
    /// read that is the declared length.
    pub fn left(&self) -> Option<u64> {
        self.flow().left
    }
    #[cfg(feature = "h2")]
    pub fn total(&self) -> Deadline {
        self.total.as_ref().map_or(Deadline::Never, |time| time.end)
    }
    pub fn timer(&self) -> Result<UploadTime, Failed> {
        self.total
            .clone()
            .ok_or_else(|| BodyError::Receive(crate::ReceiveError::Invariant).into())
    }
    fn is_late(&self) -> bool {
        self.total
            .as_ref()
            .is_some_and(|time| time.in_time().is_err())
    }
    fn flow(&self) -> straumr_base::RankedGuard<'_, UploadFlow> {
        self.flow.lock()
    }
    pub fn failure(&self) -> Option<&BodyError> {
        self.first_failure().map(UploadFailure::error)
    }
    pub(super) fn first_failure(&self) -> Option<&UploadFailure> {
        self.reports.failure()
    }
    /// Record the first failure, unless the exchange no longer waits for one,
    /// and return what a reader is told from here on.
    pub fn fail(&self, failure: BodyError) -> BodyError {
        self.record(UploadFailure::Body(failure))
    }
    fn record(&self, failure: UploadFailure) -> BodyError {
        let mut flow = self.flow();
        flow.lost |= matches!(failure, UploadFailure::Connection(_));
        // Whoever has all of the body has lost nothing with the connection.
        let whole = flow.read && matches!(failure, UploadFailure::Connection(_));
        if flow.closed || whole {
            return self.gone();
        }
        let late = self.reports.record(failure);
        let first = self.gone();
        Self::unwanted(flow);
        // With its cause, which can be code of others.
        let_go(late);
        first
    }
    /// The last thing under the lock when the application has got all it can
    /// from the upload: the driver hears of it, which may hold back other
    /// input for as long as that is not so.
    fn unwanted(mut flow: straumr_base::RankedGuard<'_, UploadFlow>) {
        let waker = flow.wakers[Waiting::Driver as usize].take();
        drop(flow);
        wake_all(waker);
    }
    /// The same for a failure that nobody is left to be told of over there.
    pub fn lose(&self, failure: &Loss) {
        self.reports.reply.end(failure);
        let _told = self.record(UploadFailure::Connection(failure.body()));
    }
    /// This server does not know any more what the parser has seen, by a fault of its
    /// own. That is for the reader of the body. Whoever ends the exchange over it
    /// says so to the workers of the reply, with `Writers::end`: it may
    /// still end by a panic before that.
    pub fn lose_track(&self) {
        let _told = self.record(UploadFailure::Connection(BodyError::Receive(
            crate::ReceiveError::Invariant,
        )));
    }
    /// The connection failed with `error` while the body was wanted: the
    /// driver returns this, and who still reads the body is told as well.
    pub fn lose_wire(&self, phase: crate::Phase, error: Failed) -> Failed {
        let failed = error.shared(|lost| self.lose(lost));
        failed.during(phase)
    }
    pub fn lost(&self) -> bool {
        self.flow().lost
    }
    /// What there is to say of a body that gives nothing any more. How it
    /// failed stays true after the exchange has moved on.
    pub fn gone(&self) -> BodyError {
        self.failure().cloned().unwrap_or(BodyError::Unavailable)
    }
    /// Before a read: false if there is nothing to ask the source for, since
    /// the body has ended or the caller has no room (`wanted`).
    pub fn open(&self, wanted: bool) -> Result<bool, BodyError> {
        let flow = self.flow();
        if flow.closed || self.failure().is_some() {
            return Err(self.gone());
        }
        if flow.read || !wanted {
            return Ok(false);
        }
        drop(flow);
        if self.is_late() {
            return Err(self.fail(BodyError::Receive(crate::ReceiveError::Timeout(
                UploadLimit::Total,
            ))));
        }
        Ok(true)
    }
    /// After a read into a nonempty buffer. Bytes that lost the race against
    /// the end of the exchange are not delivered. True if there are no more after
    /// these.
    pub fn delivered(&self, n: usize) -> Result<bool, BodyError> {
        // The source can block after open(), including on the final read.
        // Sample the caller's clock outside the lock, then settle delivery,
        // failure and close under the same lock.
        let expired = self.is_late();
        let mut flow = self.flow();
        if flow.closed || self.failure().is_some() {
            return Err(self.gone());
        }
        if expired {
            let failure = || {
                UploadFailure::Body(BodyError::Receive(crate::ReceiveError::Timeout(
                    UploadLimit::Total,
                )))
            };
            let failure = self.reports.first(failure).error().clone();
            Self::unwanted(flow);
            return Err(failure);
        }
        if let Some(left) = &mut flow.left {
            *left = left.saturating_sub(n as u64);
        }
        flow.read |= n == 0 || flow.left == Some(0);
        let ended = flow.read;
        if ended {
            Self::unwanted(flow);
        }
        Ok(ended)
    }
    /// The application has answered. How the upload had failed by then is what
    /// the answer is judged by. That is the end of it, unless the exchange is a
    /// [`duplex`](Self::duplex) one: whatever fails later concerns the reader
    /// alone.
    pub fn answer(&self) -> Option<BodyError> {
        if !self.duplex {
            self.close();
            return self.failure().cloned();
        }
        let mut flow = self.flow();
        flow.answered = true;
        let failure = self.failure().cloned();
        drop(flow);
        failure
    }
    #[cfg(feature = "h2")]
    pub fn answered(&self) -> bool {
        self.flow().answered
    }
    /// The exchange is over, or the application has let go of the body. What it did not
    /// read, it cannot read any more, and the state no longer changes: what
    /// the peer does from here on is not held against the request.
    pub fn close(&self) {
        if self.total.is_none() {
            return;
        }
        let mut flow = self.flow();
        flow.closed = true;
        let wakers = std::mem::take(&mut flow.wakers);
        drop(flow);
        wake_all(wakers.into_iter().flatten());
    }
    pub(super) fn fetching(&self, phase: Option<crate::Phase>) {
        self.flow().fetching = phase;
    }
    /// A dropped body withdraws the demand even if the reader still has the socket.
    pub(super) fn lose_blocking(&self, failed: Failed) -> Failed {
        self.lose_wire(self.blocking_phase(), failed)
    }
    fn blocking_phase(&self) -> crate::Phase {
        let flow = self.flow();
        if !self.takes_no_more(&flow)
            && let Some(phase) = flow.fetching
        {
            return phase;
        }
        crate::Phase::Handler
    }
    /// Wait until the state is closed. Each side has one task that does.
    pub(super) fn poll_closed(&self, who: Waiting, cx: &Context<'_>) -> Poll<()> {
        self.poll_until(who, cx, |flow| flow.closed)
    }
    /// Wait, as the driver, until the application takes no more of the upload:
    /// it has all of it, or a failure, or has let go of it.
    pub fn poll_unwanted(&self, cx: &Context<'_>) -> Poll<()> {
        self.poll_until(Waiting::Driver, cx, |flow| self.takes_no_more(flow))
    }
    fn takes_no_more(&self, flow: &UploadFlow) -> bool {
        flow.closed || flow.read || self.failure().is_some()
    }
    /// The same, without a wait for it.
    pub fn is_unwanted(&self) -> bool {
        self.takes_no_more(&self.flow())
    }
    /// Have the driver come back once the application takes no more, and with
    /// every [`stir`](Self::stir), whatever has happened by now.
    pub fn listen(&self, cx: &Context<'_>) {
        let _pending = self.poll_until(Waiting::Driver, cx, |_| false);
    }
    /// Whoever had the connection for a while is done with it, and the driver may
    /// wait to have a look at it.
    pub fn stir(&self) {
        Self::unwanted(self.flow());
    }
    fn poll_until(
        &self,
        who: Waiting,
        cx: &Context<'_>,
        done: impl FnOnce(&UploadFlow) -> bool,
    ) -> Poll<()> {
        let waker = CallerWaker::new(cx.waker());
        let mut flow = self.flow();
        if done(&flow) {
            return Poll::Ready(());
        }
        let old = flow.wakers[who as usize].replace(waker);
        drop(flow);
        drop(old);
        Poll::Pending
    }
    /// The wait is over for another reason, and nobody is to be woken.
    pub(super) fn stop_waiting(&self, who: Waiting) {
        let old = self.flow().wakers[who as usize].take();
        drop(old);
    }
    /// Decide under the same lock as close so a cancelled read cannot
    /// request more input after the upload closes. Once granted, send the
    /// whole response even if the reader leaves during the write.
    pub fn interim(
        &self,
        pump: &mut UploadPump,
        conn: &mut ServerConn,
    ) -> Option<Result<Vec<u8>, Failed>> {
        let flow = self.flow();
        #[cfg(test)]
        if self.duplicate_continue {
            conn.send_continue(&mut Vec::new()).unwrap();
        }
        (!flow.closed).then(|| pump.interim(conn))
    }
    /// Whether anybody can still want the rest.
    pub fn closed(&self) -> bool {
        self.flow().closed
    }
    pub fn finished(&self) -> bool {
        self.failure().is_none() && self.flow().read
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reports::{Reading, Writing};
    use crate::{BodyFraming, HttpRule, time::Halt};
    use std::io;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    #[test]
    fn only_a_report_of_input_end_suppresses_a_short_upload() {
        use crate::Cancelled;
        for reason in [
            Cancelled::InputEnded,
            Cancelled::PeerDisconnected(io::ErrorKind::ConnectionAborted),
            #[cfg(feature = "h2")]
            Cancelled::PeerReset(straumr_http_core::h2::ErrorCode::CANCEL),
            Cancelled::Forced,
        ] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            );
            drop(state.fail(BodyError::Receive(crate::ReceiveError::Peer(
                HttpRule::UnexpectedEof,
            ))));
            state.lose(&Halt::Over(reason));
            assert_eq!(
                state.reports.untold().is_none(),
                reason == Cancelled::InputEnded
            );
            assert!(state.reports.untold().is_none());
        }
    }

    #[test]
    fn an_upload_never_delivers_after_its_budget_or_first_failure() {
        for n in [0, 1] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            );
            assert!(state.open(true).unwrap());
            drop(state.fail(BodyError::Receive(crate::ReceiveError::TooLarge)));
            assert!(matches!(
                state.delivered(n),
                Err(BodyError::Receive(crate::ReceiveError::TooLarge))
            ));

            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::At(straumr_base::time::Reading::system()),
                &crate::clock::system(),
            );
            assert!(matches!(
                state.delivered(n),
                Err(BodyError::Receive(crate::ReceiveError::Timeout(
                    UploadLimit::Total
                )))
            ));
            assert!(matches!(
                state.failure(),
                Some(BodyError::Receive(crate::ReceiveError::Timeout(
                    UploadLimit::Total
                )))
            ));
        }
    }

    /// What ended it when its reader went is what a worker is told, and nothing
    /// that came later or was not about it.
    #[test]
    fn a_worker_hears_why_its_own_reader_has_gone() {
        use crate::Cancelled;
        #[derive(Debug)]
        struct Own;
        let state = || {
            Arc::new(UploadState::wire(
                BodyFraming::None,
                Deadline::Never,
                &crate::clock::system(),
            ))
        };
        let lost = || Halt::Over(Cancelled::DrainExpired);
        let own = || Failed::application(io::Error::other(Own));
        let bare = |writing: &Writing| {
            let error = writing.error();
            error.kind() == io::ErrorKind::BrokenPipe && error.get_ref().is_none()
        };
        impl std::fmt::Display for Own {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("test")
            }
        }
        impl std::error::Error for Own {}

        // The application has dropped the first reader.
        let one = state();
        let (dropped, first) = Reading::new(Some(Arc::clone(&one.reports)));
        let (held, second) = Reading::new(Some(Arc::clone(&one.reports)));
        drop(dropped);
        one.lose(&lost());
        drop(held);
        assert!(bare(&first));
        let reason = |writing: &Writing| crate::time::cancelled(&writing.error());
        assert_eq!(reason(&second), Some(Cancelled::DrainExpired));
        // The upload had not failed with that, and a late worker hears it too.
        assert!(one.failure().is_none());
        let (late, third) = Reading::new(Some(Arc::clone(&one.reports)));
        drop(late);
        assert_eq!(reason(&third), Some(Cancelled::DrainExpired));

        // Nobody else has the error, so it is the original.
        let two = state();
        let (done, writing) = Reading::new(Some(Arc::clone(&two.reports)));
        drop(writing);
        let failed = two.reports.reply.break_off(own());
        assert!(failed.into_error().get_ref().unwrap().is::<Own>());
        drop(done);
        // A reply that is refused has nothing to do with the one after it.
        let (refused, first) = Reading::new(Some(Arc::clone(&two.reports)));
        let failed = two.reports.reply.break_off(own());
        assert!(
            failed
                .into_error()
                .get_ref()
                .unwrap()
                .is::<crate::failure::Kept>()
        );
        let (between, third) = Reading::new(Some(Arc::clone(&two.reports)));
        drop(between);
        assert!(bare(&third));
        let (next, second) = Reading::new(Some(Arc::clone(&two.reports)));
        two.lose(&lost());
        drop((refused, next));
        assert!(
            first
                .error()
                .get_ref()
                .unwrap()
                .is::<crate::failure::Kept>()
        );
        assert_eq!(reason(&second), Some(Cancelled::DrainExpired));
    }

    /// It is lost all the same for whoever sends the reply.
    #[test]
    fn an_upload_that_was_read_does_not_fail_with_its_connection() {
        for whole in [false, true] {
            let state = UploadState::wire(
                BodyFraming::Length(std::num::NonZeroU64::new(2).unwrap()),
                Deadline::Never,
                &crate::clock::system(),
            );
            state.delivered(if whole { 2 } else { 1 }).unwrap();
            state.lose(&Halt::Lost(crate::failure::Kept::new(
                BodyError::Receive(crate::ReceiveError::Invariant).into(),
            )));
            assert!(state.lost());
            assert_eq!(state.failure().is_none(), whole);
        }
    }

    /// The cause of a failure can be the application's, and so what its drop does.
    #[test]
    fn a_failure_that_does_not_count_is_dropped_without_the_lock() {
        #[derive(Debug)]
        struct Own(Arc<AtomicUsize>);
        impl std::fmt::Display for Own {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("own")
            }
        }
        impl std::error::Error for Own {}
        impl Drop for Own {
            fn drop(&mut self) {
                straumr_base::nothing_locked();
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(AtomicUsize::new(0));
        let own = || {
            BodyError::Receive(crate::ReceiveError::Io(
                io::Error::other(Own(Arc::clone(&dropped))).into(),
            ))
        };
        for closed in [false, true] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            );
            if closed {
                state.close();
            } else {
                drop(state.fail(BodyError::Receive(crate::ReceiveError::TooLarge)));
            }
            let before = dropped.load(Ordering::Relaxed);
            drop(state.fail(own()));
            assert_eq!(dropped.load(Ordering::Relaxed), before + 1);
        }
    }

    /// However it comes to that, and from whatever thread.
    #[test]
    fn a_driver_hears_that_an_upload_is_wanted_no_more() {
        type End = fn(&UploadState);
        let ends: [(Deadline, End); 4] = [
            (Deadline::Never, UploadState::close),
            (Deadline::Never, |s| {
                drop(s.fail(BodyError::Receive(crate::ReceiveError::TooLarge)));
            }),
            (Deadline::Never, |s| assert!(s.delivered(1).unwrap())),
            (Deadline::At(straumr_base::time::Reading::system()), |s| {
                assert!(s.delivered(1).is_err());
            }),
        ];
        for (total, end) in ends {
            let state = UploadState::wire(
                BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()),
                total,
                &crate::clock::system(),
            );
            let task = Arc::new(Count::default());
            let waker = Waker::from(Arc::clone(&task));
            let cx = Context::from_waker(&waker);
            assert!(state.poll_unwanted(&cx).is_pending());
            end(&state);
            assert_eq!(task.0.load(Ordering::Relaxed), 1);
            assert!(state.poll_unwanted(&cx).is_ready());
        }
    }

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Each side is woken on its own, once, and only the task that waited
    /// last. Whoever stopped waiting is let go of.
    #[test]
    fn closing_an_upload_wakes_both_sides() {
        let state = || {
            UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            )
        };
        let poll = |state: &UploadState, who, task: &Arc<Count>| {
            let waker = Waker::from(Arc::clone(task));
            state.poll_closed(who, &Context::from_waker(&waker))
        };
        let tasks: [Arc<Count>; 3] = Default::default();
        let [first, reader, driver] = &tasks;
        let woken = || tasks.each_ref().map(|task| task.0.load(Ordering::Relaxed));

        let one = state();
        assert!(poll(&one, Waiting::Reader, first).is_pending());
        assert!(poll(&one, Waiting::Reader, reader).is_pending());
        assert!(poll(&one, Waiting::Driver, driver).is_pending());
        assert_eq!(Arc::strong_count(first), 1);
        one.close();
        one.close();
        assert_eq!(woken(), [0, 1, 1]);
        assert!(poll(&one, Waiting::Reader, first).is_ready());
        assert!(poll(&one, Waiting::Driver, first).is_ready());

        let two = state();
        assert!(poll(&two, Waiting::Reader, reader).is_pending());
        assert!(poll(&two, Waiting::Driver, driver).is_pending());
        two.stop_waiting(Waiting::Reader);
        assert_eq!(Arc::strong_count(reader), 1);
        two.close();
        assert_eq!(woken(), [0, 1, 2]);
    }

    #[test]
    fn dropping_a_reader_waker_cannot_prevent_upload_closure() {
        struct BadDrop;
        #[expect(clippy::manual_noop_waker, reason = "it is there for its drop")]
        impl Wake for BadDrop {
            fn wake(self: Arc<Self>) {}
        }
        impl Drop for BadDrop {
            fn drop(&mut self) {
                panic!("reader task dropped");
            }
        }
        let state = UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &crate::clock::system(),
        );
        let driver = Arc::new(Count::default());
        let waker = Waker::from(Arc::clone(&driver));
        assert!(
            state
                .poll_unwanted(&Context::from_waker(&waker))
                .is_pending()
        );
        let reader = Waker::from(Arc::new(BadDrop));
        let cx = Context::from_waker(&reader);
        assert!(state.poll_closed(Waiting::Reader, &cx).is_pending());
        drop(reader);

        // As in Body::drop, withdraw the read before closing the upload.
        state.stop_waiting(Waiting::Reader);
        state.close();
        assert_eq!(driver.0.load(Ordering::Relaxed), 1);
    }

    /// A reader waits on whatever polls it, and the connection must hear of the end all the same.
    #[test]
    fn a_waker_that_panics_keeps_the_other_side_no_longer() {
        let state = UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &crate::clock::system(),
        );
        let driver = Arc::new(Count::default());
        let (hostile, seen) = straumr_test_wait::hostile::waker();
        for (who, waker) in [
            (Waiting::Reader, hostile),
            (Waiting::Driver, Waker::from(Arc::clone(&driver))),
        ] {
            let poll = state.poll_closed(who, &Context::from_waker(&waker));
            assert!(poll.is_pending());
        }
        state.close();
        assert_eq!(seen.counts(), (1, 1));
        assert_eq!(driver.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn keeping_the_reports_and_a_worker_does_not_keep_the_upload() {
        let upload = Arc::new(UploadState::wire(
            crate::BodyFraming::Chunked,
            crate::Deadline::Never,
            &crate::clock::system(),
        ));
        let weak = Arc::downgrade(&upload);
        let reports = Arc::clone(&upload.reports);
        let (reader, writer) = crate::reports::Reading::new(Some(Arc::clone(&reports)));
        drop(upload.fail(BodyError::Receive(crate::ReceiveError::TooLarge)));
        let loss = crate::Cancelled::DrainExpired;
        upload.lose(&Halt::Over(loss));
        drop(upload);
        assert!(weak.upgrade().is_none());
        assert!(reports.claim_refusal());
        assert!(matches!(
            reports.untold(),
            Some(BodyError::Receive(crate::ReceiveError::TooLarge))
        ));
        assert!(!reports.claim_refusal());
        assert!(reports.untold().is_none());
        drop(reader);
        assert_eq!(crate::time::cancelled(&writer.error()), Some(loss));
    }
}
