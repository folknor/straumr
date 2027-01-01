//! The configured roots of a policy, loaded once they are needed.
//!
//! There is no pause after a load that failed: whoever asks next has them loaded again. That
//! is before the peer is dialled whose TLS it is for, so a source that stays broken costs whoever
//! keeps asking, as a name that does not resolve does, and not that peer. With a pause a file that has been
//! put right would be refused for a while, and `preload` could not tell whether it was.
//!
//! What must not happen is that callers load one after the other. With a source that takes long
//! to fail, such as a directory whose server is gone, the last of them would run out of time
//! and never hear why. Callers share the outcome up to the limit on waiters for one load.
use crate::telemetry::Event;
use crate::{
    locks::RootsLock,
    offload::{self, Admission, Group, Place, Places, Sender, Shared},
};
use std::{
    io,
    sync::{Arc, LazyLock, Weak},
    task::{Poll, Waker},
};
use straumr_diagnostics::report;
use straumr_pki::{RootCertStore, RootsError};

static PLACES: LazyLock<Arc<Places>> = LazyLock::new(|| Places::new(RootPool::PROCESS_LIMIT));

/// One load, for everybody who came before it was over. `None` if nothing came of it, not even
/// a failure to load: its caller gave up before it began, there was no thread, or it panicked.
type Attempt = Shared<Result<RootCertStore, RootsError>>;

/// A limit for a group of policies, in addition to the [process limit](Self::PROCESS_LIMIT) on
/// configured root loads. Share clones to isolate one slow group of sources.
#[derive(Clone)]
pub struct RootPool(Arc<Group>);
impl RootPool {
    /// Limit simultaneous loads in this group.
    pub fn new(limit: std::num::NonZeroUsize) -> Self {
        Self(Group::bounded(limit.get(), crate::socket::tuning::WAITERS))
    }
}

/// Shared by a policy and its clones, and by no other policy: one that is made after the
/// roots have changed must not get what a load before that has read.
pub(super) struct Configured {
    current: RootsLock<Option<Flight>>,
    places: Arc<Places>,
    group: Option<RootPool>,
    source: Arc<dyn Fn() -> Result<RootCertStore, RootsError> + Send + Sync>,
}

impl Default for Configured {
    fn default() -> Self {
        Self::within(Arc::clone(&PLACES))
    }
}

// Keep the outcome even if all callers leave. Only callers keep the
// pending start alive, so the last cancellation also leaves the pool.
struct Flight {
    attempt: Arc<Attempt>,
    pending: Weak<RootsLock<Option<Start>>>,
}

struct Start {
    admission: Admission,
    claim: Claim,
    retry: bool,
}

struct Turn {
    attempt: Arc<Attempt>,
    pending: Option<Arc<RootsLock<Option<Start>>>>,
    waiting: bool,
}

enum Action {
    Join(io::Result<Option<Arc<Result<RootCertStore, RootsError>>>>),
    Begin(Start, io::Result<Place>),
}

impl Turn {
    fn start(&self) -> Poll<Action> {
        let Some(pending) = &self.pending else {
            return Poll::Pending;
        };
        // The pool wakes the callers of this attempt, never the start
        // itself. Its waker cannot keep a pool registration alive.
        let mut wake = Some(straumr_base::wakers::CallerWaker::from(Waker::from(
            Arc::clone(&self.attempt),
        )));
        let mut slot = pending.lock();
        let Some(start) = slot.as_mut() else {
            return Poll::Pending;
        };
        let place = std::task::ready!(start.admission.poll(&mut wake));
        Poll::Ready(Action::Begin(slot.take().unwrap(), place))
    }
}

/// The duty to say what comes of an attempt.
type Claim = Sender<Arc<Result<RootCertStore, RootsError>>>;

// The loader exposes an I/O error directly for a stopped load, and
// through a SkipReason when no usable root was found.
fn root_code(error: &RootsError) -> straumr_base::IoCode {
    let raw = std::error::Error::source(error)
        .and_then(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .or_else(|| cause.source()?.downcast_ref::<io::Error>())
        })
        .and_then(io::Error::raw_os_error);
    straumr_base::IoCode {
        kind: error.kind(),
        raw,
    }
}

impl Configured {
    fn within(places: Arc<Places>) -> Self {
        Self {
            current: RootsLock::default(),
            places,
            group: None,
            source: Arc::new(RootCertStore::configured_loader()),
        }
    }

    pub(super) fn limited(group: RootPool) -> Self {
        Self {
            group: Some(group),
            ..Self::default()
        }
    }

    pub(super) async fn load(&self) -> io::Result<RootCertStore> {
        let source = Arc::clone(&self.source);
        self.get(move || source()).await
    }

    fn turn(&self) -> Turn {
        let mut current = self.current.lock();
        if let Some(flight) = &*current {
            let seen = flight.attempt.peek();
            if seen.is_none() || matches!(&seen,Some(Some(o)) if o.is_ok()) {
                return Turn {
                    attempt: Arc::clone(&flight.attempt),
                    pending: flight.pending.upgrade(),
                    waiting: seen.is_none(),
                };
            }
        }
        let (claim, attempt) = offload::shared();
        let start = Start {
            claim,
            retry: current.is_some(),
            admission: Admission::new(
                Arc::clone(&self.places),
                self.group.as_ref().map(|pool| Arc::clone(&pool.0)),
            ),
        };
        let pending = Arc::new(RootsLock::new(Some(start)));
        let before = current.replace(Flight {
            attempt: Arc::clone(&attempt),
            pending: Arc::downgrade(&pending),
        });
        drop(current);
        // Its failure has a cause, which can be anybody's.
        drop(before);
        Turn {
            attempt,
            pending: Some(pending),
            // Another caller may start the load while this one waits.
            waiting: true,
        }
    }

    /// Once the load has begun it is finished, also when every caller has given up, and its
    /// roots are there for the next. Else a load that takes longer than any caller has would be
    /// lost each time.
    pub(super) async fn get(
        &self,
        load: impl FnOnce() -> Result<RootCertStore, RootsError> + Send + 'static,
    ) -> io::Result<RootCertStore> {
        loop {
            let turn = self.turn();
            let mut shared = Box::pin(turn.attempt.wait());
            // Register before looking for capacity. A release after the
            // look will wake every caller, even if the first never returns.
            let action = std::future::poll_fn(|cx| {
                if let Poll::Ready(outcome) = shared.as_mut().poll(cx) {
                    return Poll::Ready(Action::Join(outcome));
                }
                turn.start()
            })
            .await;
            match action {
                Action::Join(result) => {
                    let outcome = result.inspect_err(|e| {
                        report!(Event::DialRootJoinRefused { kind: e.into() });
                    })?;
                    if turn.waiting {
                        report!(Event::DialRootJoined {
                            abandoned: outcome.is_none()
                        });
                    }
                    if let Some(outcome) = outcome {
                        return (*outcome).clone().map_err(io::Error::from);
                    }
                }
                Action::Begin(
                    Start {
                        admission,
                        claim,
                        retry,
                    },
                    place,
                ) => {
                    let queued = admission.queued();
                    drop(admission);
                    let attempt = async move {
                        let place = place?;
                        let settle = move |outcome: Option<&Result<RootCertStore, RootsError>>| {
                            if let Some(result) = outcome.cloned() {
                                claim.put(Arc::new(result));
                            }
                        };
                        // Worker diagnostics are gathered until permits and the shared result
                        // have settled, even if the initiating future has been dropped.
                        let work = move || {
                            let load = std::panic::AssertUnwindSafe(load);
                            // panic: Report the failure before resuming on the worker.
                            let outcome = std::panic::catch_unwind(load);
                            let failure = match &outcome {
                                Ok(result) => result.as_ref().err().map(root_code),
                                Err(_) => Some(io::ErrorKind::Other.into()),
                            };
                            report!(Event::DialRootLoad {
                                queued,
                                retry,
                                failure
                            });
                            // panic: The offload promise carries the payload to the caller.
                            outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                        };
                        let worker = offload::run(place, work, settle);
                        // The thread is started before dropping a foreign waker.
                        drop(shared);
                        worker.await
                    };
                    let outcome = attempt.await.inspect_err(|e| {
                        report!(Event::DialRootLoad {
                            queued,
                            retry,
                            failure: Some(e.into())
                        });
                    })?;
                    return outcome.map_err(io::Error::from);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::sync::mpsc;
    use straumr_test_wait::{patience, watched};

    fn group_place(group: &RootPool) -> impl Future<Output = io::Result<Place>> {
        let mut admission = Admission::new(Places::new(1), Some(Arc::clone(&group.0)));
        std::future::poll_fn(move |cx| {
            admission.poll(&mut Some(straumr_base::wakers::CallerWaker::new(
                cx.waker(),
            )))
        })
    }

    #[test]
    fn policies_wait_for_their_group_before_taking_global_capacity() {
        let group = RootPool::new(std::num::NonZeroUsize::MIN);
        let held = block_on(group_place(&group)).unwrap();
        let mut roots = Configured::limited(group);
        roots.places = Places::new(1);
        block_on(async {
            let mut load = Box::pin(roots.get(works));
            assert!(poll_once(&mut load).await.is_none());
            assert!(roots.places.try_take().is_some());
            drop(held);
            load.await.unwrap();
        });
    }

    #[test]
    fn any_caller_can_start_one_queued_load_and_all_share_its_failure() {
        use std::sync::atomic::{AtomicBool, Ordering};
        #[derive(Default)]
        struct Bell(AtomicBool);
        impl std::task::Wake for Bell {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        for group_full in [false, true] {
            let group = RootPool(Group::bounded(1, 1));
            let mut roots = Configured::limited(group.clone());
            roots.places = Places::bounded(1, 1);
            let held = if group_full {
                block_on(group_place(&group)).unwrap()
            } else {
                roots.places.try_take().unwrap()
            };
            let mut parked = Box::pin(roots.get(|| panic!("parked")));
            assert!(block_on(poll_once(&mut parked)).is_none());
            let mut live = Box::pin(roots.get(fails));
            let bell = Arc::<Bell>::default();
            let waker = Waker::from(Arc::clone(&bell));
            assert!(
                live.as_mut()
                    .poll(&mut std::task::Context::from_waker(&waker))
                    .is_pending()
            );
            if !group_full {
                // A group place is still available to other policies. Move
                // the shared registration to that queue and back again.
                let other = block_on(poll_once(group_place(&group))).unwrap().unwrap();
                assert!(block_on(poll_once(&mut live)).is_none());
                drop(other);
                assert!(
                    live.as_mut()
                        .poll(&mut std::task::Context::from_waker(&waker))
                        .is_pending()
                );
            }
            assert!(!bell.0.load(Ordering::SeqCst));
            drop(held);
            assert!(bell.0.load(Ordering::SeqCst));
            is_the_failure(block_on(live));
            block_on(roots.get(works)).unwrap();
            let (result, events) = straumr_diagnostics::gather(|| block_on(parked));
            is_the_failure(result);
            assert_eq!(events, [Event::DialRootJoined { abandoned: false }]);
        }
    }

    #[test]
    fn the_last_cancellation_leaves_the_pool_queue() {
        let roots = Configured::within(Places::bounded(1, 1));
        let _held = roots.places.try_take().unwrap();
        let mut first = Box::pin(roots.get(works));
        let mut other = Box::pin(roots.get(works));
        assert!(block_on(poll_once(&mut first)).is_none());
        assert!(block_on(poll_once(&mut other)).is_none());
        drop(first);
        assert!(
            matches!(block_on(poll_once(roots.places.take())), Some(Err(e)) if offload::refused(&e))
        );
        drop(other);
        assert!(block_on(poll_once(roots.places.take())).is_none());
    }

    fn capacity(result: io::Result<RootCertStore>) {
        let error = result.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::QuotaExceeded);
        assert_eq!(
            super::super::TlsSetupError::roots(error).fault(),
            super::super::TlsSetupFault::Worker(straumr_tls::TlsWorkerFault::Capacity)
        );
    }

    #[test]
    fn a_full_shared_load_reports_only_the_refused_caller() {
        let roots = Configured::within(Places::new(1));
        let Poll::Ready(Action::Begin(
            Start {
                claim,
                retry: false,
                ..
            },
            Ok(_place),
        )) = roots.turn().start()
        else {
            panic!("first caller owns the load");
        };
        let mut waiting = Vec::new();
        for _ in 0..crate::socket::tuning::WAITERS {
            let mut join = Box::pin(roots.get(works));
            assert!(block_on(poll_once(&mut join)).is_none());
            waiting.push(join);
        }
        let (result, events) = straumr_diagnostics::gather(|| {
            block_on(poll_once(roots.get(works))).expect("full shared load")
        });
        capacity(result);
        assert_eq!(
            events,
            [Event::DialRootJoinRefused {
                kind: io::ErrorKind::QuotaExceeded.into(),
            }]
        );

        // Cancellation leaves a place on the same attempt.
        drop(waiting.pop().unwrap());
        let mut next = Box::pin(roots.get(|| panic!("already loading")));
        assert!(block_on(poll_once(&mut next)).is_none());
        claim.put(Arc::new(works()));
        let (result, events) = straumr_diagnostics::gather(|| block_on(next));
        result.unwrap();
        assert_eq!(events, [Event::DialRootJoined { abandoned: false }]);
    }

    #[test]
    fn full_queues_report_once_with_the_wait_and_retry_history() {
        let group = RootPool(Group::bounded(1, 1));
        let mut roots = Configured::within(Places::bounded(1, 0));
        roots.group = Some(group.clone());
        let _global = roots.places.try_take().unwrap();
        let held = block_on(group_place(&group)).unwrap();
        let mut waiter = Box::pin(group_place(&group));
        assert!(block_on(poll_once(&mut waiter)).is_none());

        // The first attempt cannot even join the group queue.
        let (result, events) = straumr_diagnostics::gather(|| block_on(roots.get(works)));
        capacity(result);
        assert_eq!(
            events,
            [Event::DialRootLoad {
                queued: false,
                retry: false,
                failure: Some(io::ErrorKind::QuotaExceeded.into()),
            }]
        );
        drop(waiter);

        // The retry waits in the group, then finds the process queue full.
        let (result, events) = straumr_diagnostics::gather(|| {
            block_on(async {
                let mut retry = Box::pin(roots.get(works));
                assert!(poll_once(&mut retry).await.is_none());
                drop(held);
                poll_once(&mut retry).await.expect("process queue is full")
            })
        });
        capacity(result);
        assert_eq!(
            events,
            [Event::DialRootLoad {
                queued: true,
                retry: true,
                failure: Some(io::ErrorKind::QuotaExceeded.into()),
            }]
        );
        assert!(block_on(poll_once(group_place(&group))).unwrap().is_ok());
        assert!(roots.turn().pending.unwrap().lock().as_ref().unwrap().retry);
    }

    fn fails() -> Result<RootCertStore, RootsError> {
        Err(RootsError::NoSource)
    }
    fn works() -> Result<RootCertStore, RootsError> {
        Ok(RootCertStore::new())
    }
    fn is_the_failure(result: io::Result<RootCertStore>) {
        let error = result.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.get_ref().unwrap().is::<RootsError>());
    }

    /// Not on the one that asks, and not on one of the `blocking` crate or of a runtime.
    #[test]
    fn a_load_has_a_thread_of_its_own() {
        let load = || {
            let name = std::thread::current().name().map(str::to_owned);
            assert_eq!(
                name.as_deref(),
                Some(straumr_host::ThreadRole::Offload.thread_name().as_ref())
            );
            works()
        };
        block_on(Configured::default().get(load)).unwrap();
    }

    /// The first caller gives up while the only place is somebody else's. Whoever joined it
    /// loads instead.
    #[test]
    fn a_claim_that_never_got_a_place_is_left_to_the_next() {
        let places = Places::new(1);
        let held = places.try_take().unwrap();
        let roots = Configured::within(places);
        let work = async move {
            let mut first = Box::pin(roots.get(|| panic!("given up")));
            let mut next = Box::pin(roots.get(works));
            assert!(poll_once(&mut first).await.is_none());
            assert!(poll_once(&mut next).await.is_none());
            drop(first);
            assert!(poll_once(&mut next).await.is_none());
            drop(held);
            next.await.unwrap();
        };
        watched(patience(), || block_on(work));
    }

    #[test]
    fn a_failed_load_is_tried_again_and_a_success_is_kept() {
        block_on(async {
            let roots = Configured::default();
            is_the_failure(roots.get(fails).await);
            is_the_failure(roots.get(fails).await);
            roots.get(works).await.unwrap();
            roots.get(|| panic!("already loaded")).await.unwrap();
        });
    }

    /// The same error for all of them, also for one that only looks after somebody else's
    /// next load has worked.
    #[test]
    fn whoever_waits_for_a_load_shares_its_failure() {
        let roots = Configured::default();
        let (release, released) = mpsc::channel::<()>();
        let load = move || {
            released.recv().unwrap();
            fails()
        };
        let again = || panic!("a second load");
        block_on(async {
            let mut first = Box::pin(roots.get(load));
            assert!(poll_once(&mut first).await.is_none());
            let mut others: Vec<_> = (0..8).map(|_| Box::pin(roots.get(again))).collect();
            for other in &mut others {
                assert!(poll_once(other).await.is_none());
            }
            release.send(()).unwrap();
            is_the_failure(first.await);
            let late = others.pop().unwrap();
            for other in others {
                is_the_failure(other.await);
            }
            roots.get(works).await.unwrap();
            is_the_failure(late.await);
        });
    }

    /// A load that takes longer than any caller has. All of them give up, and what it
    /// comes to is there for the next.
    #[test]
    fn a_root_load_outlives_the_callers_that_gave_up_on_it() {
        let roots = Configured::default();
        let (release, released) = mpsc::channel::<()>();
        let load = move || {
            released.recv().unwrap();
            works()
        };
        let again = || panic!("a second load");
        block_on(async {
            let mut first = Box::pin(roots.get(load));
            assert!(poll_once(&mut first).await.is_none());
            drop(first);
            let mut second = Box::pin(roots.get(again));
            assert!(poll_once(&mut second).await.is_none());
            drop(second);
            release.send(()).unwrap();
            roots.get(again).await.unwrap();
        });
    }

    /// Of a load that panics only the caller that began it hears, and one of the others loads.
    #[test]
    fn a_load_without_an_outcome_is_left_to_the_next() {
        let roots = Configured::default();
        let (release, released) = mpsc::channel::<()>();
        let broken = move || {
            released.recv().unwrap();
            panic!("a load")
        };
        watched(patience(), move || {
            let mut first = Box::pin(roots.get(broken));
            let mut next = Box::pin(roots.get(works));
            block_on(async {
                assert!(poll_once(&mut first).await.is_none());
                assert!(poll_once(&mut next).await.is_none());
            });
            release.send(()).unwrap();
            block_on(next).unwrap();
            let first = std::panic::AssertUnwindSafe(|| drop(block_on(first)));
            assert!(std::panic::catch_unwind(first).is_err());
            block_on(roots.get(|| panic!("already loaded"))).unwrap();
        });
    }

    // It has a client of its own with this policy, or with another one while no more loads than
    // this can run.
    straumr_test_wait::isolated_test!(
        a_logger_can_need_the_roots_that_it_hears_of,
        run_a_logger_can_need_the_roots_that_it_hears_of
    );

    fn run_a_logger_can_need_the_roots_that_it_hears_of() {
        use straumr_pki::telemetry::Event::PkiInstalledRootsSkipped;
        const SKIPPED: straumr_pki::telemetry::Event = PkiInstalledRootsSkipped {
            load: straumr_pki::model::PkiRootLoad {
                bundle: 0,
                directories: 0,
                unreadable: 4711,
                malformed: 0,
                refused: 0,
            },
            aborted: false,
        };
        type Logger = Box<dyn FnOnce() + Send>;
        static LOGGER: std::sync::Mutex<Option<Logger>> = std::sync::Mutex::new(None);
        // The only observer of the unit tests.
        straumr_diagnostics::set_observer(|event| {
            if event == SKIPPED {
                let logger = LOGGER.lock().unwrap().take();
                logger.into_iter().for_each(|logger| logger());
            }
        })
        .unwrap();
        for works_out in [true, false] {
            let places = Places::new(1);
            let same = Arc::new(Configured::within(Arc::clone(&places)));
            let other = Configured::within(places);
            let (tell, told) = mpsc::channel();
            let own = Arc::clone(&same);
            *LOGGER.lock().unwrap() = Some(Box::new(move || {
                let got = [&*own, &other].map(|roots| block_on(roots.get(works)).is_ok());
                tell.send(got).unwrap();
            }));
            let load = move || {
                straumr_diagnostics::report!(SKIPPED);
                if works_out { works() } else { fails() }
            };
            let got = watched(patience(), move || block_on(same.get(load)));
            assert_eq!(got.is_ok(), works_out);
            assert_eq!(told.recv_timeout(patience()), Ok([true, true]));
        }
    }

    /// What one policy reads is not what another gets, though both ask at the same time.
    #[test]
    fn policies_do_not_share_a_load() {
        let (old, new) = (Configured::default(), Configured::default());
        let (release, released) = mpsc::channel::<()>();
        let work = async move {
            let mut first = Box::pin(old.get(move || {
                released.recv().unwrap();
                fails()
            }));
            assert!(poll_once(&mut first).await.is_none());
            new.get(works).await.unwrap();
            release.send(()).unwrap();
            is_the_failure(first.await);
        };
        watched(patience(), || block_on(work));
    }
}
