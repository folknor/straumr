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
    offload::{self, Places, Sender, Shared},
};
use std::{
    io,
    sync::{Arc, LazyLock},
};
use straumr_diagnostics::report;
use straumr_pki::{RootCertStore, RootsError};

static PLACES: LazyLock<Arc<Places>> = LazyLock::new(|| Places::new(crate::socket::tuning::LOADS));

/// One load, for everybody who came before it was over. `None` if nothing came of it, not even
/// a failure to load: its caller gave up before it began, there was no thread, or it panicked.
type Attempt = Shared<Result<RootCertStore, RootsError>>;

/// A limit for a group of policies, in addition to the process limit of 16
/// configured root loads. Share clones to isolate one slow group of sources.
#[derive(Clone)]
pub struct RootPool(Arc<Places>);
impl RootPool {
    /// Limit simultaneous loads in this group.
    pub fn new(limit: std::num::NonZeroUsize) -> Self {
        Self(Places::new(limit.get()))
    }
}

/// Shared by a policy and its clones, and by no other policy: one that is made after the
/// roots have changed must not get what a load before that has read.
pub(super) struct Configured {
    current: RootsLock<Option<Arc<Attempt>>>,
    places: Arc<Places>,
    group: Option<RootPool>,
    source: Arc<dyn Fn() -> Result<RootCertStore, RootsError> + Send + Sync>,
}

impl Default for Configured {
    fn default() -> Self {
        Self::within(Arc::clone(&PLACES))
    }
}

enum Turn {
    Join(Arc<Attempt>, bool),
    Begin(Claim, bool),
}

/// The duty to say what comes of an attempt.
type Claim = Sender<Arc<Result<RootCertStore, RootsError>>>;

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
        if let Some(attempt) = &*current {
            let seen = attempt.peek();
            if seen.is_none() || matches!(&seen,Some(Some(o)) if o.is_ok()) {
                return Turn::Join(Arc::clone(attempt), seen.is_none());
            }
        }
        let (claim, attempt) = offload::shared();
        let before = current.replace(Arc::clone(&attempt));
        // From here on somebody can wait for it, whatever becomes of this caller.

        drop(current);
        // Its failure has a cause, which can be anybody's.
        let retry = before.is_some();
        drop(before);
        Turn::Begin(claim, retry)
    }

    /// Once the load has begun it is finished, also when every caller has given up, and its
    /// roots are there for the next. Else a load that takes longer than any caller has would be
    /// lost each time.
    pub(super) async fn get(
        &self,
        load: impl FnOnce() -> Result<RootCertStore, RootsError> + Send + 'static,
    ) -> io::Result<RootCertStore> {
        loop {
            match self.turn() {
                Turn::Join(attempt, waiting) => {
                    // A full list refuses just this caller. The load is still
                    // under way and the caller never joined it. Waiting has
                    // released the lock before an observer can ask again.
                    let outcome = attempt.wait().await.inspect_err(|e| {
                        report!(Event::DialRootJoinRefused { kind: e.kind() });
                    })?;
                    if waiting {
                        report!(Event::DialRootJoined {
                            abandoned: outcome.is_none()
                        });
                    }
                    if let Some(outcome) = outcome {
                        return (*outcome).clone().map_err(io::Error::from);
                    }
                }
                Turn::Begin(claim, retry) => {
                    let mut queued = false;
                    // On refusal, release the claim and any permit before reporting.
                    // An observer can synchronously ask for these same roots.
                    let attempt = async {
                        // Acquire the narrower permit first so a group never reserves
                        // the entire process budget while waiting for itself.
                        let group = match &self.group {
                            Some(pool) => Some(pool.0.take_reporting(|| queued = true).await?),
                            None => None,
                        };
                        let place = self.places.take_reporting(|| queued = true).await?;
                        let waited = queued;
                        let settle = move |outcome: Option<&Result<RootCertStore, RootsError>>| {
                            if let Some(result) = outcome.cloned() {
                                claim.put(Arc::new(result));
                            }
                            drop(group);
                        };
                        // Worker diagnostics are gathered until permits and the shared result
                        // have settled, even if the initiating future has been dropped.
                        let work = move || {
                            let load = std::panic::AssertUnwindSafe(load);
                            // panic: Report the failure before resuming on the worker.
                            let outcome = std::panic::catch_unwind(load);
                            let failure = match &outcome {
                                Ok(result) => result
                                    .as_ref()
                                    .err()
                                    .map(|e| io::Error::from(e.clone()).kind()),
                                Err(_) => Some(io::ErrorKind::Other),
                            };
                            report!(Event::DialRootLoad {
                                queued: waited,
                                retry,
                                failure
                            });
                            // panic: The offload promise carries the payload to the caller.
                            outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                        };
                        offload::run(place, work, settle).await
                    };
                    let outcome = attempt.await.inspect_err(|e| {
                        report!(Event::DialRootLoad {
                            queued,
                            retry,
                            failure: Some(e.kind())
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
    use straumr_test_support::{patience, watched};

    #[test]
    fn policies_wait_for_their_group_before_taking_global_capacity() {
        let group = RootPool::new(std::num::NonZeroUsize::MIN);
        let held = group.0.try_take().unwrap();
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
    fn a_full_shared_load_reports_only_the_refused_caller() {
        let roots = Configured::within(Places::new(1));
        let Turn::Begin(claim, false) = roots.turn() else {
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
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::QuotaExceeded);
        assert_eq!(
            events,
            [Event::DialRootJoinRefused {
                kind: io::ErrorKind::QuotaExceeded,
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
        let group = RootPool(Places::bounded(1, 1));
        let mut roots = Configured::within(Places::bounded(1, 0));
        roots.group = Some(group.clone());
        let _global = roots.places.try_take().unwrap();
        let held = group.0.try_take().unwrap();
        let mut waiter = Box::pin(group.0.take());
        assert!(block_on(poll_once(&mut waiter)).is_none());

        // The first attempt cannot even join the group queue.
        let (result, events) = straumr_diagnostics::gather(|| block_on(roots.get(works)));
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::QuotaExceeded);
        assert_eq!(
            events,
            [Event::DialRootLoad {
                queued: false,
                retry: false,
                failure: Some(io::ErrorKind::QuotaExceeded),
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
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::QuotaExceeded);
        assert_eq!(
            events,
            [Event::DialRootLoad {
                queued: true,
                retry: true,
                failure: Some(io::ErrorKind::QuotaExceeded),
            }]
        );
        assert!(group.0.try_take().is_some());
        assert!(matches!(roots.turn(), Turn::Begin(_, true)));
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
    straumr_test_support::isolated_test!(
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
