//! The configured roots of a policy, loaded once they are needed.
//!
//! There is no pause after a load that failed: whoever asks next has them loaded again. That
//! is before the peer is dialled whose TLS it is for, so a source that stays broken costs whoever
//! keeps asking, as a name that does not resolve does, and not that peer. With a pause a file that has been
//! put right would be refused for a while, and `preload` could not tell whether it was.
//!
//! What must not happen is that callers load one after the other. With a source that takes long
//! to fail, such as a directory whose server is gone, the last of them would run out of time
//! and never hear why. So whoever comes while a load is under way has part in it, whatever
//! comes of it.
use crate::{
    locks::RootsLock,
    offload::{self, Later, Places},
};
use std::{
    io,
    sync::{Arc, LazyLock},
};
use straumr_tls::{RootsError, tls::RootCertStore};

/// How many loads there can be at a time in the process. Nothing ends one that hangs, and a
/// program can make a policy for each of its clients. If all of them hang, others wait.
const LOADS: usize = 16;
static PLACES: LazyLock<Arc<Places>> = LazyLock::new(|| Places::new(LOADS));

/// One load, for everybody who came before it was over. `None` if nothing came of it, not even
/// a failure to load: its caller gave up before it began, there was no thread, or it panicked.
type Attempt = Later<Option<Result<RootCertStore, RootsError>>>;

/// Shared by a policy and its clones, and by no other policy: one that is made after the
/// roots have changed must not get what a load before that has read.
pub(super) struct Configured {
    current: RootsLock<Option<Arc<Attempt>>>,
    places: Arc<Places>,
}

impl Default for Configured {
    fn default() -> Self {
        Self::within(Arc::clone(&PLACES))
    }
}

enum Turn {
    Join(Arc<Attempt>),
    Begin(Claim),
}

/// The duty to say what comes of an attempt.
struct Claim(Option<Arc<Attempt>>);

impl Claim {
    fn settle(&mut self, outcome: Option<Result<RootCertStore, RootsError>>) {
        if let Some(attempt) = self.0.take() {
            attempt.put(outcome);
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.settle(None);
    }
}

impl Configured {
    fn within(places: Arc<Places>) -> Self {
        Self {
            current: RootsLock::default(),
            places,
        }
    }

    fn turn(&self) -> Turn {
        let mut current = self.current.lock();
        if let Some(attempt) = &*current
            && attempt
                .peek(|outcome| matches!(outcome, Some(Ok(_))))
                .unwrap_or(true)
        {
            return Turn::Join(Arc::clone(attempt));
        }
        let attempt = Arc::<Attempt>::default();
        let before = current.replace(Arc::clone(&attempt));
        // From here on somebody can wait for it, whatever becomes of this caller.
        let claim = Claim(Some(attempt));
        drop(current);
        // Its failure has a cause, which can be anybody's.
        drop(before);
        Turn::Begin(claim)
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
                Turn::Join(attempt) => {
                    if let Some(outcome) = attempt.wait(|outcome| outcome.clone()).await {
                        return outcome.map_err(io::Error::from);
                    }
                }
                Turn::Begin(mut claim) => {
                    let place = self.places.take().await;
                    let settle = move |outcome: Option<&_>| claim.settle(outcome.cloned());
                    let outcome = offload::run(place, load, settle).await?;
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
    use straumr_base::Lock;
    use straumr_test_support::{patience, watched};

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
            assert_eq!(name.as_deref(), Some("straumr-offload"));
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

    /// It has a client of its own with this policy, or with another one while no more loads than
    /// this can run.
    #[test]
    fn a_logger_can_need_the_roots_that_it_hears_of() {
        use straumr_diagnostics::Event::TlsInstalledRootsSkipped;
        type Logger = Box<dyn FnOnce() + Send>;
        static LOGGER: Lock<Option<Logger>> = Lock::new(None);
        // The only observer of the unit tests.
        straumr_diagnostics::set_observer(|event| {
            if event == (TlsInstalledRootsSkipped { count: 4711 }) {
                let logger = LOGGER.lock().take();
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
            *LOGGER.lock() = Some(Box::new(move || {
                let got = [&*own, &other].map(|roots| block_on(roots.get(works)).is_ok());
                tell.send(got).unwrap();
            }));
            let load = move || {
                straumr_diagnostics::report!(TlsInstalledRootsSkipped { count: 4711 });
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
