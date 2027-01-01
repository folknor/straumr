//! Threads for what the asynchronous driver has to block for: a certificate check
//! that waits on disk or network, and a signing device's readiness. They need no runtime,
//! so they serve every executor alike.
//!
//! Publishing a result releases its reserved place in the same locked step.
//! A queue for dial work or a proxy deadline cannot decide when that place
//! is free or how many abandoned verifiers count against it.
//!
//! One crew serves the whole process. A handshake has a thread only while it has work for
//! one, so a peer that says nothing costs none. A thread that is done is used again,
//! and ends after a while without work.
//!
//! Work that begins cannot be stopped. A handshake that is given up leaves it behind, and a
//! check that hangs keeps its thread and its session until it returns. So the crew counts
//! the checks, and refuses one more before it could be the next to hang.
use super::promise::promise;
use crate::locks::CrewLock;
use crate::model::{TlsVerifierLimit, TlsWorkerFailure};
use crate::stream::limits::{
    ABANDONED_VERIFIER_THREADS, CREW_IDLE, CREW_THREADS, GUARANTEED_THREADS, IDLE_THREAD,
    WORKER_REFUSALS_QUIET,
};
use crate::telemetry::Event;
use crate::tls::{Error, Readiness, VerifierUnavailable};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;
use std::io;
use std::time::Instant;
use straumr_base::RankedGuard;
use straumr_diagnostics::report;

mod workers;
use workers::{Hand, Job};

/// What a thread is given out for. Each purpose is sure of [`Crew::guaranteed`] threads, so a
/// device that stalls cannot keep every peer from being verified, nor a verifier that hangs every
/// signature from being noticed. The rest is for whoever comes first.
#[derive(Clone, Copy)]
enum Purpose {
    Check,
    SignerWait,
}

/// What there is of one [`Purpose`].
struct Share {
    /// Threads that work for it, through the wake of the task, or are reserved for it.
    busy: usize,
    refused: Refusals,
}

impl Share {
    const fn new() -> Self {
        Self {
            busy: 0,
            refused: Refusals::new(),
        }
    }
}

struct Crew {
    load: CrewLock<Load>,
    /// All that there may be, those without work included.
    threads: usize,
    /// So many of them are kept for each purpose.
    guaranteed: usize,
    /// With this many checks that nobody waits for, no other begins.
    abandoned: usize,
    retain: usize,
    patience: Duration,
}

struct Load {
    checks: Share,
    waits: Share,
    /// Threads without work, newest last. Any of them can work for either purpose.
    idle: Vec<Hand>,
    /// All threads until they have ended.
    live: usize,
    // The check itself ends before its wake. Only checks still in progress
    // can be abandoned, even when the executor polls again inside the wake.
    taken: usize,
    abandoned: usize,
    refused_abandoned: Refusals,
    start_failures: u64,
}

impl Load {
    fn share(&mut self, purpose: Purpose) -> &mut Share {
        match purpose {
            Purpose::Check => &mut self.checks,
            Purpose::SignerWait => &mut self.waits,
        }
    }
}

/// One of the threads that a purpose has, until the thread is idle again or gone.
struct Busy {
    crew: &'static Crew,
    /// None once it was given back.
    purpose: Option<Purpose>,
}

impl Busy {
    fn new(crew: &'static Crew, purpose: Purpose, load: &mut Load) -> Self {
        load.share(purpose).busy += 1;
        Self {
            crew,
            purpose: Some(purpose),
        }
    }

    /// Gives it back under a lock that is held already.
    fn settle(mut self, load: &mut Load) {
        if let Some(purpose) = self.purpose.take() {
            load.share(purpose).busy -= 1;
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        if let Some(purpose) = self.purpose.take() {
            self.crew.load().share(purpose).busy -= 1;
        }
    }
}

enum Refusal {
    Check(VerifierLimit),
    SignerWaits,
    Start(io::Error),
}

impl Refusal {
    /// Count under the admission lock, then release it before calling observers.
    fn record(self, mut load: RankedGuard<'_, Load>, now: Instant) -> Error {
        match self {
            Self::Check(limit) => {
                let refusals = match limit {
                    VerifierLimit::Abandoned => &mut load.refused_abandoned,
                    VerifierLimit::AtOnce => &mut load.checks.refused,
                };
                let tell = refusals.add(now);
                drop(load);
                if let Some((refused, since)) = tell {
                    report!(Event::TlsVerifierLimitReached {
                        limit: limit.into(),
                        refused,
                        since,
                    });
                }
                Error::VerifierUnavailable(VerifierUnavailable::new(limit))
            }
            Self::SignerWaits => {
                let tell = load.waits.refused.add(now);
                drop(load);
                if let Some((refused, since)) = tell {
                    report!(Event::TlsSignerWaitLimitReached { refused, since });
                }
                Error::Worker(TlsWorkerFailure::SignerWaits)
            }
            Self::Start(error) => {
                // NamedThread already reports ThreadStartFailed with the OS kind.
                load.start_failures = load.start_failures.saturating_add(1);
                drop(load);
                Error::Worker(TlsWorkerFailure::Start {
                    kind: error.kind(),
                    code: error.raw_os_error(),
                })
            }
        }
    }
}

/// A warning says so much of the refusals for one limit: that they begin, and then once in a
/// while how many there were. To tell of them again whenever there was room in between would be
/// a warning for each check that ends while the process is at its limit.
struct Refusals {
    told: Option<Instant>,
    /// Since then.
    untold: u64,
    total: u64,
}

impl Refusals {
    const fn new() -> Self {
        Self {
            told: None,
            untold: 0,
            total: 0,
        }
    }

    /// One more. If it is to be told, so many there were since the last time, and how long ago
    /// that is.
    fn add(&mut self, now: Instant) -> Option<(u64, Option<Duration>)> {
        self.total = self.total.saturating_add(1);
        self.untold = self.untold.saturating_add(1);
        let since = self.told.map(|told| now.saturating_duration_since(told));
        if since.is_some_and(|since| since < WORKER_REFUSALS_QUIET) {
            return None;
        }
        self.told = Some(now);
        Some((core::mem::take(&mut self.untold), since))
    }
}

static CREW: Crew = Crew::new(CREW_THREADS, GUARANTEED_THREADS, ABANDONED_VERIFIER_THREADS);

/// Process-wide worker occupancy and cumulative saturating refusal counts.
/// The limits are fixed for both asynchronous drivers together. Signer workers wait
/// for readiness of a descriptor. They do not run the signing device's own work.
/// Abandoned checks are included in `taken`. A thread counts for the check or the signer wait that
/// it works for until it is idle again or exits, including time spent waking a task.
///
/// Checks and signer waits share `thread_limit` threads. Each of the two is sure of `guaranteed`,
/// and has more for as long as the other leaves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifierStats {
    /// Checks reserved or in progress, excluding completed checks inside wake.
    pub taken: usize,
    pub abandoned: usize,
    /// Verifier threads unavailable for reuse, including starts and wakes.
    pub busy: usize,
    /// The threads that there may be, busy or idle.
    pub thread_limit: usize,
    /// Maximum workers kept idle for reuse, included in `thread_limit`.
    pub idle_limit: usize,
    /// How long a worker waits for reuse before retiring.
    pub idle_timeout: Duration,
    /// The threads that checks and signer waits cannot take from each other.
    pub guaranteed: usize,
    /// The most that can be `busy`, which takes that no more than `guaranteed` threads wait
    /// for signers.
    pub at_once_limit: usize,
    pub abandoned_limit: usize,
    pub refused_at_once: u64,
    pub refused_abandoned: u64,
    /// Signer threads unavailable for reuse, including starts and wakes.
    pub signer_busy: usize,
    /// The most that can be `signer_busy`, as for `at_once_limit`.
    pub signer_limit: usize,
    pub refused_signer_waits: u64,
    pub start_failures: u64,
}

impl VerifierStats {
    /// A consistent snapshot including refusals suppressed by rate limiting.
    pub fn current() -> Self {
        CREW.stats()
    }
}

impl Crew {
    fn stats(&self) -> VerifierStats {
        let load = self.load();
        VerifierStats {
            taken: load.taken,
            abandoned: load.abandoned,
            busy: load.checks.busy,
            thread_limit: self.threads,
            idle_limit: self.retain,
            idle_timeout: self.patience,
            guaranteed: self.guaranteed,
            at_once_limit: self.threads - self.guaranteed,
            abandoned_limit: self.abandoned,
            refused_at_once: load.checks.refused.total,
            refused_abandoned: load.refused_abandoned.total,
            signer_busy: load.waits.busy,
            signer_limit: self.threads - self.guaranteed,
            refused_signer_waits: load.waits.refused.total,
            start_failures: load.start_failures,
        }
    }

    const fn new(threads: usize, guaranteed: usize, abandoned: usize) -> Self {
        Self {
            load: CrewLock::new(Load {
                checks: Share::new(),
                waits: Share::new(),
                idle: Vec::new(),
                live: 0,
                taken: 0,
                abandoned: 0,
                refused_abandoned: Refusals::new(),
                start_failures: 0,
            }),
            threads,
            guaranteed,
            abandoned,
            retain: CREW_IDLE,
            patience: IDLE_THREAD,
        }
    }

    /// Whether one more thread for `purpose` leaves the other one what it is sure of.
    fn admits(&self, load: &Load, purpose: Purpose) -> bool {
        let (own, other) = match purpose {
            Purpose::Check => (load.checks.busy, load.waits.busy),
            Purpose::SignerWait => (load.waits.busy, load.checks.busy),
        };
        own + other.max(self.guaranteed) < self.threads
    }

    fn load(&self) -> RankedGuard<'_, Load> {
        self.load.lock()
    }

    fn reserve(&'static self, purpose: Purpose) -> Result<Reserved, Error> {
        // real-time: rate limiting of warnings across all handshakes.
        self.reserve_at(purpose, Instant::now())
    }

    fn reserve_at(&'static self, purpose: Purpose, now: Instant) -> Result<Reserved, Error> {
        let mut load = self.load();
        if matches!(purpose, Purpose::Check) && load.abandoned >= self.abandoned {
            return Err(Refusal::Check(VerifierLimit::Abandoned).record(load, now));
        }
        let admitted = self.admits(&load, purpose);
        let idle = if admitted { load.idle.pop() } else { None };
        // A thread that is about to end counts still, so there are never more than the limit.
        if !admitted || (idle.is_none() && load.live >= self.threads) {
            let refusal = match purpose {
                Purpose::Check => Refusal::Check(VerifierLimit::AtOnce),
                Purpose::SignerWait => Refusal::SignerWaits,
            };
            return Err(refusal.record(load, now));
        }
        let busy = Busy::new(self, purpose, &mut load);
        let hand = if let Some(hand) = idle {
            hand
        } else {
            // Reserve before releasing the lock. Starting a thread may itself
            // report an event. Only a successful start has a check to abandon.
            load.live += 1;
            drop(load);
            let hand = match self.start() {
                Ok(hand) => hand,
                Err(error) => {
                    drop(busy);
                    return Err(Refusal::Start(error).record(self.load(), now));
                }
            };
            load = self.load();
            hand
        };
        let place = matches!(purpose, Purpose::Check).then(|| {
            load.taken += 1;
            Place {
                crew: self,
                abandoned: false,
            }
        });
        Ok(Reserved {
            place,
            thread: Some((hand, busy)),
        })
    }
}

/// A check that may still be abandoned.
pub(super) struct Place {
    crew: &'static Crew,
    abandoned: bool,
}

impl Place {
    /// Nobody waits for the check any more.
    pub(super) fn abandon(&mut self) {
        if !core::mem::replace(&mut self.abandoned, true) {
            self.crew.load().abandoned += 1;
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut load = self.crew.load();
        load.taken -= 1;
        load.abandoned -= usize::from(self.abandoned);
    }
}

/// What prevented the asynchronous TLS driver from getting a worker result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsWorkerFault {
    /// All places for this work were taken.
    Capacity,
    /// The worker could not start or its result could not be obtained.
    Failure,
}

impl fmt::Display for TlsWorkerFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Capacity => "the TLS worker limit was reached",
            Self::Failure => "this host could not get a TLS worker result",
        })
    }
}

impl TlsWorkerFault {
    /// Only a direct [`VerifierLimit`] identifies a check refused by the crew.
    /// Another verifier can be unavailable for reasons of its own.
    pub fn of(error: &Error) -> Option<Self> {
        use TlsWorkerFailure::*;
        match error {
            Error::Worker(worker) => Some(match worker {
                SignerWaits => Self::Capacity,
                Start { .. } | Lost | AlreadyTaken | MissingDeadline => Self::Failure,
            }),
            Error::VerifierUnavailable(why)
                if core::error::Error::source(why)
                    .is_some_and(<dyn core::error::Error>::is::<VerifierLimit>) =>
            {
                Some(Self::Capacity)
            }
            _ => None,
        }
    }

    /// The I/O kind for clients reporting a failed connection. The TLS stream
    /// itself reports every local failure as [`io::ErrorKind::Other`].
    pub fn io_kind(self) -> io::ErrorKind {
        match self {
            Self::Capacity => io::ErrorKind::QuotaExceeded,
            Self::Failure => io::ErrorKind::Other,
        }
    }
}

/// Why a handshake got no thread to verify its peer on: the process has too many at work for
/// that already. It is the source of a [`VerifierUnavailable`], and says nothing about the peer.
///
/// Only the asynchronous constructors of [`TlsStream`](crate::TlsStream) give it, for a verifier
/// that [blocks](crate::tls::CertificateVerifier::blocks). Until the handshake is complete they
/// feed each piece of input on another thread, whether or not it leads to the verifier, and nothing
/// can stop that, also when the handshake is given up. So any such piece can be the one that is
/// refused. The limits are for all verifiers of the process together, and one that hangs can keep
/// the others from being asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifierLimit {
    /// [`VerifierStats::abandoned_limit`] was reached.
    Abandoned,
    /// No thread is left for a check. As many verify peers as [`VerifierStats::at_once_limit`]
    /// allows, or fewer beside signer waits that have more than their guaranteed threads. Some may
    /// still be waking tasks whose checks have already returned.
    AtOnce,
}

impl From<VerifierLimit> for TlsVerifierLimit {
    fn from(limit: VerifierLimit) -> Self {
        match limit {
            VerifierLimit::Abandoned => Self::Abandoned,
            VerifierLimit::AtOnce => Self::AtOnce,
        }
    }
}

impl fmt::Display for VerifierLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Abandoned => {
                "too many threads are still verifying peers for handshakes that were given up"
            }
            Self::AtOnce => "no TLS worker thread is free to verify a peer",
        })
    }
}

impl core::error::Error for VerifierLimit
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for VerifierLimit {}

/// A thread for one piece of work.
pub(super) struct Reserved {
    place: Option<Place>,
    /// None once it has the work.
    thread: Option<(Hand, Busy)>,
}

/// Without work for it the thread is idle again.
impl Drop for Reserved {
    fn drop(&mut self) {
        self.give(Box::new(|| ()));
    }
}

impl Reserved {
    /// For the engine, which may ask a verifier that blocks. Whatever keeps it from being
    /// asked says nothing about the peer.
    pub(super) fn for_a_check() -> Result<Self, Error> {
        CREW.reserve(Purpose::Check)
    }

    /// Runs `work` there, and waits for it without blocking the executor. If it panics,
    /// that goes on here, as if it had run in place. Given up, it does not begin any
    /// more, or goes on for nobody.
    pub(super) async fn run<T: Send + 'static>(
        mut self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Error> {
        let (promise, outcome) = promise(self.place.take());
        // The thread is anybody's. Only this job has its events where the handshake has them.
        let job = straumr_diagnostics::carry(move || promise.fulfil(work));
        self.give(Box::new(job));
        outcome.wait().await
    }

    fn give(&mut self, job: Job) {
        if let Some((hand, busy)) = self.thread.take() {
            hand.give(job, busy);
        }
    }
}

/// Waits until `readiness` is ready, without blocking the executor, in slices of `slice`. A
/// dropped or cancelled handshake frees the thread and its copy of the descriptor within one
/// (scheduling aside). These waits share the threads of the process with the checks.
pub(super) async fn wait_ready(readiness: Readiness, slice: Duration) -> Result<(), Error> {
    // real-time: after each slice it looks whether anybody still waits.
    in_slices(move || readiness.wait_timeout(slice)).await
}

/// Calls `wait` on a thread until it says that the wait is over, and no more once this future
/// is gone.
async fn in_slices(
    mut wait: impl FnMut() -> io::Result<bool> + Send + 'static,
) -> Result<(), Error> {
    let reserved = CREW.reserve(Purpose::SignerWait)?;
    let alive = Arc::new(());
    let watch = Arc::downgrade(&alive);
    let result = reserved.run(move || {
        // The upgrade is a check only: nothing strong is held across the wait.
        while watch.upgrade().is_some() && !wait()? {}
        Ok::<(), io::Error>(())
    });
    let result = result.await;
    drop(alive);
    result?.map_err(|error| Error::SignerFailed(crate::tls::SignerFailure::new(error)))
}

#[cfg(test)]
mod tests {
    use super::super::promise::tests::*;
    use super::*;
    use alloc::sync::Weak;
    use alloc::vec::Vec;
    use core::pin::{Pin, pin};
    use core::task::{Context, Poll, Waker};
    use std::error::Error as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::string::ToString;
    use std::sync::mpsc;
    use std::task::Wake;
    use std::thread;
    use straumr_base::time::Clock;
    use straumr_host::SystemClock;
    use straumr_test_events::observed;
    use straumr_test_wait::{eventually, patience, watched};

    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// Limits of the test's own, which nothing else in this process takes from. One more thread is
    /// kept for signer waits.
    fn checks(at_once: usize, abandoned: usize) -> &'static Crew {
        Box::leak(Box::new(Crew::new(at_once + 1, 1, abandoned)))
    }

    fn counts(checks: &Crew) -> (usize, usize) {
        let load = checks.load();
        (load.taken, load.abandoned)
    }

    fn limit(refused: Result<Reserved, Error>) -> Option<VerifierLimit> {
        let error = refused.err()?;
        assert!(matches!(error, Error::VerifierUnavailable(_)));
        error.source()?.downcast_ref().copied()
    }

    fn run<T: Send + 'static>(
        checks: &'static Crew,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = T> {
        let run = checks.reserve(Purpose::Check).unwrap().run(work);
        async move { run.await.unwrap() }
    }

    /// Checks that have begun, wait to be let go, and are polled no more.
    struct Hanging {
        checks: &'static Crew,
        runs: Vec<Pin<Box<dyn Future<Output = ()>>>>,
        gates: Vec<mpsc::Sender<()>>,
    }
    impl Hanging {
        fn new(checks: &'static Crew) -> Self {
            Self {
                checks,
                runs: Vec::new(),
                gates: Vec::new(),
            }
        }
        fn begin(&mut self) {
            let (go, gate) = mpsc::channel();
            let (begun, begins) = mpsc::channel();
            let mut run = Box::pin(run(self.checks, move || {
                begun.send(()).unwrap();
                // Or its sender is gone.
                let _ended = gate.recv();
            }));
            let polled = run.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            begins.recv().unwrap();
            self.runs.push(run);
            self.gates.push(go);
        }
    }

    /// One after the other, as a client does that tries again.
    #[test]
    fn a_row_of_abandoned_checks_ends_at_its_limit() {
        watched(patience(), || {
            let checks = checks(10, 3);
            let mut hanging = Hanging::new(checks);
            for abandoned in 0..3 {
                assert_eq!(counts(checks), (abandoned, abandoned));
                hanging.begin();
                hanging.runs.clear();
            }
            assert_eq!(counts(checks), (3, 3));
            for _ in 0..5 {
                let refused = limit(checks.reserve(Purpose::Check));
                assert_eq!(refused, Some(VerifierLimit::Abandoned));
            }
            // One returns, and one more may begin.
            hanging.gates.pop();
            eventually("a place", || counts(checks) == (2, 2));
            hanging.begin();
            assert_eq!(counts(checks), (3, 2));
            hanging.runs.clear();
            let refused = limit(checks.reserve(Purpose::Check));
            assert_eq!(refused, Some(VerifierLimit::Abandoned));
            hanging.gates.clear();
            eventually("the end of all", || counts(checks) == (0, 0));
        });
    }

    /// Those that somebody waits for count only towards the other limit, and that one holds
    /// when all are given up together.
    #[test]
    fn checks_abandoned_at_once_are_no_more_than_there_may_be() {
        watched(patience(), || {
            let checks = checks(5, 2);
            let mut hanging = Hanging::new(checks);
            for _ in 0..5 {
                hanging.begin();
            }
            assert_eq!(counts(checks), (5, 0));
            let refused = limit(checks.reserve(Purpose::Check));
            assert_eq!(refused, Some(VerifierLimit::AtOnce));
            hanging.runs.clear();
            assert_eq!(counts(checks), (5, 5));
            let refused = limit(checks.reserve(Purpose::Check));
            assert_eq!(refused, Some(VerifierLimit::Abandoned));
            hanging.gates.truncate(2);
            eventually("room", || counts(checks) == (2, 2));
            hanging.gates.truncate(1);
            eventually("room under both", || counts(checks) == (1, 1));
            eventually("a reusable worker", || checks.stats().busy < 5);
            assert_eq!(block_on(run(checks, || 7)), 7);
            hanging.gates.clear();
            eventually("the end of all", || counts(checks) == (0, 0));
        });
    }

    /// The first refusal, then the first after a minute of quiet, with all those between. The
    /// quiet begins when one is told, however many come after it.
    #[test]
    fn refusals_are_told_once_in_a_while_with_their_number() {
        let begin = Instant::now();
        let mut refusals = Refusals::new();
        for (millis, expected) in [
            (0, Some((1, None))),
            (1_000, None),
            (59_999, None),
            (60_000, Some((3, Some(60_000)))),
            (60_000, None),
            (100_000, None),
            (120_000, Some((3, Some(60_000)))),
            (400_000_000, Some((1, Some(399_880_000)))),
        ] {
            let told = refusals.add(begin + Duration::from_millis(millis));
            let expected = expected.map(|(count, since)| (count, since.map(Duration::from_millis)));
            assert_eq!(told, expected, "{millis}");
        }
    }

    /// Each limit has its own warning, and room in between makes no new one.
    #[test]
    fn the_first_refusal_for_a_limit_is_a_warning() {
        watched(patience(), || {
            let checks = checks(3, 2);
            let begun = Instant::now();
            let ((), events) = observed(|| {
                let reserve = |_| checks.reserve(Purpose::Check).unwrap();
                let mut places: Vec<_> = (0..3).map(reserve).collect();
                let refused = || limit(checks.reserve_at(Purpose::Check, begun)).unwrap();
                for _ in 0..3 {
                    assert_eq!(refused(), VerifierLimit::AtOnce);
                }
                for place in &mut places[..2] {
                    place.place.as_mut().unwrap().abandon();
                }
                for _ in 0..3 {
                    assert_eq!(refused(), VerifierLimit::Abandoned);
                }
                let snapshot = checks.stats();
                assert_eq!((snapshot.taken, snapshot.abandoned), (3, 2));
                places.clear();
                eventually("workers released", || checks.stats().busy == 0);
                places.extend((0..3).map(reserve));
                assert_eq!(refused(), VerifierLimit::AtOnce);
                let boundary = begun + WORKER_REFUSALS_QUIET;
                for now in [boundary - Duration::from_nanos(1), begun, boundary] {
                    let refused = limit(checks.reserve_at(Purpose::Check, now));
                    assert_eq!(refused, Some(VerifierLimit::AtOnce));
                }
            });
            let snapshot = checks.stats();
            assert_eq!((snapshot.taken, snapshot.abandoned), (0, 0));
            assert_eq!(
                (snapshot.refused_at_once, snapshot.refused_abandoned),
                (7, 3)
            );
            let first = |limit| Event::TlsVerifierLimitReached {
                limit,
                refused: 1,
                since: None,
            };
            let [at_once, abandoned] = [TlsVerifierLimit::AtOnce, TlsVerifierLimit::Abandoned];
            assert_eq!(
                events,
                [
                    first(at_once),
                    first(abandoned),
                    Event::TlsVerifierLimitReached {
                        limit: at_once,
                        refused: 6,
                        since: Some(WORKER_REFUSALS_QUIET),
                    }
                ]
            );
        });
    }

    /// A verifier that asks for a check of its own is told, and does not wait for itself.
    #[test]
    fn a_check_within_a_check_is_refused_and_does_not_hang() {
        watched(patience(), || {
            let checks = checks(1, 1);
            let inner = block_on(run(checks, move || limit(checks.reserve(Purpose::Check))));
            assert_eq!(inner, Some(VerifierLimit::AtOnce));
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// Reserved, or handed over to a thread that has not begun with it yet.
    #[test]
    fn work_that_nobody_waits_for_does_not_begin() {
        watched(patience(), || {
            let checks = checks(1, 1);
            drop(checks.reserve(Purpose::Check).unwrap());
            assert_eq!(counts(checks), (0, 0));
            eventually("unused reservation released", || checks.stats().busy == 0);
            drop(run::<()>(checks, || panic!("nobody polled it")));
            assert_eq!(counts(checks), (0, 0));

            eventually("unpolled reservation released", || checks.stats().busy == 0);
            let mut reserved = checks.reserve(Purpose::Check).unwrap();
            let (promise, outcome) = promise(reserved.place.take());
            drop(outcome);
            assert_eq!(counts(checks), (1, 1));
            let (gone, ends) = mpsc::channel();
            let unwanted = Bomb(gone);
            let (begun, begins) = mpsc::channel();
            promise.fulfil(move || {
                begun.send(()).unwrap();
                drop(unwanted);
            });
            ends.recv().unwrap();
            assert!(begins.recv().is_err(), "it began");
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// What a check leaves behind can hang as well, when it is dropped.
    #[test]
    fn a_place_is_held_until_an_abandoned_outcome_is_gone() {
        struct Hangs(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl Drop for Hangs {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                let _ended = self.1.recv();
            }
        }
        watched(patience(), || {
            let checks = checks(1, 1);
            let (dropping, drops) = mpsc::channel();
            let (go, gate) = mpsc::channel::<()>();
            let (end, ended) = mpsc::channel::<()>();
            let (begun, begins) = mpsc::channel();
            let mut hangs = Box::pin(run(checks, move || {
                begun.send(()).unwrap();
                gate.recv().unwrap();
                Hangs(dropping, ended)
            }));
            let polled = hangs.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            begins.recv().unwrap();
            drop(hangs);
            go.send(()).unwrap();
            drops.recv().unwrap();
            assert_eq!(counts(checks), (1, 1));
            drop(end);
            eventually("the place", || counts(checks) == (0, 0));
        });
    }

    /// An outcome that is there belongs to who waited, and holds no place.
    #[test]
    fn an_outcome_that_nobody_fetches_is_dropped_by_who_waited() {
        struct Where(mpsc::Sender<thread::ThreadId>);
        impl Drop for Where {
            fn drop(&mut self) {
                self.0.send(thread::current().id()).unwrap();
            }
        }
        watched(patience(), || {
            let checks = checks(1, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (dropped, drops) = mpsc::channel();
            let (woken, wakes) = mpsc::channel();
            let waker = Arc::new(Tells(woken)).into();
            let mut here = Box::pin(run(checks, move || {
                gate.recv().unwrap();
                Where(dropped)
            }));
            let polled = here.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
            go.send(()).unwrap();
            wakes.recv().unwrap();
            assert_eq!(counts(checks), (0, 0));
            assert_eq!(drops.try_recv(), Err(mpsc::TryRecvError::Empty));
            drop(here);
            assert_eq!(drops.recv().unwrap(), thread::current().id());
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// An executor that polls its only task right inside `wake`.
    struct Inline(std::sync::Mutex<Option<Task>>);
    impl Wake for Inline {
        fn wake(self: Arc<Self>) {
            let mut task = self.0.lock().unwrap();
            let waker = Arc::clone(&self).into();
            let polled = task
                .as_mut()
                .map(|task| task.as_mut().poll(&mut Context::from_waker(&waker)));
            if polled.is_some_and(|polled| polled.is_ready()) {
                *task = None;
            }
        }
    }

    /// The task goes on inside the wake, on the thread of the check, and has another one there.
    /// The place of the first is free by then, though its thread is not. The second ends once
    /// the task waits for it, so that one goes on inside its wake too.
    #[test]
    fn an_executor_that_polls_inside_wake_gets_its_outcomes() {
        watched(patience(), || {
            let checks = checks(2, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (done, seen) = mpsc::channel();
            let executor = Arc::new_cyclic(|executor: &Weak<Inline>| {
                let executor = Weak::clone(executor);
                let task = async move {
                    let here = || thread::current().id();
                    let first = run(checks, move || (gate.recv().unwrap(), here()).1).await;
                    let inside = here();
                    let stats = checks.stats();
                    assert_eq!((stats.taken, stats.busy), (0, 1));
                    let second = move || {
                        drop(executor.upgrade().unwrap().0.lock().unwrap());
                        here()
                    };
                    let second = run(checks, second).await;
                    let after = here();
                    let soon = SystemClock.now() + Duration::from_millis(1);
                    SystemClock.sleep_until(soon).await;
                    done.send([first, inside, second, after]).unwrap();
                };
                Inline(std::sync::Mutex::new(Some(Box::pin(task))))
            });
            executor.wake();
            go.send(()).unwrap();
            let [first, inside, second, after] = seen.recv().unwrap();
            assert_eq!(first, inside);
            assert_eq!(second, after);
            assert_ne!(first, second);
        });
    }

    /// Whoever waits for a job that panics is woken and gets the panic, and its place is free.
    #[test]
    fn the_panic_of_a_job_goes_on_where_it_is_awaited() {
        watched(patience(), || {
            let checks = checks(1, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (woken, wakes) = mpsc::channel();
            let waker = Arc::new(Tells(woken)).into();
            let mut cx = Context::from_waker(&waker);
            let mut waits = pin!(run(checks, move || {
                gate.recv().unwrap();
                std::panic::panic_any("the job")
            }));
            assert!(waits.as_mut().poll(&mut cx).is_pending());
            go.send(()).unwrap();
            wakes.recv().unwrap();
            assert_eq!(counts(checks), (0, 0));
            let polled = catch_unwind(AssertUnwindSafe(|| waits.as_mut().poll(&mut cx)));
            assert_eq!(polled.unwrap_err().downcast_ref(), Some(&"the job"));
        });
    }

    /// The thread was there before, and began for somebody else.
    #[test]
    fn a_job_tells_where_its_handshake_does() {
        use straumr_diagnostics::gather;
        watched(patience(), || {
            let crew = checks(1, 1);
            let run = |index| {
                let reserved = crew.reserve(Purpose::Check).unwrap();
                let job = move || {
                    report!(straumr_pki::telemetry::Event::PkiBundledRootsSkipped { count: index });
                };
                let ((), events) = gather(|| block_on(reserved.run(job)).unwrap());
                assert_eq!(
                    events,
                    [straumr_pki::telemetry::Event::PkiBundledRootsSkipped { count: index }]
                );
                eventually("an idle thread", || crew.load().idle.len() == 1);
                crew.load().idle[0].thread
            };
            assert_eq!(run(1), run(2));
        });
    }

    /// Nobody claims the outcome, on whichever thread it then ends, or the waker panics. The
    /// thread is there for the next one in any case.
    #[test]
    fn panics_that_are_nobodys_leave_the_thread_and_the_place() {
        watched(patience(), || {
            let crew = checks(1, 1);
            let on = || crew.reserve(Purpose::Check).unwrap();
            let thread = || {
                eventually("an idle thread", || crew.load().idle.len() == 1);
                crew.load().idle[0].thread
            };
            assert_eq!(block_on(on().run(|| 1)).unwrap(), 1);
            let only = thread();
            let (called, calls) = mpsc::channel();
            let panics = Arc::new(Panics(called.clone())).into();
            for (late, waker) in [(true, Waker::noop()), (false, &panics)] {
                let (go, gate) = mpsc::channel::<()>();
                let (begun, begins) = mpsc::channel();
                let bomb = Bomb(called.clone());
                let mut run = Box::pin(on().run(move || {
                    begun.send(()).unwrap();
                    gate.recv().unwrap();
                    std::panic::panic_any(bomb)
                }));
                let polled = run.as_mut().poll(&mut Context::from_waker(waker));
                assert!(matches!(polled, Poll::<Result<(), Error>>::Pending));
                begins.recv().unwrap();
                if late {
                    drop(run);
                    go.send(()).unwrap();
                } else {
                    go.send(()).unwrap();
                    // The wake, and the end of its panic.
                    calls.recv().unwrap();
                    calls.recv().unwrap();
                    drop(run);
                }
                calls.recv().unwrap();
                assert_eq!(thread(), only);
                eventually("the place", || counts(crew) == (0, 0));
            }
        });
    }

    #[test]
    fn capacity_is_reserved_in_both_directions() {
        let crew = checks(1, 1);
        let ((), events) = observed(|| {
            let wait = crew.reserve(Purpose::SignerWait).unwrap();
            let check = crew.reserve(Purpose::Check).unwrap();
            let now = Instant::now();
            for _ in 0..2 {
                assert_eq!(
                    crew.reserve_at(Purpose::SignerWait, now).err(),
                    Some(Error::Worker(TlsWorkerFailure::SignerWaits))
                );
                assert_eq!(
                    limit(crew.reserve_at(Purpose::Check, now)),
                    Some(VerifierLimit::AtOnce)
                );
            }
            let stats = crew.stats();
            assert_eq!((stats.busy, stats.signer_busy), (1, 1));
            assert_eq!((stats.refused_at_once, stats.refused_signer_waits), (2, 2));
            drop(wait);
            eventually("wait released", || crew.stats().signer_busy == 0);
            drop(crew.reserve(Purpose::SignerWait).unwrap());
            drop(check);
        });
        assert_eq!(
            events,
            [
                Event::TlsSignerWaitLimitReached {
                    refused: 1,
                    since: None,
                },
                Event::TlsVerifierLimitReached {
                    limit: TlsVerifierLimit::AtOnce,
                    refused: 1,
                    since: None,
                },
            ]
        );
    }

    /// Beyond the threads that are kept for the other purpose, either can have them all.
    #[test]
    fn the_rest_goes_to_whoever_comes_first() {
        use Purpose::{Check, SignerWait};
        watched(patience(), || {
            for (first, second) in [(Check, SignerWait), (SignerWait, Check)] {
                let crew: &'static Crew = Box::leak(Box::new(Crew::new(6, 2, 1)));
                let take = |purpose| crew.reserve(purpose).ok();
                let mut most: Vec<_> = (0..4).map(|_| take(first).unwrap()).collect();
                assert!(take(first).is_none());
                let mut kept: Vec<_> = (0..2).map(|_| take(second).unwrap()).collect();
                assert!(take(second).is_none());
                // One that is given back beyond the guarantee is for either.
                drop(most.pop());
                eventually("a free thread", || crew.load().idle.len() == 1);
                kept.push(take(second).unwrap());
                assert!(take(first).is_none());
                assert_eq!(crew.load().live, 6);
                let stats = crew.stats();
                assert_eq!(stats.busy + stats.signer_busy, stats.thread_limit);
                assert_eq!(stats.guaranteed, 2);
                assert_eq!(stats.signer_limit, 4);
                assert_eq!(stats.at_once_limit, 4);
            }
        });
    }

    /// Its end is not to be seen from outside, and there may be no more of them meanwhile.
    #[test]
    fn a_thread_that_is_about_to_end_takes_up_its_place() {
        let crew = checks(1, 1);
        crew.load().live = 2;
        assert_eq!(
            limit(crew.reserve(Purpose::Check)),
            Some(VerifierLimit::AtOnce)
        );
        crew.load().live = 1;
        drop(crew.reserve(Purpose::Check).unwrap());
    }

    #[test]
    fn a_wake_at_capacity_refuses_a_check_with_its_limit() {
        watched(patience(), || {
            let crew = checks(1, 1);
            let (go, gate) = mpsc::channel();
            let (done, seen) = mpsc::channel();
            let task = async move {
                run(crew, move || gate.recv().unwrap()).await;
                let refused = limit(crew.reserve(Purpose::Check));
                done.send((refused, crew.stats())).unwrap();
            };
            let executor = Arc::new(Inline(std::sync::Mutex::new(Some(Box::pin(task)))));
            Arc::clone(&executor).wake();
            go.send(()).unwrap();
            let (refused, stats) = seen.recv().unwrap();
            assert_eq!(refused, Some(VerifierLimit::AtOnce));
            assert_eq!((stats.taken, stats.busy, stats.refused_at_once), (0, 1, 1));
            eventually("worker reusable", || crew.stats().busy == 0);
            drop(crew.reserve(Purpose::Check).unwrap());
        });
    }

    #[test]
    fn a_start_failure_preserves_the_os_code_and_counts_once() {
        let crew = checks(1, 1);
        let error = io::Error::from_raw_os_error(11);
        let kind = error.kind();
        let failure = Refusal::Start(error).record(crew.load(), Instant::now());
        assert_eq!(
            failure,
            Error::Worker(TlsWorkerFailure::Start {
                kind,
                code: Some(11),
            })
        );
        assert_eq!(crew.stats().start_failures, 1);
    }

    #[test]
    fn an_unavailable_verifier_and_its_limit_have_distinct_messages() {
        let unavailable = VerifierUnavailable::new(VerifierLimit::AtOnce);
        assert_ne!(
            unavailable.to_string(),
            unavailable.source().unwrap().to_string()
        );
    }

    #[test]
    fn a_descriptor_error_still_belongs_to_the_signer() {
        let kind = io::ErrorKind::TimedOut;
        let failure = block_on(in_slices(move || Err(kind.into()))).unwrap_err();
        assert!(matches!(failure, Error::SignerFailed(_)));
        let source = failure
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert_eq!(source.kind(), kind);
    }

    #[cfg(unix)]
    #[test]
    fn wait_ready_returns_once_the_descriptor_is_readable() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let (device, mut peer) = UnixStream::pair().unwrap();
        let readiness = Readiness::new(device.into());
        // Also if it is over before the next poll: that has to have been told.
        let wait = wait_ready(readiness, Duration::from_millis(50));
        let mut wait = pin!(straumr_test_wait::when_woken(wait));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        peer.write_all(b"x").unwrap();
        block_on(wait).unwrap();
    }

    /// One that has begun, however often it was not ready.
    #[test]
    fn a_wait_that_is_given_up_ends_with_its_slice() {
        watched(patience(), || {
            let (slice, slices) = mpsc::channel();
            let (go, gate) = mpsc::channel::<()>();
            let mut wait = Box::pin(in_slices(move || {
                slice.send(()).unwrap();
                gate.recv().unwrap();
                Ok(false)
            }));
            let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            for _ in 0..3 {
                slices.recv().unwrap();
                go.send(()).unwrap();
            }
            slices.recv().unwrap();
            drop(wait);
            go.send(()).unwrap();
            assert!(slices.recv().is_err());
        });
    }

    /// A cancelled wait lets go of its descriptor: the peer sees EOF once
    /// the slice ends, though the device never became ready.
    #[cfg(unix)]
    #[test]
    fn cancelled_wait_releases_the_descriptor() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (device, peer) = UnixStream::pair().unwrap();
        let mut peer = straumr_test_host::Peer::new(peer, patience());
        let readiness = Readiness::new(device.into());
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut wait = pin!(wait_ready(readiness, Duration::from_millis(10)));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
}
