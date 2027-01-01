use std::{fmt, future::Future, io, pin::pin, task::Context, time::Instant};
use straumr_base::time::{Clock, MAX_WAIT, Sleep, TimeBase, TimeSource};

/// The time of one Tokio runtime, paused or not, also for other threads.
///
/// Its timers need that runtime: they stand still while nobody runs a
/// current-thread one, and panic once it is gone. So this is no clock for
/// what blocks the runtime's thread or outlives it.
/// In particular, a blocking client, proxy resolver or PAC script needs a
/// clock that can wake it while the calling thread is blocked.
#[derive(Clone, Debug)]
pub struct TokioClock {
    runtime: tokio::runtime::Handle,
    /// Only the time of a current-thread runtime can be paused.
    base: TimeBase,
}

fn runtime_base(runtime: &tokio::runtime::Handle) -> TimeBase {
    use std::{
        collections::HashMap,
        sync::{Arc, LazyLock, Weak},
    };
    if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
        return TimeBase::System;
    }

    // Tokio can reuse an id after shutdown. Only the runtime owns the
    // strong reference, in a task with no timer or wakeups. Shutdown
    // cancels it even if the executor never polled it. Neither clocks nor
    // surviving readings can extend this registration.
    struct Registration {
        base: TimeBase,
        live: Weak<TimeSource<()>>,
    }
    impl Registration {
        // Upgrading the weak pointer here could keep an old registration
        // alive during a concurrent shutdown and reuse of the runtime id.
        fn current(&self) -> Option<TimeBase> {
            (self.live.strong_count() != 0).then_some(self.base)
        }
    }
    type Sources = HashMap<tokio::runtime::Id, Registration>;
    static SOURCES: LazyLock<crate::locks::SourcesLock<Sources>> = LazyLock::new(Default::default);
    let id = runtime.id();
    if let Some(source) = SOURCES.lock().get(&id).and_then(Registration::current) {
        return source;
    }
    // Spawn outside the lock. Tokio can run user hooks synchronously.
    let source = Arc::new(TimeSource::runtime(()));
    let weak = Arc::downgrade(&source);
    let base = source.base();
    let task = runtime.spawn(async move {
        std::future::pending::<()>().await;
        drop(source);
    });
    let mut sources = SOURCES.lock();
    if let Some(other) = sources.get(&id).and_then(Registration::current) {
        drop(sources);
        task.abort();
        return other;
    }
    sources.retain(|_, source| source.current().is_some());
    sources.insert(id, Registration { base, live: weak });
    base
}

impl TokioClock {
    /// # Panics
    ///
    /// Outside a live runtime with time enabled.
    #[must_use]
    #[track_caller]
    pub fn current() -> Self {
        Self::try_current().expect("Tokio clock requires a live timer driver")
    }

    /// Refuse absent runtimes and missing timers before starting work.
    pub fn try_current() -> Result<Self, TokioUnavailable> {
        let runtime = tokio::runtime::Handle::try_current();
        Self::try_new(runtime.map_err(TokioUnavailable::NoRuntime)?)
    }

    /// Probe the timer driver once. The caller must keep this runtime
    /// running for the lifetime of its timers. Shutdown can still race a sleep.
    pub fn try_new(runtime: tokio::runtime::Handle) -> Result<Self, TokioUnavailable> {
        {
            let _entered = runtime.enter();
            Self::register(|| {
                // A stopped driver can construct a sleep but fail at registration.
                // real-time: Probe the actual runtime timer driver.
                let mut timer = pin!(tokio::time::sleep(MAX_WAIT));
                let _probe = timer
                    .as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop()));
            })?;
        }
        Ok(Self {
            base: runtime_base(&runtime),
            runtime,
        })
    }

    /// Only for Tokio registrations whose API panics for a missing driver.
    /// Tokio exposes no fallible capability query. Panic hooks still run,
    /// so builds with aborting panics must supply a suitable runtime.
    ///
    /// The error is Tokio's alone. What the system says of the registration is in the result of
    /// `operation`, so whoever has one of those looks at both.
    #[doc(hidden)]
    pub fn register<T>(operation: impl FnOnce() -> T) -> Result<T, TokioUnavailable> {
        tokio::runtime::Handle::try_current().map_err(TokioUnavailable::NoRuntime)?;
        let mut result = None;
        straumr_base::panics::contain(|| result = Some(operation()));
        result.ok_or(TokioUnavailable::Panicked)
    }
}

/// What Tokio lacks here for a clock or a socket.
#[derive(Debug)]
#[non_exhaustive]
pub enum TokioUnavailable {
    /// Nobody has entered a runtime on this thread, or the thread is at its end.
    NoRuntime(tokio::runtime::TryCurrentError),
    /// Tokio panicked, as it does where the runtime was made without the driver that this takes,
    /// or is being shut down. Which of them it was only the panic hook has heard.
    Panicked,
}

impl fmt::Display for TokioUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRuntime(_) => "this thread is in no Tokio runtime",
            Self::Panicked => "the Tokio runtime has no driver for this, or is shutting down",
        })
    }
}

impl std::error::Error for TokioUnavailable
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoRuntime(error) => Some(error),
            Self::Panicked => None,
        }
    }
}
impl straumr_base::QuotesNobody for TokioUnavailable {}

impl From<TokioUnavailable> for io::Error {
    fn from(error: TokioUnavailable) -> Self {
        Self::other(error)
    }
}

impl From<tokio::runtime::Handle> for TokioClock {
    fn from(runtime: tokio::runtime::Handle) -> Self {
        Self::try_new(runtime).expect("Tokio clock requires a live timer driver")
    }
}

#[cfg(all(test, panic = "unwind"))]
#[test]
fn tokio_clock_refuses_missing_disabled_and_stopped_timers() {
    assert!(matches!(
        TokioClock::try_current(),
        Err(TokioUnavailable::NoRuntime(_))
    ));
    let bare = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let refused = TokioClock::try_new(bare.handle().clone());
    assert!(matches!(refused, Err(TokioUnavailable::Panicked)));
    let live = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let handle = live.handle().clone();
    TokioClock::try_new(handle.clone()).unwrap();
    drop(live);
    assert!(matches!(
        TokioClock::try_new(handle),
        Err(TokioUnavailable::Panicked)
    ));
}

// Tokio finds the time and the timer driver through the thread, so both are
// asked for with the runtime entered.
impl Clock for TokioClock {
    fn now(&self) -> Instant {
        if self.base == TimeBase::System {
            // real-time: this is the clock. It saves entering the runtime at every reading.
            return Instant::now();
        }
        let _entered = self.runtime.enter();
        // real-time: Tokio's, which can be paused. This is the clock.
        tokio::time::Instant::now().into_std()
    }

    fn base(&self) -> TimeBase {
        self.base
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let _entered = self.runtime.enter();
        // real-time: Tokio's, as above.
        Box::pin(tokio::time::sleep_until(at.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::{sync::Arc, time::Duration};
    use straumr_base::time::{Cutoff, Deadline, keeps_system_time, now};
    const HOUR: Duration = Duration::from_secs(3600);
    #[test]
    fn runtime_identity_survives_all_readers_and_ends_at_shutdown() {
        let sample = || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            let readings = std::thread::scope(|scope| {
                let readers = [(); 4]
                    .map(|()| scope.spawn(|| now(&TokioClock::from(runtime.handle().clone()))));
                readers.map(|reader| reader.join().unwrap())
            });
            let first = readings[0];
            assert_eq!(readings, [first; 4]);
            runtime.block_on(async {
                tokio::time::advance(HOUR).await;
                let clock = TokioClock::current();
                assert_eq!(now(&clock) - first, Some(HOUR));
                let end = Deadline::At(first + HOUR);
                assert!(Cutoff::from_engine(Arc::new(clock), end).expired());
            });
            first
        };
        assert_eq!(sample().partial_cmp(&sample()), None);
    }

    #[test]
    fn a_runtimes_clock_is_the_same_from_every_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let clock = Arc::new(TokioClock::current());
            let begun = clock.now();
            let end = Cutoff::after(Arc::<TokioClock>::clone(&clock), HOUR);
            tokio::time::advance(HOUR / 2).await;
            let elsewhere = std::thread::spawn(move || {
                let mut wait = Box::pin(async move { end.wait().await });
                assert!(block_on(poll_once(&mut wait)).is_none());
                (clock.now(), wait)
            });
            let (now, wait) = elsewhere.join().unwrap();
            assert_eq!(now, begun + HOUR / 2);
            // Paused time goes on to the next timer when all are idle.
            wait.await;
            assert_eq!(tokio::time::Instant::now().into_std(), begun + HOUR);
        });
    }

    /// It says so of itself only where Tokio lets nobody pause it, and keeps its own time also
    /// in a runtime that is paused.
    #[test]
    fn a_runtime_with_many_threads_keeps_the_time_of_the_system() {
        let many = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap();
        let many = TokioClock::from(many.handle().clone());
        assert!(keeps_system_time(&many));
        let one = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        one.block_on(async {
            assert!(!keeps_system_time(&TokioClock::current()));
            assert!(crate::BlockingClock::new(Arc::new(TokioClock::current())).is_none());
            tokio::time::advance(HOUR).await;
            let before = Instant::now();
            let now = many.now();
            assert!(before <= now && now <= Instant::now());
        });
    }

    /// The timer neither panics nor fires on the largest finite timeout.
    #[test]
    fn a_runtimes_clock_takes_a_huge_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let huge = Duration::MAX - Duration::from_nanos(1);
            let end = Cutoff::after(Arc::new(TokioClock::current()), huge);
            assert!(poll_once(end.wait()).await.is_none());
        });
    }
}
