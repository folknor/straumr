use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

pub(crate) const SETTINGS_FAILURE_TTL: Duration = Duration::from_secs(30);
pub(crate) const SETTINGS_REFRESH: Duration = Duration::from_secs(60);
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const DOWN_TTL: Duration = Duration::from_secs(300);
pub(crate) const SOCKS_ADDRESSES: usize = 4;
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod helper {
    use std::time::Duration;

    pub(crate) const FIRST_POLL: Duration = Duration::from_millis(1);
    pub(crate) const MAX_POLL: Duration = Duration::from_millis(100);
    pub(crate) const OUTPUT: usize = 1 << 20;
    pub(crate) const READERS: usize = super::BLOCKING_READERS;
}

pub(crate) const LOGIN_SWEEP: usize = 64;
pub(crate) const LOGIN_CAPACITY: usize = 1024;
pub(crate) const LOGIN_BACKOFF: Duration = Duration::from_secs(64);
/// A proxy that is silent for this long is down, whoever's limit ended the wait. A lost SYN
/// is sent again after a second, so less than that would not tell a proxy that is gone from
/// one lost packet. It is well below what each of two or three proxies gets of a connect
/// timeout of 5 seconds. Shorter waits add up to it, see `BUDGETS`.
pub(crate) const FAIR_WAIT: Duration = Duration::from_millis(1500);
/// Upper bounds of the classes of requests for which waits below `FAIR_WAIT` add up, by the
/// time that a request has for each of its routes. Finer means that who has a little more
/// time is less often bound by what others found out with less. Coarser means that the
/// requests of one client, which differ by what came before the proxy, learn together.
pub(crate) const BUDGETS: [Duration; 9] = [
    Duration::from_millis(125),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(750),
    Duration::from_millis(1000),
    Duration::from_millis(1250),
    Duration::from_millis(1500),
    Duration::from_millis(2000),
    Duration::from_millis(3000),
];
/// Of proxies, and again of what is known of them for single targets.
pub(crate) const DOWN_CAPACITY: usize = 1024;
pub(crate) const LOOKUP_CAPACITY: usize = 16;
// Each independent reader pool can lose a full wave to abandoned reads
// and still serve new lookups. KDE and host files have separate pools.
const BLOCKING_READERS: usize = 64;
const _: () = assert!(BLOCKING_READERS > LOOKUP_CAPACITY);
/// Of the process lookup places, for one resolver. More than one because WinHTTP and CFNetwork
/// evaluate a script for several targets at once.
pub(crate) const LOOKUP_PLACES: usize = 4;
#[cfg(any(
    all(unix, not(target_os = "macos")),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod files {
    /// Each group of settings or host files gets its own permits. A reader can
    /// hold a thread after its caller gives up.
    pub(crate) const READERS: usize = super::BLOCKING_READERS;
    /// Shared by the settings files together, or applied to each host file.
    pub(crate) const BYTES: usize = 1 << 20;
}
#[cfg(target_os = "macos")]
pub(crate) const CF_RUN_LOOP_SLICE: Duration = Duration::from_millis(50);
/// Evaluations of a script by CFNetwork, one for each lookup under way. Each holds
/// a thread, also when it was given up. Well above `LOOKUP_CAPACITY`, since every
/// thread that calls the synchronous interface can have one too.
#[cfg(target_os = "macos")]
pub(crate) const CF_EVALUATIONS: usize = 256;
#[cfg(target_os = "macos")]
const _: () = assert!(CF_EVALUATIONS > LOOKUP_CAPACITY);
/// Reads of the settings of macOS. A resolver has one at a time.
#[cfg(target_os = "macos")]
pub(crate) const SETTINGS_READERS: usize = BLOCKING_READERS;
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);

#[cfg(feature = "pac")]
pub(crate) mod pac {
    pub(crate) const SCRIPT_BYTES: usize = 1 << 20;
    pub(crate) const SCRIPT_STACK: usize = 16 << 20;
    pub(crate) const LOOP_ITERATIONS: u64 = 20_000_000;
    pub(crate) const RECURSION: usize = 400;
    #[cfg(any(test, not(target_os = "macos")))]
    pub(crate) const CACHED_SCRIPTS: usize = 8;
    pub(crate) const CACHED_NAMES: usize = 256;
    pub(crate) const GLOB_STEPS: u64 = 50_000_000;
    pub(crate) const LOOKUPS_PER_CALL: u32 = 32;
    pub(crate) const DNS_WORKERS: usize = 16;
    pub(crate) const SCRIPT_WORKERS: usize = 64;
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub(crate) mod fetch {
        pub(crate) const READERS: usize = super::super::BLOCKING_READERS;
        pub(crate) const REDIRECTS: usize = 3;
    }
}

/// What holds within one script on the portable PAC engine, for a
/// [`PacScript`](crate::PacScript) as for those of a resolver. Any of them can be
/// `Duration::MAX`: that limit is then off, and what would have expired is kept.
#[cfg(feature = "pac")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacScriptTuning {
    /// For each name that the script looks up. After that the script goes on as if there
    /// were no such name, until the lookup is over.
    pub dns_timeout: Duration,
    /// How long the script is given the same answer for a name, also that it does not
    /// exist. That a name is not known is no answer.
    pub dns_ttl: Duration,
    /// How long a script that did not answer in time is not asked again.
    pub quarantine: Duration,
}

#[cfg(feature = "pac")]
impl Default for PacScriptTuning {
    fn default() -> Self {
        Self {
            dns_timeout: Duration::from_secs(2),
            dns_ttl: Duration::from_secs(30),
            quarantine: Duration::from_secs(30),
        }
    }
}

/// For the scripts that a resolver loads and keeps on the portable PAC engine. A
/// lifetime of `Duration::MAX` keeps what it is for. A script in quarantine without
/// an end is then not asked again while it is kept.
#[cfg(feature = "pac")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacTuning {
    pub script: PacScriptTuning,
    /// How long a script is kept.
    pub script_ttl: Duration,
    /// How long a failure to load one is kept.
    pub failure_ttl: Duration,
}

#[cfg(feature = "pac")]
impl Default for PacTuning {
    fn default() -> Self {
        Self {
            script: PacScriptTuning::default(),
            script_ttl: Duration::from_secs(300),
            failure_ttl: Duration::from_secs(30),
        }
    }
}

#[cfg(test)]
pub(crate) fn monotonic_now() -> Instant {
    straumr_http::Clock::now(&straumr_http::SystemClock)
}

#[allow(clippy::disallowed_methods, reason = "default NTLM wall-clock source")]
pub(crate) fn wall_now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// Why a thread got no answer.
#[cfg(any(unix, windows, feature = "pac"))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoAnswer {
    /// The time is up. Whoever was asked may still be at it.
    Expired,
    /// Whoever was asked is gone.
    Gone,
}

/// Blocks this thread for an answer from another. An answer that is there
/// counts, late or not. Only the clock of `end` says when the time is up, so
/// the channel does no waiting of its own.
#[cfg(any(unix, windows, feature = "pac"))]
pub(crate) fn answer<T>(
    end: &straumr_http::Cutoff,
    from: &async_channel::Receiver<T>,
) -> Result<T, NoAnswer> {
    use std::task::Poll;
    let mut receive = std::pin::pin!(from.recv());
    let mut alarm = end.alarm();
    futures_lite::future::block_on(std::future::poll_fn(|cx| {
        if let Poll::Ready(answer) = receive.as_mut().poll(cx) {
            return Poll::Ready(answer.map_err(|_| NoAnswer::Gone));
        }
        if end.expired() || alarm.poll(cx).is_ready() {
            return Poll::Ready(Err(NoAnswer::Expired));
        }
        Poll::Pending
    }))
}

#[cfg(all(test, any(unix, windows, feature = "pac")))]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use straumr_http::{Clock, Cutoff, Sleep, SystemClock};

    /// Real time neither ends a wait nor holds one up: the clock is moved
    /// after a while, and its timers with it.
    #[test]
    fn only_the_given_clock_ends_the_wait_for_an_answer() {
        struct Manual {
            now: Mutex<Instant>,
            wake: async_channel::Receiver<()>,
        }
        impl Clock for Manual {
            fn now(&self) -> Instant {
                *self.now.lock().unwrap()
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                let wake = self.wake.clone();
                Box::pin(async move {
                    wake.recv().await.unwrap();
                })
            }
        }
        for (budget, passes) in [
            (Duration::from_millis(1), Duration::from_millis(1)),
            (Duration::from_secs(3600), Duration::from_secs(3600)),
        ] {
            let (moved, wake) = async_channel::bounded(1);
            let clock = Arc::new(Manual {
                now: Mutex::new(monotonic_now()),
                wake,
            });
            let end = Cutoff::after(Arc::<Manual>::clone(&clock), budget);
            let (asked, reply) = async_channel::bounded::<()>(1);
            // Ends a wait that the clock did not, as a failure. Not joined.
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(10));
                let _missed = asked.try_send(());
            });
            let begun = monotonic_now();
            let real = Duration::from_millis(50);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(real);
                    *clock.now.lock().unwrap() += passes;
                    moved.try_send(()).unwrap();
                });
                assert_eq!(answer(&end, &reply), Err(NoAnswer::Expired));
                // Before the scope waits for the thread.
                assert!(begun.elapsed() >= real);
            });
        }
    }

    #[test]
    fn an_answer_counts_until_it_is_missed() {
        let none = Cutoff::after(Arc::new(SystemClock), Duration::ZERO);
        let (tx, rx) = async_channel::bounded(1);
        assert_eq!(answer(&none, &rx), Err(NoAnswer::Expired));
        tx.try_send(7).unwrap();
        assert_eq!(answer(&none, &rx), Ok(7));
        drop(tx);
        assert_eq!(answer(&none, &rx), Err(NoAnswer::Gone));
        for long in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
            let (tx, rx) = async_channel::bounded(1);
            let end = Cutoff::after(Arc::new(SystemClock), long);
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    tx.try_send(1).unwrap();
                });
                assert_eq!(answer(&end, &rx), Ok(1));
            });
        }
    }
}
