use std::{
    cell::RefCell,
    fmt,
    sync::{Arc, LazyLock},
    time::Instant,
};
use straumr_base::time::{Clock, UnixTime, WallClock};
use straumr_host::SystemClock;
use straumr_http_core::{DateCache, HttpDate};

/// Time sources shared by the connection and its handlers.
///
/// Any thread may ask, those of the server and those of yours that use one of its
/// connections, in the middle of whatever it does with it. So a clock must be
/// quick and must not panic, wait for anything, or use a connection or the body of
/// a request. It may call [`shutdown`](crate::blocking::ShutdownHandle::shutdown) or
/// [`abort`](crate::blocking::ShutdownHandle::abort), which wait for nobody.
/// Both ask for the time themselves, so it must not do that again from in there. They can also
/// call the wakers of the tasks that wait for [`Stopped`](crate::Stopped), so it must not hold
/// anything then that one of these may want.
///
/// They govern the budgets of a server: of connections, requests, replies, the queue and the
/// drain. What it does for the sake of the system it runs on goes by the time of that, such as
/// another try after it has run out of threads or descriptors, or the end of an idle thread.
#[derive(Clone)]
pub struct Clocks {
    /// Monotonic time for elapsed time and deadlines. `None`, the default, is the driver's
    /// own: that of the Tokio runtime a `web::runtime` driver is started in, and the system's
    /// everywhere else.
    ///
    /// The blocking servers require clocks that advance independently, and refuse that of a
    /// current-thread Tokio runtime. No clock can wake a
    /// thread that waits for a socket. On one that does not
    /// [keep the system's time](straumr_base::time::keeps_system_time) such a thread looks up now and then:
    /// one that reads every [`read_slice`](crate::TransportConfig::read_slice), and one that
    /// writes at least every tenth of a second. A [`Stream`](crate::blocking::Stream) of your
    /// own gets the full write budget unless it chooses sliced writes.
    pub monotonic: Option<straumr_base::Shared<dyn Clock>>,
    /// Wall time for the HTTP Date field. A server whose clock knows no time adds none, as
    /// RFC 9110 has it (section 6.6.1), and one of the application's goes out as it is. The certificates of TLS clients are judged by the
    /// clock of the TLS configuration, so give the same one to both.
    pub wall: straumr_base::Shared<dyn WallClock>,
}
impl Default for Clocks {
    fn default() -> Self {
        // Every request has one of these before its driver gives it its own.
        static WALL: LazyLock<straumr_base::Shared<dyn WallClock>> =
            LazyLock::new(|| Arc::new(SystemClock).into());
        Self {
            monotonic: None,
            wall: WALL.clone(),
        }
    }
}
impl fmt::Debug for Clocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clocks")
            .field("given", &self.monotonic.is_some())
            .finish_non_exhaustive()
    }
}

thread_local! {
    static DATE: RefCell<DateCache> = const { RefCell::new(DateCache::new()) };
}

impl Clocks {
    pub(crate) fn check_blocking(&self) -> Result<(), crate::InvalidSetting> {
        if straumr_host::BlockingClock::supports(self.clock().as_ref()) {
            Ok(())
        } else {
            Err(crate::InvalidSetting::BlockingClock)
        }
    }

    /// The monotonic clock, or the system's if there is none.
    #[must_use]
    pub fn clock(&self) -> &straumr_base::Shared<dyn Clock> {
        self.monotonic
            .as_ref()
            .unwrap_or_else(|| SystemClock::shared())
    }

    /// The monotonic time.
    #[must_use]
    pub fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.clock().as_ref())
    }

    /// The wall time, if it is known.
    #[must_use]
    pub fn time(&self) -> Option<UnixTime> {
        straumr_base::time::unix(self.wall.as_ref())
    }

    pub(crate) fn date(&self) -> Option<HttpDate> {
        let second = self.time()?.second();
        Some(DATE.with(|cache| *cache.borrow_mut().update(second)))
    }

    /// How long a wait for a socket may take before the clock is asked again, for one that
    /// does not end such a wait by itself.
    pub(crate) fn look(&self) -> straumr_base::time::Remaining {
        look(&**self.clock())
    }
}

/// See [`Clocks::look`].
pub(crate) fn look(clock: &dyn Clock) -> straumr_base::time::Remaining {
    if straumr_base::time::keeps_system_time(clock) {
        straumr_base::time::Remaining::Unlimited
    } else {
        straumr_base::time::Remaining::For(straumr_host::SAMPLE)
    }
}

#[cfg(test)]
pub(crate) fn system() -> straumr_base::Shared<dyn Clock> {
    Arc::new(SystemClock).into()
}

/// Host recovery and worker lifetime always advance independently of the
/// application's clock. Only internal tests can replace this sample.
#[derive(Clone, Copy, Default)]
pub(crate) struct HostTime {
    #[cfg(test)]
    pub sample: Option<fn() -> Instant>,
}
impl HostTime {
    pub fn host_time(self) -> Instant {
        #[cfg(test)]
        if let Some(sample) = self.sample {
            return sample();
        }
        // real-time: the system recovers even when request time stands still.
        Instant::now()
    }
}

/// A clock for each thread that runs a test. What the test has made for that moves it.
#[cfg(test)]
pub(crate) mod hand {
    use super::{Arc, Clock, Clocks, Instant};
    use std::time::Duration;
    use straumr_test_support::HandClock;

    thread_local! {
        static HAND: Arc<HandClock> = HandClock::new();
    }
    pub fn now() -> straumr_base::time::Reading {
        HAND.with(|hand| hand.time())
    }
    pub fn reset() {
        HAND.with(|hand| hand.set(Instant::now()));
    }
    pub fn set(now: straumr_base::time::Reading) {
        HAND.with(|hand| hand.set(now.on(hand.base()).unwrap()));
    }
    pub fn pass(by: Duration) {
        HAND.with(|hand| hand.advance(by));
    }
    pub fn source() -> Arc<HandClock> {
        HAND.with(Arc::clone)
    }
    pub fn clock() -> straumr_base::Shared<dyn Clock> {
        source().into()
    }
    pub fn clocks() -> Clocks {
        Clocks {
            monotonic: Some(clock()),
            ..Clocks::default()
        }
    }
}
