//! What the tests of several modules need.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(any(feature = "pac", target_os = "macos"))]
use straumr_test_support::{Peer, Server};

pub(crate) fn monotonic_now() -> Instant {
    straumr_time::Clock::now(&straumr_time::SystemClock)
}

/// A server on a port of its own, for one connection after another.
#[cfg(any(feature = "pac", target_os = "macos"))]
pub(crate) fn serve(serve: impl FnMut(Peer) + Send + 'static) -> Server {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    Server::serial(listener, serve)
}

/// An hour passes behind this many readings, as when the thread is held up there. Nothing
/// sleeps to its end on it, so whoever would only wait hangs.
pub(crate) struct Late {
    start: Instant,
    readings: std::sync::Mutex<usize>,
    in_time: usize,
}
impl Late {
    pub(crate) fn after(in_time: usize) -> Arc<Self> {
        Arc::new(Self {
            start: monotonic_now(),
            readings: std::sync::Mutex::default(),
            in_time,
        })
    }
}
// own clock: it counts a reading and gives the time in one step, whatever thread asks.
impl straumr_time::Clock for Late {
    fn base(&self) -> straumr_time::TimeBase {
        static ID: std::sync::LazyLock<straumr_time::Timeline> =
            std::sync::LazyLock::new(straumr_time::Timeline::unique);
        straumr_time::TimeBase::Independent(*ID)
    }
    fn now(&self) -> Instant {
        let mut readings = self.readings.lock().unwrap();
        *readings += 1;
        let late = *readings > self.in_time;
        self.start + Duration::from_secs(if late { 3600 } else { 0 })
    }
    fn sleep_until(&self, _: Instant) -> straumr_time::Sleep {
        Box::pin(std::future::pending())
    }
}
