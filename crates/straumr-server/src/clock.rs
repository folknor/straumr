use std::{
    cell::RefCell,
    time::{Instant, SystemTime},
};
use straumr_http_core::{DateCache, HttpDate};

/// Time sources shared by the connection and its handlers.
///
/// Any thread may ask, those of the server and those of yours that use one of its
/// connections, in the middle of whatever it does with it. So a clock must be
/// quick and must not panic, wait for anything, or use a connection or the body of
/// a request. It may call [`shutdown`](crate::blocking::ShutdownHandle::shutdown) or
/// [`abort`](crate::blocking::ShutdownHandle::abort), which wait for nobody.
/// Both ask for the time themselves, so it must not do that again from in there.
#[derive(Clone, Copy, Debug)]
pub struct Clocks {
    /// Monotonic time for elapsed time and deadlines.
    pub monotonic: fn() -> Instant,
    /// Wall time for the HTTP Date field.
    pub wall: fn() -> SystemTime,
}
impl Default for Clocks {
    fn default() -> Self {
        Self {
            monotonic: Instant::now,
            wall: SystemTime::now,
        }
    }
}

thread_local! {
    static DATE: RefCell<DateCache> = const { RefCell::new(DateCache::new()) };
}

impl Clocks {
    pub(crate) fn date(self) -> HttpDate {
        let seconds = (self.wall)()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        DATE.with(|cache| *cache.borrow_mut().update(seconds))
    }
}
