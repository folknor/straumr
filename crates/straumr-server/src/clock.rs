use std::{
    cell::RefCell,
    time::{Instant, SystemTime},
};
use straumr_http_core::{DateCache, HttpDate};

/// Time sources shared by the connection and its handlers.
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
