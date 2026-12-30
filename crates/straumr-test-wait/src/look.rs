//! Looking again and again for what nothing tells of.

use crate::patience;
use std::{
    thread,
    time::{Duration, Instant},
};

/// Between two looks.
pub const PAUSE: Duration = Duration::from_millis(1);

/// Only the host clock is used in this crate, which has no workspace dependencies.
/// Keep the start and span separately so even the largest span is finite.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum LookDeadline {
    After(Instant, Duration),
    Off,
}

pub fn until(limit: Duration) -> LookDeadline {
    LookDeadline::After(Instant::now(), limit)
}

impl LookDeadline {
    pub fn expired(self) -> bool {
        matches!(self,Self::After(start,limit) if start.elapsed() >= limit)
    }
}

/// The pause before another look, or None if the time is up.
fn pause(end: LookDeadline) -> Option<Duration> {
    let LookDeadline::After(start, limit) = end else {
        return Some(PAUSE);
    };
    let left = limit.saturating_sub(start.elapsed());
    (!left.is_zero()).then(|| left.min(PAUSE))
}

/// Look until something is found. None if the time ends before that, and never without an `end`.
/// The last look comes after the end, so what was there in time is found however late this thread
/// gets its turn. Each look has to return: this asks for the time only between two of them.
pub fn look_until<T>(end: LookDeadline, mut look: impl FnMut() -> Option<T>) -> Option<T> {
    loop {
        let pause = pause(end);
        if let Some(found) = look() {
            return Some(found);
        }
        // real-time: the pause between two looks.
        thread::sleep(pause?);
    }
}

/// Look for as long as [`patience`] until the condition holds.
#[track_caller]
pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let limit = patience();
    let held = look_until(until(limit), || condition().then_some(()));
    assert!(held.is_some(), "waited {limit:?} for {what}");
}

/// [`eventually`] on a runtime, whose other tasks go on meanwhile. The condition may poll
/// something once before it looks. It has to return each time, since the guard is asked only between
/// two looks. Not for a runtime whose time is paused, which this would move.
#[cfg(feature = "tokio")]
pub async fn eventually_async(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let limit = patience();
    let end = until(limit);
    loop {
        let pause = pause(end);
        if condition().await {
            return;
        }
        let Some(pause) = pause else {
            panic!("waited {limit:?} for {what}")
        };
        // real-time: the pause between two looks. The condition is what is waited for.
        tokio::time::sleep(pause).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_a_look_after_the_end() {
        let past = until(Duration::ZERO);
        assert_eq!(look_until(past, || Some(1)), Some(1));
        assert_eq!(look_until(past, || None::<()>), None);
        // What comes during the last pause is found.
        let end = until(Duration::from_millis(20));
        let found = look_until(end, || end.expired().then_some(()));
        assert_eq!(found, Some(()));
    }

    #[test]
    fn without_an_end_it_goes_on() {
        assert_ne!(until(Duration::MAX), LookDeadline::Off);
        let mut looks = 0;
        let found = look_until(LookDeadline::Off, || {
            looks += 1;
            (looks == 5).then_some(looks)
        });
        assert_eq!(found, Some(5));
    }
}
