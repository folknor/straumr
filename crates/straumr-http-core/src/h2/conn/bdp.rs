//! How far the adaptive receive window grows, from what arrives in a round trip. The
//! sampling is adapted from rama-http-core's `proto/h2/ping.rs`, itself hyper's, both
//! under MIT. See NOTICE.
//!
//! 1. On a `DATA` frame, when no sample is out and the delay since the last
//!    one has passed, send a `PING` and note the time.
//! 2. Count the bytes received while it is out.
//! 3. If they are more than half the window once it is acknowledged, the window
//!    becomes twice as large as they are, or half as large again as it was if that
//!    is more, up to the configured ceiling.
//!
//! A peer that the window holds up does not always fill all of it in a sample. Some
//! credit waits here for the next update (`credit_is_due`), and the peer can
//! answer a `PING` before it spends the credit that came just ahead. So anything over half
//! is enough, and a sample of little more still has to widen the window by a good step.
//! Even so a sample can miss, and nothing makes the next one hit.
//!
//! A sample can also hold more than the path carries in a round trip: what was here
//! before the `PING` left, and what stood ahead of the answer at the peer. The window then
//! ends wider than the path needs, and only the configured ceiling bounds it.
//!
//! No bandwidth is estimated, and no earlier sample speaks against growth. One that
//! was taken when the round trip was shorter would do so for as long as the connection
//! lives, although the window holds the peer up more than before. A window too
//! wide costs memory while the application does not read. One too small costs speed all
//! the time.
//!
//! Every acknowledgment schedules the next sample, whether or not it grew
//! the window, so sampling never stops after the first one (rama #1362).
use super::OutputEnd;
use crate::h2::tuning::{FIRST_SAMPLE_DELAY, LONGEST_SAMPLE_DELAY};
use std::time::Duration;
use straumr_base::time::Reading;

#[derive(Debug)]
pub(super) struct Bdp {
    ceiling: u32,
    /// Between samples: halves while the estimate grows, and quadruples
    /// (to [`LONGEST_SAMPLE_DELAY`]) once it holds still.
    delay: Duration,
    stable: u32,
    /// Bytes counted in the sample that is out.
    bytes: usize,
    sample: Option<(Reading, OutputEnd)>,
    next_at: Option<Reading>,
}

use crate::h2::tuning::STABLE_SAMPLES;
impl Bdp {
    pub(super) const fn new(ceiling: u32) -> Self {
        Self {
            ceiling,
            delay: FIRST_SAMPLE_DELAY,
            stable: 0,
            bytes: 0,
            sample: None,
            next_at: None,
        }
    }

    /// Start the timer and record the write boundary together.
    pub(super) fn data(&mut self, len: usize, now: Reading, send: impl FnOnce() -> OutputEnd) {
        if len == 0 || self.next_at.is_some_and(|at| now < at) {
            return;
        }
        self.next_at = None;
        self.bytes = self.bytes.saturating_add(len);
        if self.sample.is_none() {
            self.sample = Some((now, send()));
        }
    }
    pub(super) fn can_ack(&self, consumed: OutputEnd) -> bool {
        self.sample.is_some_and(|(_, at)| at <= consumed)
    }

    /// The sample's `PING` was acknowledged, and nobody said when. So
    /// nobody can say that the bytes came in a round trip, and the next `DATA` can
    /// begin another.
    pub(super) fn abandon(&mut self) {
        self.sample = None;
        self.bytes = 0;
    }

    /// The sample's `PING` was acknowledged at `now`. A larger window to
    /// move to, if the sample earned one.
    pub(super) fn pong(&mut self, now: Reading, window: u32) -> Option<u32> {
        let (sent, _) = self.sample.take()?;
        let bytes = std::mem::take(&mut self.bytes);
        // With both ends on one tick of the driver's clock there is no sign that the
        // bytes took a round trip and were not all here before.
        // A driver can change clocks between polls. As with an untimed
        // acknowledgement, discard the sample without adjusting the delay.
        let grown = if now.partial_cmp(&sent)?.is_gt() {
            self.grow(bytes, window)
        } else {
            None
        };
        if grown.is_some() {
            self.stable = 0;
            self.delay /= 2;
        } else {
            self.hold();
        }
        self.next_at = now.checked_add(self.delay);
        grown
    }

    fn grow(&self, bytes: usize, window: u32) -> Option<u32> {
        let twice = u32::try_from(bytes.saturating_mul(2)).unwrap_or(u32::MAX);
        if window >= self.ceiling || twice <= window {
            return None;
        }
        let step = window.saturating_add(window.div_ceil(2));
        Some(twice.max(step).min(self.ceiling))
    }

    fn hold(&mut self) {
        if self.delay < LONGEST_SAMPLE_DELAY {
            self.stable += 1;
            if self.stable >= STABLE_SAMPLES {
                self.delay = (self.delay * 4).min(LONGEST_SAMPLE_DELAY);
                self.stable = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2::tuning::WIDEST_WINDOW;
    struct Receiver {
        window: u32,
        estimator: Bdp,
    }
    impl Receiver {
        fn new(window: u32) -> Self {
            Self {
                window,
                estimator: Bdp::new(WIDEST_WINDOW),
            }
        }
        fn data(&mut self, n: usize, now: Reading) -> bool {
            let mut sent = false;
            self.estimator.data(n, now, || {
                sent = true;
                OutputEnd(17)
            });
            sent
        }
        fn pong(&mut self, now: Reading) -> Option<u32> {
            let w = self.estimator.pong(now, self.window)?;
            self.window = w;
            Some(w)
        }
    }

    #[test]
    fn a_clock_change_discards_the_sample_and_allows_a_new_one() {
        let mut b = Receiver::new(65_535);
        let other = straumr_test_support::HandClock::new().time();
        assert!(b.data(65_535, Reading::system()));
        assert_eq!(b.pong(other), None);
        assert!(!b.estimator.sample.is_some());
        assert!(b.data(48 * 1024, other));
        assert_eq!(b.pong(other + Duration::from_millis(1)), Some(96 * 1024));
    }

    #[test]
    fn keeps_sampling_after_a_pong_without_growth() {
        // rama's regression: the second sample must still count, and only
        // its own bytes.
        let t0 = Reading::system();
        let rtt = Duration::from_millis(20);
        let mut b = Receiver::new(65_535);
        assert!(b.data(16 * 1024, t0));
        assert_eq!(b.pong(t0 + rtt), None);
        let t1 = t0 + rtt + Duration::from_millis(200);
        assert!(b.data(48 * 1024, t1));
        assert_eq!(b.pong(t1 + rtt), Some(96 * 1024));
    }

    #[test]
    fn grows_over_many_samples_and_stops_at_the_limit() {
        // A link that delivers whatever the window allows each round trip.
        let rtt = Duration::from_millis(100);
        let mut now = Reading::system();
        let mut b = Receiver::new(65_535);
        let mut windows = vec![65_535u32];
        for _ in 0..40 {
            let window = *windows.last().unwrap_or(&65_535);
            now += Duration::from_secs(11);
            if b.data(1, now) {
                b.data(window as usize, now);
            }
            if let Some(w) = b.pong(now + rtt) {
                windows.push(w);
            }
        }
        assert!(windows.len() > 5, "{windows:?}");
        assert!(windows.windows(2).all(|w| w[0] < w[1]), "{windows:?}");
        assert_eq!(windows.last(), Some(&WIDEST_WINDOW));
    }

    #[test]
    fn one_sample_at_a_time_and_none_before_the_delay() {
        let t0 = Reading::system();
        let mut b = Receiver::new(65_535);
        assert!(b.data(10, t0));
        assert!(!b.data(10, t0), "a second ping while one is out");
        assert!(b.estimator.sample.is_some());
        let _ = b.pong(t0 + Duration::from_millis(10));
        assert!(!b.estimator.sample.is_some());
        assert!(
            !b.data(10, t0 + Duration::from_millis(20)),
            "inside the delay"
        );
        assert!(b.data(10, t0 + Duration::from_secs(1)));
    }

    /// Both ends of a sample on one tick of a coarse clock.
    #[test]
    fn a_sample_that_took_no_time_does_not_count() {
        let now = Reading::system();
        let mut b = Receiver::new(65_536);
        assert!(b.data(65_536, now));
        assert_eq!(b.pong(now), None);
        let later = now + Duration::from_secs(1);
        assert!(b.data(50_000, later));
        assert_eq!(b.pong(later + Duration::from_millis(1)), Some(100_000));
    }

    #[test]
    fn sampling_observes_the_threshold_and_delay_cap() {
        let mut now = Reading::system();
        let mut b = Receiver::new(65_536);
        assert!(!b.data(0, now));
        let mut sample = |bytes| {
            now += LONGEST_SAMPLE_DELAY;
            assert!(b.data(bytes, now));
            now += Duration::from_millis(1);
            (b.pong(now), b.estimator.delay)
        };
        for _ in 0..10 {
            assert_eq!(sample(32_768).0, None);
        }
        let halved = LONGEST_SAMPLE_DELAY / 2;
        assert_eq!(sample(32_768), (None, LONGEST_SAMPLE_DELAY));
        // Twice the sample is hardly more than there was, so it is half as much again.
        assert_eq!(sample(32_769), (Some(98_304), halved));
        assert_eq!(sample(90_000), (Some(180_000), halved / 2));
        assert_eq!(sample(usize::MAX), (Some(WIDEST_WINDOW), halved / 4));
        assert_eq!(sample(usize::MAX).0, None);
    }

    /// A window that is full in each round trip holds the peer up, however much came
    /// in less time before.
    #[test]
    fn a_longer_round_trip_does_not_end_the_growth() {
        let mut now = Reading::system();
        let mut b = Receiver::new(65_535);
        let mut window = 65_535;
        for trip in [10, 100, 100, 1000] {
            now += LONGEST_SAMPLE_DELAY;
            assert!(b.data(window as usize, now));
            now += Duration::from_millis(trip);
            window *= 2;
            assert_eq!(b.pong(now), Some(window), "{trip}");
        }
    }

    /// If each sample is what the path carries in a round trip and no more, the window ends
    /// at two to three times that, or stays if it was wide enough before.
    #[test]
    fn it_ends_near_what_the_path_carries() {
        for carries in [
            1,
            32_767,
            32_768,
            40_000,
            100_000,
            700_001,
            2 << 20,
            5 << 20,
        ] {
            let mut now = Reading::system();
            let mut b = Receiver::new(65_535);
            let mut window = 65_535u32;
            for _ in 0..40 {
                now += LONGEST_SAMPLE_DELAY;
                assert!(b.data(carries.min(window as usize), now));
                now += Duration::from_millis(50);
                window = b.pong(now).unwrap_or(window);
            }
            let window = window as usize;
            assert!(window >= 2 * carries, "{carries}: {window}");
            assert!(window <= (3 * carries).max(65_535), "{carries}: {window}");
        }
    }

    #[test]
    fn a_slow_sample_does_not_grow_it() {
        let t0 = Reading::system();
        let mut b = Receiver::new(1 << 20);
        assert!(b.data(1000, t0));
        assert_eq!(b.pong(t0 + Duration::from_millis(50)), None);
        // An unsolicited acknowledgment is no sample.
        assert_eq!(b.pong(t0 + Duration::from_secs(1)), None);
    }
}
