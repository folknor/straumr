//! Bandwidth-delay estimate for the adaptive receive window. Adapted from
//! rama-http-core's `proto/h2/ping.rs`, itself hyper's, both under MIT. See
//! NOTICE.
//!
//! 1. On a `DATA` frame, when no sample is out and the delay since the last
//!    one has passed, send a `PING` and note the time.
//! 2. Count the bytes received while it is out.
//! 3. On its acknowledgment, fold the round trip into a running average and
//!    take bytes / round trip as the bandwidth. A peak sample reaching 2/3 of
//!    the current window sets it to twice the sample size, up to
//!    [`WIDEST_WINDOW`].
//!
//! Every acknowledgment schedules the next sample, whether or not it grew
//! the window, so growth never stops after the first one (rama #1362).
use crate::tuning::{FIRST_SAMPLE_DELAY, LONGEST_SAMPLE_DELAY, WIDEST_WINDOW};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct Bdp {
    /// The window the estimate stands at, in bytes.
    window: u32,
    max_bandwidth: f64,
    /// Seconds, a moving average.
    rtt: f64,
    /// Between samples: halves while the estimate grows, and quadruples
    /// (to [`LONGEST_SAMPLE_DELAY`]) once it holds still.
    delay: Duration,
    stable: u32,
    /// Bytes counted in the sample that is out.
    bytes: usize,
    sent_at: Option<Instant>,
    next_at: Option<Instant>,
}

impl Bdp {
    pub(super) const fn new(window: u32) -> Self {
        Self {
            window,
            max_bandwidth: 0.0,
            rtt: 0.0,
            delay: FIRST_SAMPLE_DELAY,
            stable: 0,
            bytes: 0,
            sent_at: None,
            next_at: None,
        }
    }

    /// `len` body bytes arrived at `now`. True when a `PING` should go out
    /// to start a sample.
    pub(super) fn data(&mut self, len: usize, now: Instant) -> bool {
        if len == 0 || self.next_at.is_some_and(|at| now < at) {
            return false;
        }
        self.next_at = None;
        self.bytes = self.bytes.saturating_add(len);
        if self.sent_at.is_some() {
            return false;
        }
        self.sent_at = Some(now);
        true
    }

    /// Whether a sample's `PING` is out.
    pub(super) const fn sampling(&self) -> bool {
        self.sent_at.is_some()
    }

    /// The sample's `PING` was acknowledged, and nobody said when. There is
    /// nothing to learn from it, and the next `DATA` can begin another.
    pub(super) fn abandon(&mut self) {
        self.sent_at = None;
        self.bytes = 0;
    }

    /// The sample's `PING` was acknowledged at `now`. A larger window to
    /// move to, if the sample earned one.
    pub(super) fn pong(&mut self, now: Instant) -> Option<u32> {
        let sent = self.sent_at.take()?;
        let bytes = std::mem::take(&mut self.bytes);
        let grown = self.calculate(bytes, now.saturating_duration_since(sent));
        self.next_at = now.checked_add(self.delay);
        grown
    }

    fn calculate(&mut self, bytes: usize, rtt: Duration) -> Option<u32> {
        // A coarse driver clock can put both ends of a sample on the
        // same tick. An infinite peak would bar all later timed samples.
        if self.window >= WIDEST_WINDOW || rtt.is_zero() {
            self.stabilize();
            return None;
        }
        let rtt = rtt.as_secs_f64();
        // The first sample is the average.
        self.rtt = if self.rtt <= 0.0 {
            rtt
        } else {
            (rtt - self.rtt).mul_add(0.125, self.rtt)
        };
        let bandwidth = bytes as f64 / (self.rtt * 1.5);
        if bandwidth < self.max_bandwidth {
            self.stabilize();
            return None;
        }
        self.max_bandwidth = bandwidth;
        if bytes >= (self.window as usize * 2).div_ceil(3) {
            self.window = u32::try_from(bytes.saturating_mul(2))
                .unwrap_or(WIDEST_WINDOW)
                .min(WIDEST_WINDOW);
            self.stable = 0;
            self.delay /= 2;
            Some(self.window)
        } else {
            self.stabilize();
            None
        }
    }

    fn stabilize(&mut self) {
        if self.delay < LONGEST_SAMPLE_DELAY {
            self.stable += 1;
            if self.stable >= 2 {
                self.delay = (self.delay * 4).min(LONGEST_SAMPLE_DELAY);
                self.stable = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_sampling_after_a_pong_without_growth() {
        // rama's regression: the second sample must still count, and only
        // its own bytes.
        let t0 = Instant::now();
        let rtt = Duration::from_millis(20);
        let mut b = Bdp::new(65_535);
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
        let mut now = Instant::now();
        let mut b = Bdp::new(65_535);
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
        let t0 = Instant::now();
        let mut b = Bdp::new(65_535);
        assert!(b.data(10, t0));
        assert!(!b.data(10, t0), "a second ping while one is out");
        assert!(b.sampling());
        let _ = b.pong(t0 + Duration::from_millis(10));
        assert!(!b.sampling());
        assert!(
            !b.data(10, t0 + Duration::from_millis(20)),
            "inside the delay"
        );
        assert!(b.data(10, t0 + Duration::from_secs(1)));
    }

    #[test]
    fn a_same_tick_sample_does_not_pin_the_peak() {
        let now = Instant::now();
        let mut b = Bdp::new(65_536);
        assert!(b.data(100, now));
        assert_eq!(b.pong(now), None);
        let later = now + Duration::from_secs(1);
        assert!(b.data(50_000, later));
        assert_eq!(b.pong(later + Duration::from_millis(1)), Some(100_000));
    }

    #[test]
    fn sampling_observes_the_threshold_and_delay_cap() {
        let mut b = Bdp::new(65_536);
        assert!(!b.data(0, Instant::now()));
        for _ in 0..10 {
            assert_eq!(b.calculate(43_690, Duration::from_millis(1)), None);
        }
        assert_eq!(b.delay, Duration::from_secs(10));
        assert_eq!(b.calculate(43_691, Duration::from_millis(1)), Some(87_382));
    }

    #[test]
    fn a_slow_sample_does_not_grow_it() {
        let t0 = Instant::now();
        let mut b = Bdp::new(1 << 20);
        assert!(b.data(1000, t0));
        assert_eq!(b.pong(t0 + Duration::from_millis(50)), None);
        // An unsolicited acknowledgment is no sample.
        assert_eq!(b.pong(t0 + Duration::from_secs(1)), None);
    }
}
