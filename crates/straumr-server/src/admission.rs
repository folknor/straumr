use crate::{
    Admission,
    time::{Deadline, MAX_WAIT},
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct AcceptBackoff {
    /// Kept once it is over, until the next successful accept.
    retry: Option<Deadline>,
}

impl AcceptBackoff {
    pub(crate) fn remaining(self, now: Instant) -> Option<Duration> {
        Some(self.retry?.left(now)).filter(|left| !left.is_zero())
    }

    /// Return whether this is the first failure since a successful accept.
    /// The delay is a pause and no timeout, so there is always another try.
    pub(crate) fn fail(&mut self, now: Instant, delay: Duration) -> bool {
        let until = Deadline::after(now, delay.min(MAX_WAIT));
        self.retry.replace(until).is_none()
    }
}

pub(crate) struct AdmissionQueue<T> {
    waiting: VecDeque<(Deadline, T)>,
    capacity: usize,
    timeout: Duration,
}

impl<T> AdmissionQueue<T> {
    /// Both budgets count from acceptance, so whichever is shorter ends the
    /// wait, and the oldest waiter is always the next to expire.
    pub(crate) fn new(config: Admission, connection_timeout: Option<Duration>) -> Self {
        let timeout = connection_timeout.map_or(config.admission_timeout, |total| {
            total.min(config.admission_timeout)
        });
        let capacity = if config.max_connections == 0 || timeout.is_zero() {
            0
        } else {
            config.max_pending
        };
        Self {
            waiting: VecDeque::new(),
            capacity,
            timeout,
        }
    }

    pub(crate) fn push(&mut self, now: Instant, peer: T) -> Result<(), T> {
        if self.waiting.len() >= self.capacity {
            return Err(peer);
        }
        self.waiting
            .push_back((Deadline::after(now, self.timeout), peer));
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Time until the oldest waiter expires, zero if it has, for a wait of a
    /// day at most. None if nobody waits or there is no limit.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        let end = self.waiting.front()?.0;
        end.instant().map(|_| end.left(now).min(MAX_WAIT))
    }

    /// Releasing a socket and reporting its rejection can take time. Check
    /// the next peer on a fresh clock sample before admitting it or arming
    /// its timer. The returned sample belongs to the new front.
    pub(crate) fn expire(
        &mut self,
        mut clock: impl FnMut() -> Instant,
        mut reject: impl FnMut(T),
    ) -> Instant {
        let mut now = clock();
        while self.waiting.front().is_some_and(|(end, _)| end.passed(now)) {
            let (_, peer) = self.waiting.pop_front().expect("checked the front");
            reject(peer);
            now = clock();
        }
        now
    }

    pub(crate) fn admit(
        &mut self,
        slots_free: usize,
        clock: impl FnMut() -> Instant,
        reject: impl FnMut(T),
    ) -> Option<T> {
        self.expire(clock, reject);
        if slots_free == 0 {
            return None;
        }
        self.waiting.pop_front().map(|(_, peer)| peer)
    }

    pub(crate) fn evict_wanted(&self, slots_free: usize) -> usize {
        self.waiting.len().saturating_sub(slots_free)
    }

    pub(crate) fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        self.waiting.drain(..).map(|(_, peer)| peer)
    }
}

/// Select idle connections oldest first, counting evictions already in flight.
/// Connection IDs break ties when the clock reports the same idle timestamp.
pub(crate) fn idle_victims(
    entries: impl Iterator<Item = (u64, Option<Instant>, bool)> + Clone,
    wanted: usize,
) -> Vec<u64> {
    let leaving = entries.clone().filter(|(_, _, evicted)| *evicted).count();
    let count = wanted.saturating_sub(leaving);
    if count == 0 {
        return Vec::new();
    }
    let mut idle: Vec<_> = entries
        .filter_map(|(id, since, evicted)| since.filter(|_| !evicted).map(|since| (since, id)))
        .collect();
    idle.sort_unstable();
    idle.into_iter().take(count).map(|(_, id)| id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_is_bounded_fifo_and_expires_at_deadline() {
        let now = Instant::now();
        let step = Duration::from_millis(10);
        // The shorter budget counts, whichever it is.
        for (admission, connection) in [(2, None), (2, Some(3)), (3, Some(2))] {
            let config = Admission {
                max_connections: 1,
                max_pending: 2,
                admission_timeout: step * admission,
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, connection.map(|n| step * n));
            assert_eq!(queue.push(now, 1), Ok(()));
            assert_eq!(queue.push(now + step, 2), Ok(()));
            assert_eq!(queue.push(now + step, 3), Err(3));
            assert_eq!(queue.evict_wanted(1), 1);
            assert_eq!(queue.admit(0, || now, |_| panic!()), None);
            assert_eq!(queue.next_deadline(now + step), Some(step));
            let mut rejected = Vec::new();
            let next = queue.admit(1, || now + step * 2, |peer| rejected.push(peer));
            assert_eq!(rejected, [1]);
            assert_eq!(next, Some(2));
        }
        let mut queue = AdmissionQueue::new(Admission::default(), Some(Duration::ZERO));
        assert_eq!(queue.push(now, 1), Err(1));
    }

    #[test]
    fn admission_never_uses_a_stale_deadline_check_after_rejection() {
        let step = Duration::from_millis(1);
        let mut queue = AdmissionQueue::new(
            Admission {
                admission_timeout: step * 3,
                ..Admission::default()
            },
            None,
        );
        let start = Instant::now();
        for i in 0..3 {
            queue.push(start + step * i, i).unwrap();
        }
        let now = std::cell::Cell::new(start + step * 3);
        let mut rejected = Vec::new();
        let next = queue.admit(
            1,
            || now.get(),
            |peer| {
                rejected.push(peer);
                now.set(start + step * 4);
            },
        );
        assert_eq!(rejected, [0, 1]);
        assert_eq!(next, Some(2));
    }

    #[test]
    fn a_wait_without_a_limit_is_not_timed_but_a_pause_ends() {
        let now = Instant::now();
        let almost = Duration::MAX - Duration::from_nanos(1);
        for (timeout, step) in [(Duration::MAX, None), (almost, Some(MAX_WAIT))] {
            let config = Admission {
                admission_timeout: timeout,
                ..Admission::default()
            };
            let mut queue = AdmissionQueue::new(config, Some(Duration::MAX));
            assert_eq!(queue.push(now, 1), Ok(()));
            assert_eq!(queue.next_deadline(now), step);
            queue.expire(|| now + MAX_WAIT * 9, |_| panic!("expired early"));
        }
        let mut backoff = AcceptBackoff::default();
        assert!(backoff.fail(now, Duration::MAX));
        assert_eq!(backoff.remaining(now), Some(MAX_WAIT));
        assert_eq!(backoff.remaining(now + MAX_WAIT), None);
        assert!(!backoff.fail(now + MAX_WAIT, Duration::ZERO));
    }

    #[test]
    fn eviction_counts_closing_connections_and_picks_oldest_idle() {
        let now = Instant::now();
        let later = now + Duration::from_millis(10);
        let entries = [
            (1, Some(later), false),
            (2, None, true),
            (3, None, false),
            (4, Some(now), false),
            (5, Some(now), false),
        ];
        assert!(idle_victims(entries.into_iter(), 1).is_empty());
        assert_eq!(idle_victims(entries.into_iter(), 3), [4, 5]);
    }
}
