use crate::Admission;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct AcceptBackoff {
    retry: Option<(Instant, Duration)>,
}

impl AcceptBackoff {
    pub(crate) fn remaining(self, now: Instant) -> Option<Duration> {
        let (start, delay) = self.retry?;
        delay
            .checked_sub(now.saturating_duration_since(start))
            .filter(|left| !left.is_zero())
    }

    /// Return whether this is the first failure since a successful accept.
    pub(crate) fn fail(&mut self, now: Instant, delay: Duration) -> bool {
        self.retry.replace((now, delay)).is_none()
    }
}

pub(crate) struct AdmissionQueue<T> {
    waiting: VecDeque<(Instant, T)>,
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
        self.waiting.push_back((now, peer));
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Remaining time until the oldest waiter expires, including an elapsed deadline.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        self.waiting.front().map(|(start, _)| {
            self.timeout
                .saturating_sub(now.saturating_duration_since(*start))
        })
    }

    pub(crate) fn expire(&mut self, now: Instant) -> impl Iterator<Item = T> + '_ {
        std::iter::from_fn(move || {
            if self.next_deadline(now) == Some(Duration::ZERO) {
                return self.waiting.pop_front().map(|(_, peer)| peer);
            }
            None
        })
    }

    /// Call after expiring waiters at the same clock sample.
    pub(crate) fn admit(&mut self, slots_free: usize) -> Option<T> {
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
            assert_eq!(queue.admit(0), None);
            assert_eq!(queue.next_deadline(now + step), Some(step));
            assert_eq!(queue.expire(now + step * 2).collect::<Vec<_>>(), [1]);
            assert_eq!(queue.admit(1), Some(2));
        }
        let mut queue = AdmissionQueue::new(Admission::default(), Some(Duration::ZERO));
        assert_eq!(queue.push(now, 1), Err(1));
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
