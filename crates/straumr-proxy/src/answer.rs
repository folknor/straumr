//! Waiting for work on another thread under the caller's clock.

/// Why a thread got no answer.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::monotonic_now;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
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
