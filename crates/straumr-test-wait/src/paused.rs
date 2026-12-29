//! Tokio time that stands still. It goes on, to the next timer, only when no task of the runtime
//! can, and work of [`spawn_blocking`](tokio::task::spawn_blocking) holds it as well. Another
//! thread, a process or a real socket does not: for those the time would run out at once. So
//! everything in such a test is in memory.
//!
//! [`pass`] and [`within`] panic where the time runs. A plain sleep or timeout of Tokio in a
//! test is therefore a real one, and says why.

use crate::{WhenWoken, patience, watched, woken_within};
use std::time::Duration;
use tokio::time::{Instant, Sleep, Timeout};

/// Runs this on a runtime of its own whose time stands still. The guard against a hang is in real
/// time, outside of it.
#[track_caller]
pub fn run<F: Future<Output: Send + 'static>>(
    work: impl FnOnce() -> F + Send + 'static,
) -> F::Output {
    watched(patience(), move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async { work().await })
    })
}

/// Lets so much time pass, in which every timer of the runtime has its turn.
#[track_caller]
pub fn pass(time: Duration) -> Sleep {
    stands_still();
    // real-time: none of it.
    tokio::time::sleep(time)
}

/// Returns once no task of the runtime can go on by itself, so whoever was given bytes, or their
/// end, has had its turn with them. It shows no more than that: a task that nobody has woken waits
/// as well. A millisecond passes.
#[track_caller]
pub fn settle() -> Sleep {
    pass(Duration::from_millis(1))
}

/// Gives the work so much time. It is polled [`when_woken`](crate::when_woken), and not once more because the time is
/// up. So if it had to wait at first, this shows that something woke it. Work that was woken by then and is ready counts as in
/// time.
#[track_caller]
pub fn within<F: Future>(limit: Duration, work: F) -> Timeout<WhenWoken<F>> {
    stands_still();
    // real-time: none of it.
    woken_within(limit, work)
}

/// Tokio has no question for this. `advance` would answer it, and give the other tasks a turn.
/// But a clock that runs goes by the system's, whatever it was set ahead: it has moved once that
/// has. One that stands is moved by its own thread alone, as nobody here has a second one do it.
#[track_caller]
fn stands_still() {
    // Far more than the coarsest clock needs to go on.
    const READINGS: usize = 50_000_000;
    let before = Instant::now();
    let start = std::time::Instant::now();
    let moves = (0..READINGS).any(|_| std::time::Instant::now() > start);
    assert!(moves, "the clock of the system does not move");
    assert_eq!(Instant::now(), before, "the time of this runtime is real");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind},
        pin::pin,
        rc::Rc,
        task::{Context, Poll},
    };

    const HOUR: Duration = Duration::from_secs(3600);

    fn refused() -> [bool; 2] {
        [
            catch_unwind(|| drop(pass(HOUR))).is_err(),
            catch_unwind(AssertUnwindSafe(|| {
                drop(within(HOUR, std::future::pending::<()>()));
            }))
            .is_err(),
        ]
    }

    #[test]
    fn only_time_that_stands_still_will_do() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert_eq!(refused(), [true; 2]);
            tokio::time::pause();
            assert_eq!(refused(), [false; 2]);
            // Far ahead of the system's when it runs again.
            tokio::time::advance(HOUR).await;
            assert_eq!(refused(), [false; 2]);
            tokio::time::resume();
            assert_eq!(refused(), [true; 2]);
        });
    }

    #[test]
    fn asking_for_a_time_gives_nobody_a_turn() {
        run(|| async {
            let local = tokio::task::LocalSet::new();
            let begun = Rc::new(Cell::new(0));
            let count = || {
                let begun = Rc::clone(&begun);
                async move { begun.set(begun.get() + 1) }
            };
            local
                .run_until(async {
                    drop(tokio::task::spawn_local(count()));
                    let work = within(HOUR, count());
                    let time = pass(HOUR);
                    assert_eq!(begun.get(), 0);
                    work.await.unwrap();
                    assert_eq!(begun.get(), 1, "the work comes first");
                    time.await;
                    assert_eq!(begun.get(), 2);
                })
                .await;
        });
    }

    /// Tokio's own limit would find it ready at the end. Nor does a neighbour in the same task
    /// poll it.
    #[test]
    fn a_limit_does_not_stand_in_for_a_wake() {
        run(|| async {
            let ready = Cell::new(false);
            let work = std::future::poll_fn(|_| {
                if ready.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            let neighbour = async {
                ready.set(true);
                for _ in 0..3 {
                    pass(HOUR / 8).await;
                }
            };
            // shared wakes: the neighbour is to poll the limit.
            let (late, ()) = tokio::join!(within(HOUR, work), neighbour);
            assert!(late.is_err());
        });
    }

    /// Its wake comes with the end of the time.
    #[test]
    fn work_that_is_ready_at_the_end_is_in_time() {
        run(|| async {
            assert!(within(HOUR, pass(HOUR)).await.is_ok());
        });
    }

    /// Work that always goes on uses up the share of its task in every poll.
    #[test]
    fn the_time_is_up_though_the_task_has_had_its_share() {
        run(|| async {
            let work = std::future::poll_fn(|cx| {
                while pin!(tokio::task::coop::consume_budget())
                    .poll(cx)
                    .is_ready()
                {}
                Poll::<()>::Pending
            });
            let mut limited = pin!(within(HOUR, work));
            let once = |cx: &mut Context<'_>| Poll::Ready(limited.as_mut().poll(cx).is_pending());
            assert!(std::future::poll_fn(once).await);
            tokio::time::advance(HOUR * 2).await;
            assert!(limited.await.is_err());
        });
    }

    #[test]
    fn an_hour_passes_at_once() {
        let took = run(|| async {
            let start = Instant::now();
            assert!(within(HOUR, std::future::pending::<()>()).await.is_err());
            settle().await;
            start.elapsed()
        });
        assert!(
            took >= HOUR && took < HOUR + Duration::from_secs(1),
            "{took:?}"
        );
    }
}
