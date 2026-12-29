//! Work that goes on only when it was woken.

use std::{
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};
#[cfg(feature = "tokio")]
use {std::time::Duration, tokio::time::Timeout};

/// Polls the work once, and after that only when its own waker was called. Whatever else polls
/// this, such as a time limit around it as it ends or another branch of a `join!`, does not reach
/// the work. So a wake that is lost shows, as it does for a task of its own, and the work may
/// borrow.
///
/// It does not tell the parts of the work apart: each that is to be woken by itself needs one.
pub fn when_woken<F: Future>(work: F) -> WhenWoken<F> {
    WhenWoken {
        work: Box::pin(work),
        word: Arc::new(Word {
            come: AtomicBool::new(true),
            task: Mutex::new(None),
        }),
    }
}

/// Gives the work so much time of its runtime, as the guard against a hang where that runs. It is Tokio's `timeout`
/// with the work polled [`when_woken`]: Tokio's own polls it once more as the time runs out, and
/// what had become ready without a wake would pass, only late. For time that stands still there
/// is [`paused::within`](crate::paused::within).
#[cfg(feature = "tokio")]
#[track_caller]
pub fn woken_within<F: Future>(limit: Duration, work: F) -> Timeout<WhenWoken<F>> {
    // real-time: it is a guard against hanging, and the caller says how long.
    tokio::time::timeout(limit, when_woken(work))
}

/// Tokio's `join!` with each branch polled [`when_woken`]. In Tokio's own a wake of one branch polls
/// all of them, so that one end of a connection can hide that nobody wakes the other. It is no
/// guard against a hang. Work that was polled before has to be `when_woken` from its first
/// poll on, or the first one in here finds what it was not woken for.
#[cfg(feature = "tokio")]
#[macro_export]
macro_rules! join_woken {
    ($($work:expr),+ $(,)?) => {
        $crate::__join!($($crate::when_woken($work)),+)
    };
}

pub struct WhenWoken<F> {
    work: Pin<Box<F>>,
    word: Arc<Word>,
}

struct Word {
    come: AtomicBool,
    /// Whoever polls the work. None once nobody does, though the work's waker may still be kept.
    task: Mutex<Option<Waker>>,
}

impl Word {
    /// The one before is given back, to be dropped without the lock.
    fn tell(&self, task: Option<Waker>) -> Option<Waker> {
        let mut told = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *told, task)
    }
}

impl Wake for Word {
    fn wake(self: Arc<Self>) {
        self.come.store(true, Ordering::SeqCst);
        if let Some(task) = self.tell(None) {
            task.wake();
        }
    }
}

impl<F: Future> Future for WhenWoken<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // First, so that a wake from now on reaches this task.
        drop(self.word.tell(Some(cx.waker().clone())));
        // Before the poll, so that a wake during it counts.
        if !self.word.come.swap(false, Ordering::SeqCst) {
            return Poll::Pending;
        }
        let waker = Waker::from(Arc::clone(&self.word));
        self.work.as_mut().poll(&mut Context::from_waker(&waker))
    }
}

impl<F> Drop for WhenWoken<F> {
    fn drop(&mut self) {
        drop(self.word.tell(None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, poll_fn},
        sync::{atomic::AtomicUsize, mpsc},
        thread,
    };

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn task() -> (Arc<Count>, Waker) {
        let count = Arc::<Count>::default();
        (Arc::clone(&count), Waker::from(count))
    }
    fn poll<F: Future>(work: &mut WhenWoken<F>, waker: &Waker) -> Poll<F::Output> {
        Pin::new(work).poll(&mut Context::from_waker(waker))
    }

    #[test]
    fn work_that_nobody_has_woken_is_not_polled_again() {
        let mut polls = 0;
        let mut work = when_woken(poll_fn(|_| {
            polls += 1;
            if polls == 1 {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
        for _ in 0..3 {
            assert!(poll(&mut work, Waker::noop()).is_pending());
        }
        drop(work);
        assert_eq!(polls, 1);
    }

    /// It counts, and gives another poll and not one inside this one.
    #[test]
    fn a_wake_during_the_poll_is_for_the_next() {
        let mut polls = 0;
        let mut work = when_woken(poll_fn(|cx| {
            polls += 1;
            cx.waker().wake_by_ref();
            cx.waker().wake_by_ref();
            if polls < 3 {
                Poll::Pending
            } else {
                Poll::Ready(polls)
            }
        }));
        let (count, waker) = task();
        assert!(poll(&mut work, &waker).is_pending());
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(poll(&mut work, &waker).is_pending());
        assert_eq!(poll(&mut work, &waker), Poll::Ready(3));
    }

    #[test]
    fn a_wake_goes_to_whoever_polled_last() {
        let mut kept = None;
        let mut work = when_woken(poll_fn(|cx| {
            kept = Some(cx.waker().clone());
            Poll::<()>::Pending
        }));
        let ((first, one), (second, two)) = (task(), task());
        assert!(poll(&mut work, &one).is_pending());
        // It does not reach the work, and is the one to be woken all the same.
        assert!(poll(&mut work, &two).is_pending());
        drop(one);
        assert_eq!(Arc::strong_count(&first), 1);
        // The work ends before its waker does.
        let (last, late) = task();
        let word = Waker::from(Arc::clone(&work.word));
        word.wake_by_ref();
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert!(poll(&mut work, &late).is_pending());
        drop(work);
        kept.unwrap().wake();
        assert_eq!(first.0.load(Ordering::SeqCst), 0);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert_eq!(last.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_waker_that_is_kept_does_not_keep_the_task() {
        let (count, waker) = task();
        let mut work = when_woken(pending::<()>());
        assert!(poll(&mut work, &waker).is_pending());
        drop(waker);
        let kept = Waker::from(Arc::clone(&work.word));
        assert_eq!(Arc::strong_count(&count), 2);
        drop(work);
        assert_eq!(Arc::strong_count(&count), 1);
        kept.wake();
    }

    /// Whoever is polled `turns` times is ready then, and says so to nobody.
    #[cfg(feature = "tokio")]
    fn mute(turns: usize) -> impl Future<Output = ()> {
        let mut polls = 0;
        poll_fn(move |_| {
            polls += 1;
            if polls > turns {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_guard_in_real_time_does_not_stand_in_for_a_wake() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            const MOMENT: Duration = Duration::from_millis(5);
            // real-time: this limit is what is under test, and it ends.
            assert!(tokio::time::timeout(MOMENT, mute(1)).await.is_ok());
            // real-time: as above.
            assert!(woken_within(MOMENT, mute(1)).await.is_err());
            let guarded = woken_within(crate::patience(), tokio::task::yield_now());
            assert!(guarded.await.is_ok());
        });
    }

    /// The neighbour is woken again and again, and polls nobody but itself.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_branch_does_not_poll_its_neighbour() {
        crate::paused::run(|| async {
            let busy = || async {
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
            };
            let isolated = async { join_woken!(mute(2), busy()) };
            let late = crate::paused::within(Duration::from_secs(1), isolated).await;
            assert!(late.is_err());
            assert_eq!(join_woken!(async { 1 }, async { 2 }), (1, 2));
        });
    }

    /// The wake can come at any moment of the poll or after it.
    #[test]
    fn a_wake_from_another_thread_is_not_lost() {
        struct Unpark(thread::Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        crate::watched(crate::patience(), || {
            let waker = Waker::from(Arc::new(Unpark(thread::current())));
            let (ask, asked) = mpsc::channel::<(Arc<AtomicBool>, Waker)>();
            let other = thread::spawn(move || {
                for (done, waker) in asked {
                    done.store(true, Ordering::SeqCst);
                    waker.wake();
                }
            });
            for _ in 0..1000 {
                let done = Arc::new(AtomicBool::new(false));
                let mut begun = false;
                let mut work = when_woken(poll_fn(|cx| {
                    if !begun {
                        begun = true;
                        ask.send((Arc::clone(&done), cx.waker().clone())).unwrap();
                    } else if done.load(Ordering::SeqCst) {
                        return Poll::Ready(());
                    }
                    Poll::Pending
                }));
                while poll(&mut work, &waker).is_pending() {
                    thread::park();
                }
            }
            drop(ask);
            other.join().unwrap();
        });
    }
}
