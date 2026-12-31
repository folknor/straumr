//! Events that are not told yet. A logger can use what an event comes from, such as the
//! resolver that is about to have a result. Told in the middle of that, it would wait for
//! itself. So whoever has something that others wait for gathers the events of its work, and
//! tells them once it has let go.
use crate::Event;

#[cfg(all(feature = "observer", any(test, feature = "log")))]
pub(crate) use held::is_open;
#[cfg(feature = "observer")]
pub use held::{carry, gather};
#[cfg(feature = "observer")]
pub(crate) use held::{hold, hold_with};

/// Without dispatch there is nothing to gather.
#[cfg(not(feature = "observer"))]
pub fn gather<T>(work: impl FnOnce() -> T) -> (T, PendingEvents) {
    (work(), PendingEvents::default())
}

/// Without dispatch there is nothing to gather.
#[cfg(not(feature = "observer"))]
pub fn carry<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
    work
}

/// Deliver after all resources captured by the work have been released.
pub fn told_after<T>(work: impl FnOnce() -> T) -> T {
    let (result, events) = gather(work);
    events.deliver();
    result
}

/// Up to 256 reports and a count of excess reports.
/// Forward before publishing a result and deliver any remainder after releasing resources.
#[must_use]
#[derive(Default, Debug)]
pub struct PendingEvents(Vec<Event>);

impl std::ops::Deref for PendingEvents {
    type Target = [Event];
    fn deref(&self) -> &[Event] {
        &self.0
    }
}

impl<T: crate::Report + Eq, const N: usize> PartialEq<[T; N]> for PendingEvents {
    fn eq(&self, other: &[T; N]) -> bool {
        self.0 == other
    }
}

impl PendingEvents {
    /// Transfer the whole batch under one open-scope check.
    pub fn forward(self) -> Self {
        #[cfg(feature = "observer")]
        if held::visit(|events| {
            for event in &self.0 {
                events.push(event.clone());
            }
        }) {
            return Self::default();
        }
        self
    }

    /// Replay in order, including when nested inside another gathering scope.
    pub fn deliver(self) {
        straumr_base::panics::to_each(self.0, |event| crate::dispatch(&event));
    }
}

#[cfg(feature = "observer")]
mod held {
    use super::PendingEvents;
    use crate::{Event, locks::GatheredLock};
    use std::{cell::RefCell, mem::ManuallyDrop, sync::Arc};

    pub(super) struct Batch(crate::queue::Queue<Event>);
    impl Batch {
        pub(super) fn push(&mut self, event: Event) {
            if let Some(loss) = event.get::<crate::ReportsOmitted>()
                && loss.source == "gather"
            {
                self.0.omit(loss.count);
            } else {
                self.0.push(event);
            }
        }
        fn finish(self) -> PendingEvents {
            let (events, loss) = self.0.finish();
            let mut events = Vec::from(events);
            events.extend(loss.map(Event::new));
            PendingEvents(events)
        }
    }
    struct Scope {
        /// `None` once the work is over.
        events: GatheredLock<Option<Batch>>,
        /// The one that this began in. It gets what comes after the end of this.
        outer: Option<Arc<Self>>,
    }

    thread_local! {
        // A thread-local destructor can report an event whose observer looks up a proxy.
        // That lookup must still be able to gather. Give this slot no destructor of its
        // own. Within restores it even on unwind, leaving None at the end of the thread.
        static CURRENT: ManuallyDrop<RefCell<Option<Arc<Scope>>>> =
            const { ManuallyDrop::new(RefCell::new(None)) };
    }

    fn current() -> Option<Arc<Scope>> {
        let mut next = CURRENT.with(|scope| scope.borrow().clone());
        while let Some(scope) = next.as_ref() {
            if scope.events.lock().is_some() {
                break;
            }
            next = scope.outer.clone();
        }
        next
    }

    fn replace(scope: Option<Arc<Scope>>) -> Option<Arc<Scope>> {
        CURRENT.with(|slot| slot.replace(scope))
    }

    /// Has the thread in a scope, and back in that of before however the work ends.
    struct Within(Option<Arc<Scope>>);
    impl Within {
        fn enter(scope: Option<Arc<Scope>>) -> Self {
            Self(replace(scope))
        }
    }
    impl Drop for Within {
        fn drop(&mut self) {
            drop(replace(self.0.take()));
        }
    }

    /// Ends a scope also if the work panics. A thread that goes on would fill it for nobody.
    struct Open(Arc<Scope>);
    impl Open {
        fn close(&self) -> PendingEvents {
            self.0
                .events
                .lock()
                .take()
                .map(Batch::finish)
                .unwrap_or_default()
        }
    }
    impl Drop for Open {
        fn drop(&mut self) {
            drop(self.close());
        }
    }

    /// Runs `work` and gives the events that it told on this thread, and that came until then
    /// from whatever was handed on with [`carry`]. Nobody has heard of them: report them once
    /// nothing is held any more that a logger could wait for.
    ///
    /// What is dropped inside of `work` is let go before that, and has its events here too.
    /// If `work` panics, they are lost. To tell them while that goes on would run code of
    /// others that can panic as well, which ends the process.
    pub fn gather<T>(work: impl FnOnce() -> T) -> (T, PendingEvents) {
        let open = Open(Arc::new(Scope {
            events: GatheredLock::new(Some(Batch(crate::queue::Queue::new("gather", 256)))),
            outer: current(),
        }));
        let result = {
            let _within = Within::enter(Some(Arc::clone(&open.0)));
            work()
        };
        let events = open.close();
        (result, events)
    }

    /// For work that another thread does for this one, which may wait for it. Its events go
    /// where those of this thread go now.
    ///
    /// A reusable worker carries each job separately. A shared HTTP connection is a
    /// single task whose opener can wait for its first answer. All events of that
    /// connection (including concurrent requests) wait for the opener to finish
    /// gathering. Their own request and connection identities are unchanged.
    pub fn carry<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
        let scope = current();
        move || {
            let _within = Within::enter(scope);
            work()
        }
    }

    pub(crate) fn hold(event: &Event) -> bool {
        hold_with(|| event.clone())
    }

    pub(crate) fn hold_with(own: impl FnOnce() -> Event) -> bool {
        visit(|events| events.push(own()))
    }

    #[cfg(any(test, feature = "log"))]
    pub(crate) fn is_open() -> bool {
        visit(|_| {})
    }

    pub(super) fn visit(action: impl FnOnce(&mut Batch)) -> bool {
        let mut next = current();
        while let Some(scope) = next {
            if let Some(events) = scope.events.lock().as_mut() {
                action(events);
                return true;
            }
            next = scope.outer.clone();
        }
        false
    }
}

#[cfg(all(test, feature = "observer"))]
mod tests {
    use super::*;
    use crate::tests::Sample::{One, Three, Two};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::mpsc,
        thread,
    };

    /// The outer one stands for the observer, which is one for the whole process.
    fn outer(work: impl FnOnce()) -> PendingEvents {
        gather(work).1
    }

    #[test]
    fn a_thread_local_destructor_can_still_gather() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static GATHERED: AtomicBool = AtomicBool::new(false);
        struct Last;
        impl Drop for Last {
            fn drop(&mut self) {
                // A panic escaping a thread-local destructor would abort the test process.
                let result = catch_unwind(|| outer(|| crate::report!(One)));
                GATHERED.store(result.is_ok_and(|events| events == [One]), Ordering::SeqCst);
            }
        }
        thread_local! {
            static LAST: Last = const { Last };
        }
        thread::spawn(|| {
            // Where destructors run in reverse order, CURRENT used to go first.
            LAST.with(|_| {});
            assert!(!is_open());
        })
        .join()
        .unwrap();
        assert!(GATHERED.load(Ordering::SeqCst));
    }

    #[test]
    fn the_innermost_gathers_and_a_panic_ends_that() {
        let told = outer(|| {
            crate::report!(Two);
            let ((), inner) = gather(|| crate::report!(Three));
            assert_eq!(inner, [Three]);
            let broken = AssertUnwindSafe(|| {
                gather(|| {
                    crate::report!(Three);
                    panic!("the work")
                })
            });
            assert!(catch_unwind(broken).is_err());
            crate::report!(One);
        });
        assert_eq!(told, [Two, One]);
        assert!(!is_open() && !hold(&Event::new(Three)));
    }

    /// As long as the work lasts, and after that where the work itself would tell. A thread
    /// that got nothing to carry has nothing to do with it.
    #[test]
    fn what_is_carried_tells_where_it_comes_from() {
        let (go, wait) = mpsc::channel::<()>();
        let told = outer(|| {
            let (late, inner) = gather(|| {
                let first = thread::spawn(carry(|| crate::report!(Two)));
                first.join().unwrap();
                let alone = thread::spawn(|| assert!(!is_open()));
                alone.join().unwrap();
                thread::spawn(carry(move || {
                    wait.recv().unwrap();
                    crate::report!(Three);
                }))
            });
            assert_eq!(inner, [Two]);
            go.send(()).unwrap();
            late.join().unwrap();
        });
        assert_eq!(told, [Three]);
    }

    #[test]
    fn nested_overflow_preserves_the_prefix_and_counts_every_loss() {
        let events = outer(|| {
            for _ in 0..1000 {
                crate::report!(Two);
            }
            let inner = outer(|| {
                for _ in 0..1000 {
                    crate::report!(Two);
                }
                crate::report!(One);
            });
            assert!(inner.forward().is_empty());
        });
        assert_eq!(events.len(), 257);
        assert!(events[..256].iter().all(|event| *event == Two));
        assert_eq!(
            events[256],
            crate::ReportsOmitted {
                source: "gather",
                subject: None,
                count: 1745,
                level: crate::Level::Warn,
            }
        );
    }

    #[test]
    fn what_nobody_gathers_comes_back() {
        let told = outer(|| {
            assert!(
                PendingEvents(vec![Event::new(Two), Event::new(Three)])
                    .forward()
                    .is_empty()
            );
        });
        assert_eq!(told, [Two, Three]);
        assert_eq!(PendingEvents(vec![Event::new(One)]).forward(), [One]);
    }

    /// A thread that serves others is back where it was, also after a panic.
    #[test]
    fn a_thread_carries_no_longer_than_the_work_lasts() {
        let told = outer(|| {
            let ((plain, broken), _) =
                gather(|| (carry(|| crate::report!(Two)), carry(|| panic!("the work"))));
            let ((), other) = gather(|| {
                plain();
                assert!(catch_unwind(AssertUnwindSafe(broken)).is_err());
                crate::report!(One);
            });
            assert_eq!(other, [One]);
        });
        assert_eq!(told, [Two]);
    }
}
