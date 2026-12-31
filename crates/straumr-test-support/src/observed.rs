//! What an observer of the diagnostics hears on one thread. The one of the process can be
//! installed once, and is called on the thread that an event is told on. So one is shared by all
//! tests of a binary here, and hands each event to whoever listens on that thread.
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Once;
use straumr_diagnostics::Event;

type Observer = Rc<dyn Fn(Event)>;

thread_local! {
    static CURRENT: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

/// Puts back the observer of before, however the work ends.
struct Scope(Option<Observer>);

impl Scope {
    fn enter(observer: Observer) -> Self {
        Self(CURRENT.replace(Some(observer)))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        // What it holds can tell events as it is dropped, so not while that is borrowed.
        let ended = CURRENT.replace(self.0.take());
        drop(ended);
    }
}

fn install() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        straumr_diagnostics::set_observer(|event| {
            // Not borrowed for the call, in which more can be told. None on a thread that is ending.
            let observer = CURRENT.try_with(|current| current.borrow().clone());
            if let Ok(Some(observer)) = observer {
                observer(event.retain());
            }
        })
        .expect("this binary has an observer that hears all threads");
    });
}

/// Calls `observer` with every event that is told on this thread while `work` runs, at the moment
/// that it is told. Within another call the inner observer hears it alone.
///
/// This is about where and when an event is told, and not about what caused it. It can come from
/// earlier work, or from another task of a runtime that is driven here, so look at the numbers in
/// it. What `work` causes can be told later or on another thread, and what a future does only if it
/// is driven in here, as with `block_on`. For events of all threads a test needs a binary of its own,
/// with [`straumr_diagnostics::set_observer`].
///
/// From the first call on diagnostics are on for every thread of the binary. A test of what happens
/// without a listener therefore needs a binary without this. Begin in `work` whatever asks
/// whether anybody listens.
pub fn observe<T>(observer: impl Fn(Event) + 'static, work: impl FnOnce() -> T) -> T {
    install();
    let _scope = Scope::enter(Rc::new(observer));
    work()
}

/// Runs `work` and gives what was told on this thread meanwhile, as [`observe`] has it.
pub fn observed<T>(work: impl FnOnce() -> T) -> (T, Vec<Event>) {
    let events = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&events);
    let outcome = observe(move |event| heard.borrow_mut().push(event), work);
    (outcome, events.take())
}

/// Assert that every report belongs to the expected component.
pub fn observed_as<E: straumr_diagnostics::Report + Copy, T>(
    work: impl FnOnce() -> T,
) -> (T, Vec<E>) {
    let (result, events) = observed(work);
    (
        result,
        events
            .iter()
            .map(|e| e.get().unwrap_or_else(|| panic!("unexpected report {e:?}")))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_diagnostics::report;
    use straumr_host::telemetry::Event::{
        TimerFallback as One, TimerKeeperExited as Two, TimerRecovered,
    };
    #[allow(non_upper_case_globals, reason = "the third test report")]
    const Three: straumr_host::telemetry::Event = TimerRecovered {
        after: std::time::Duration::ZERO,
    };

    #[test]
    fn the_innermost_hears_and_a_panic_ends_that() {
        let ((), told) = observed(|| {
            report!(One);
            let ((), inner) = observed(|| report!(Two));
            assert_eq!(inner, [Two]);
            let broken = std::panic::catch_unwind(|| {
                observed(|| {
                    report!(Two);
                    panic!("the work")
                })
            });
            assert!(broken.is_err());
            report!(Three);
        });
        assert_eq!(told, [One, Three]);
        report!(One);
        assert!(observed(|| ()).1.is_empty());
    }

    #[test]
    fn another_thread_is_not_heard() {
        let ((), told) = observed(|| {
            std::thread::spawn(|| report!(One)).join().unwrap();
            report!(Two);
        });
        assert_eq!(told, [Two]);
    }

    /// Both while the observer runs and as it is dropped.
    #[test]
    fn an_observer_can_cause_events_itself() {
        struct Last;
        impl Drop for Last {
            fn drop(&mut self) {
                report!(Three);
            }
        }
        let ((), told) = observed(|| {
            let last = Last;
            let heard = Rc::new(RefCell::new(Vec::new()));
            let seen = Rc::clone(&heard);
            let observer = move |event: Event| {
                let _held = &last;
                seen.borrow_mut().push(event.clone());
                if event == One {
                    report!(Two);
                }
            };
            observe(observer, || report!(One));
            assert_eq!(heard.take(), [One, Two]);
        });
        assert_eq!(told, [Three]);
    }
}
