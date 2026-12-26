//! The diagnostics of a single test. The observer is one for the whole process and is called on
//! the thread that an event comes from, so each thread keeps its own.
use alloc::vec::Vec;
use core::cell::RefCell;
use straumr_diagnostics::Event;

std::thread_local! {
    static HEARD: RefCell<Option<Vec<Event>>> = const { RefCell::new(None) };
}

/// Runs `work` and gives what it told on this thread.
pub(crate) fn observed<T>(work: impl FnOnce() -> T) -> (T, Vec<Event>) {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        straumr_diagnostics::set_observer(|event| {
            HEARD.with_borrow_mut(|heard| heard.iter_mut().for_each(|heard| heard.push(event)));
        })
        .expect("another observer in this binary");
    });
    let before = HEARD.replace(Some(Vec::new()));
    assert!(before.is_none(), "observed within itself");
    let outcome = work();
    (outcome, HEARD.take().unwrap())
}
