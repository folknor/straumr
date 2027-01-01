//! Bounded capture across threads in a single child test. Filters run outside
//! the lock so an observer can itself cause another event.
use std::sync::Mutex;
use straumr_diagnostics::Event;

const CAP: usize = 4096;

struct Log {
    events: Vec<Event>,
    overflow: bool,
    observed: bool,
}

static LOG: Mutex<Option<Log>> = Mutex::new(None);

#[must_use = "keep this guard until the last observation"]
pub struct Capture(());

pub fn listen() -> Capture {
    filtered(|_| true)
}

pub fn filtered(keep: impl Fn(Event) -> bool + Send + Sync + 'static) -> Capture {
    responding(keep, |_| {})
}

/// Record before calling the observer, so a nested report follows its cause.
/// The callback hears even events excluded from the log.
pub fn responding(
    keep: impl Fn(Event) -> bool + Send + Sync + 'static,
    respond: impl Fn(Event) + Send + Sync + 'static,
) -> Capture {
    assert!(
        straumr_test_wait::child::entered(),
        "process observation needs a child test"
    );
    let mut slot = LOG.lock().unwrap();
    assert!(slot.is_none(), "already listening");
    *slot = Some(Log {
        events: Vec::new(),
        overflow: false,
        observed: false,
    });
    drop(slot);
    straumr_diagnostics::set_observer(move |event| {
        let event = event.retain();
        if keep(event.clone()) {
            let mut slot = LOG.lock().unwrap();
            if let Some(log) = slot.as_mut() {
                if log.events.len() == CAP {
                    log.overflow = true;
                } else {
                    log.events.push(event.clone());
                }
            }
        }
        respond(event);
    })
    .expect("another process observer");
    Capture(())
}

impl Drop for Capture {
    fn drop(&mut self) {
        let log = LOG.lock().unwrap().take().unwrap();
        if !std::thread::panicking() {
            assert!(!log.overflow, "process event log overflow");
            assert!(log.observed, "no process event was observed");
        }
    }
}

fn read<T>(get: impl FnOnce(&mut Vec<Event>) -> T) -> T {
    let mut slot = LOG.lock().unwrap();
    let log = slot.as_mut().expect("no process observer");
    log.observed |= !log.events.is_empty();
    let overflow = log.overflow;
    let events = get(&mut log.events);
    drop(slot);
    assert!(!overflow, "process event log overflow");
    events
}

/// Includes silence, for negative assertions and polling.
pub fn snapshot() -> Vec<Event> {
    read(|events| events.clone())
}

/// Consume a batch, including an empty one during polling.
pub fn drain() -> Vec<Event> {
    read(std::mem::take)
}

/// Remove the first event of an ordered exchange.
#[track_caller]
pub fn take_one() -> Event {
    read(|events| (!events.is_empty()).then(|| events.remove(0))).expect("missing process event")
}

/// Require positive evidence before comparing the events.
#[track_caller]
pub fn take() -> Vec<Event> {
    let events = drain();
    assert!(!events.is_empty(), "expected process events");
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    straumr_test_wait::isolated_test!(capture_rejects_missing_and_truncated_evidence, check);

    straumr_test_wait::isolated_test!(empty_snapshots_are_not_evidence, empty);

    fn empty() {
        let guard = listen();
        assert!(snapshot().is_empty());
        assert!(straumr_test_wait::panic_text(|| drop(guard)).contains("no process event"));
    }

    fn check() {
        let guard = listen();
        assert!(straumr_test_wait::panic_text(|| drop(take())).contains("expected process events"));
        std::thread::spawn(|| {
            straumr_diagnostics::emit(straumr_host::telemetry::Event::TimerFallback);
        })
        .join()
        .unwrap();
        assert_eq!(take(), [straumr_host::telemetry::Event::TimerFallback]);
        for _ in 0..=CAP {
            straumr_diagnostics::emit(straumr_host::telemetry::Event::TimerFallback);
        }
        assert!(straumr_test_wait::panic_text(|| drop(snapshot())).contains("overflow"));
        assert!(straumr_test_wait::panic_text(|| drop(guard)).contains("overflow"));
    }
}
