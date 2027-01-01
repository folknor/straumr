//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! Observer installation is shared by callers linked to the same instance of
//! this crate. Number allocation is shared through `straumr-base`. Independently linked copies have
//! independent registries and may issue overlapping numbers.
//!
//! # What an observer may do
//!
//! An observer runs on the thread that an event comes from, in the middle of the work, and so does
//! the logger with the `log` feature, its `enabled` included. A connection, a handshake or all
//! tasks of a runtime's thread can wait until it returns. So it must be quick and must not panic.
//! Calls can come from several threads at once, and one within another.
//!
//! It must neither have straumr do any work there nor wait for some. A request can need the very
//! connection, dial or thread that is telling the event, and would wait for itself. What only
//! computes, such as [`Event::level`] or reading an address, is fine. Hand what has to be sent to a
//! thread or a task of your own, without waiting for room. That one can use everything, and has to
//! leave out the events that it causes itself, or it never comes to an end.
//!
//! An observer or logger that needs a proxy may break that rule for one thing, a synchronous lookup with a
//! `Resolver` or a `PacScript` of straumr-proxy, also with the one that the event is about. Work that has begun for
//! several lookups does not wait for the logger. The lookup takes its time all the same, and
//! whoever waits for the logger waits for that too. Its own events can come before the call
//! returns, so hold no lock that the logger needs for them. Do none on the thread of an async
//! runtime, whose other tasks it can need. The thread of a blocking call can have such tasks too, and
//! a lookup without a limit can then wait for ever. The
//! [guide](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md#events-of-a-lookup)
//! says what else such a lookup can wait for.
//!
//! Events can include numeric protocol codes. They carry no peer-provided
//! text, credentials, URLs, paths, message bodies, or raw errors. The one file
//! they name is a source file of straumr's own, in the HTTP invariant report.
//!
//! What the crates here share about errors is in `straumr-base`.
#![forbid(unsafe_code)]

mod event;

events! {EntropyEvent {
    /// A request for random bytes failed.
    EntropyUnavailable => Metadata::new(Level::Warn, None),
}}
#[doc(hidden)]
pub use event::line;
pub use event::{Event, EventRef, EventSubject, Level, Metadata, Report};
mod gather;
#[cfg(feature = "observer")]
mod locks;
#[doc(hidden)]
pub use gather::{PendingEvents, carry, gather, told_after};
#[doc(hidden)]
pub use straumr_base::{
    OperatorError, WithCauses,
    ids::{ClientConnection, JudgementId},
    nothing_locked,
};
#[doc(hidden)]
pub mod queue;
pub use queue::ReportsOmitted;

/// Whether this build includes event dispatch, for drivers that defer reports.
#[doc(hidden)]
pub const REPORTING: bool = cfg!(feature = "observer");

/// The one log target of the whole family, so that a single filter turns the
/// diagnostics on and [`enabled`] asks the logger about all of them at once.
/// There is no target for each crate: the name of an [`Event`] begins with its
/// component, and an observer can select by the event itself.
pub const LOG_TARGET: &str = "straumr";

#[cfg(feature = "log")]
impl Level {
    const fn of_log(self) -> log::Level {
        match self {
            Self::Debug => log::Level::Debug,
            Self::Warn => log::Level::Warn,
            Self::Error => log::Level::Error,
        }
    }
}
/// Reports an event without evaluating its payload in builds without diagnostics.
#[cfg(feature = "observer")]
#[macro_export]
macro_rules! report {
    ($event:expr $(,)?) => {
        $crate::emit($event)
    };
}

/// Reports an event without evaluating its payload in builds without diagnostics.
#[cfg(not(feature = "observer"))]
#[macro_export]
macro_rules! report {
    // One block, so that it is an expression as the other one is.
    ($event:expr $(,)?) => {{
        $crate::nothing_locked();
        if false {
            $crate::emit($event);
        }
    }};
}

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "observer"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(feature = "observer")]
type Observer = Box<dyn Fn(EventRef<'_>) + Send + Sync>;

#[cfg(feature = "observer")]
static OBSERVER: std::sync::OnceLock<Observer> = std::sync::OnceLock::new();

/// Installs the process-wide callback, which can be done once. The callback must be quick, must not
/// panic, and must not have straumr do any work, with one exception: see [what an observer may
/// do](crate#what-an-observer-may-do). Calls may arrive concurrently.
/// A synchronous caller sees the first panic after both sinks have been tried.
/// Logger probes also propagate panics. A detached reporter contains the panic
/// at its task boundary so the next report can still run.
///
/// It stays until the process ends, with all that it holds. So whoever receives from a channel whose
/// sender is in there never finds that channel closed. One that comes too late is dropped at once.
#[cfg(feature = "observer")]
pub fn set_observer(
    observer: impl Fn(EventRef<'_>) + Send + Sync + 'static,
) -> Result<(), SetObserverError> {
    OBSERVER
        .set(Box::new(observer))
        .map_err(|_late| SetObserverError)
}

/// There is an observer already, and it stays.
#[cfg(feature = "observer")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetObserverError;

#[cfg(feature = "observer")]
impl std::fmt::Display for SetObserverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an observer of diagnostics is installed already")
    }
}

#[cfg(feature = "observer")]
impl std::error::Error for SetObserverError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
#[cfg(feature = "observer")]
impl straumr_base::QuotesNobody for SetObserverError {}

/// Whether an observer is installed or the logger accepts at least one
/// diagnostic level for the `straumr` target.
pub fn enabled() -> bool {
    Level::ALL.iter().copied().any(enabled_for)
}

/// Whether somebody hears of events of this level: an observer hears of all.
///
/// During the lookup of a proxy the logger is not asked, since it could wait for that very
/// lookup. Then this goes by the maximum level of the `log` crate.
pub fn enabled_for(level: Level) -> bool {
    nothing_locked();
    #[cfg(feature = "observer")]
    if OBSERVER.get().is_some() {
        return true;
    }

    #[cfg(feature = "log")]
    let logging = if gather::is_open() {
        level.of_log() <= log::STATIC_MAX_LEVEL && level.of_log() <= log::max_level()
    } else {
        straumr_base::ambient::apart(|| log::log_enabled!(target: LOG_TARGET, level.of_log()))
    };
    #[cfg(not(feature = "log"))]
    let logging = {
        let _ = level;
        false
    };

    logging
}

/// Implementation entry point for the reporting macro.
///
/// It ends a debug build with a lock held, also if somebody gathers: elsewhere nobody may, and then
/// this runs an observer or a logger.
#[doc(hidden)]
#[inline]
#[track_caller]
pub fn emit(event: impl Report + Copy + Eq) {
    nothing_locked();
    #[cfg(feature = "observer")]
    {
        let view = EventRef::new(&event);
        if !gather::hold_with(|| view.retain()) {
            deliver(view);
        }
    }
    #[cfg(not(feature = "observer"))]
    let _ = event;
}

/// Tells an event that was kept, as [`emit`] does a new one.
#[doc(hidden)]
pub fn dispatch(event: &Event) {
    nothing_locked();
    #[cfg(feature = "observer")]
    if gather::hold(event) {
        return;
    }
    #[cfg(feature = "observer")]
    deliver(event.borrow_event());
    #[cfg(not(feature = "observer"))]
    let _ = event;
}

/// An observer or a logger can look up a proxy here, and so read from streams of its own in the
/// middle of a read. What those say about themselves is not for the reader that tells the event.
#[cfg(feature = "observer")]
fn deliver(event: EventRef<'_>) {
    straumr_base::ambient::apart(|| {
        straumr_base::panics::run_both(
            || {
                if let Some(observer) = OBSERVER.get() {
                    observer(event);
                }
            },
            || {
                #[cfg(feature = "log")]
                log::log!(target: LOG_TARGET, event.level().of_log(), "{}", event.line());
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    pub mod sample {
        use super::*;
        events! {Sample{
            One => Metadata::new(Level::Warn,None),
            Two => Metadata::new(Level::Debug,None),
            Three => Metadata::new(Level::Error,None),
        }}
    }
    pub(super) use sample::Sample;
    #[test]
    fn common_view_keeps_the_typed_facts_and_metadata() {
        let event = Sample::One;
        assert_eq!(event.level(), Level::Warn);
        assert_eq!(event.subject(), None);
        assert_eq!(event.judgement(), None);
        assert_eq!(event.client_connection(), None);
        assert_eq!(event.line().to_string(), "One");
        for report in [Sample::One, Sample::Two, Sample::Three] {
            let event = Event::new(report);
            let view = event.borrow_event();
            assert_eq!(view.get(), Some(report));
            assert_eq!(view.get::<ReportsOmitted>(), None);
            assert_eq!(view.level(), report.level());
            assert_eq!(view.retain(), event);
        }
    }
    #[cfg(feature = "observer")]
    #[test]
    fn observer_receives_structured_events() {
        use std::sync::Mutex;
        static SEEN: Mutex<Option<Event>> = Mutex::new(None);
        use straumr_base::ambient;
        set_observer(|event| {
            *SEEN.lock().unwrap() = Some(event.retain());
            // As a stream does that the observer reads from.
            ambient::put_off();
            ambient::say_loss(|| std::io::ErrorKind::ConnectionReset.into());
        })
        .unwrap();
        let event = Sample::One;
        let ((_, put_off), lost) = ambient::listen(false, || ambient::poll(|| report!(event)));
        assert!(!put_off && lost.is_none());
        assert_eq!(*SEEN.lock().unwrap(), Some(Event::new(event)));
        // A late one is dropped with what it holds.
        let held = std::sync::Arc::new(());
        let late = std::sync::Arc::clone(&held);
        let refused = set_observer(move |_| assert_eq!(*late, ()));
        assert_eq!(refused, Err(SetObserverError));
        assert_eq!(std::sync::Arc::strong_count(&held), 1);
    }

    #[cfg(not(feature = "observer"))]
    #[test]
    fn disabled_reports_do_not_evaluate_payloads() {
        use std::cell::Cell;
        let evaluated = Cell::new(false);
        report!({
            evaluated.set(true);
            Sample::Two
        });
        assert!(!evaluated.get());
    }
}
