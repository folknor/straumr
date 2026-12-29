//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! Observer installation and number allocation are shared by callers linked
//! to the same instance of this crate. Independently linked copies have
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
//! they name is a source file of straumr's own, in [`Event::HttpInvariant`].
//!
//! What the crates here share about errors is in `straumr-base`.
#![forbid(unsafe_code)]

pub mod certificate;
mod client;
mod ids;
pub use ids::{
    ChainIndex, ConnectionId, CrlIndex, JudgementId, OcspIndex, SearchId, ServerId, SessionId,
};
mod gather;
mod http;
#[cfg(any(feature = "observer", feature = "process", test))]
mod locks;
#[doc(hidden)]
#[cfg(any(feature = "process", test))]
pub mod process;
mod proxy;
mod server;
mod sftp;
mod subject;
mod thread;
pub use certificate::CertificateFault;
mod tls;
mod tls_events;
mod ws;
#[doc(hidden)]
pub use client::allocate;
pub use client::{ClientConnection, ClientPurpose};
#[doc(hidden)]
pub use gather::{PendingEvents, carry, gather};
pub use http::{
    H2ErrorCode, HttpCoding, HttpConnectionEnd, HttpDecodeRejection, HttpDialStage, HttpExchange,
    HttpFailure, HttpLimit, HttpProtocol, HttpRetiredProtocol, HttpRetirement, SocketFailure,
    SocketOperation,
};
pub use proxy::{
    DiscoveryAction, DiscoveryCause, DiscoveryStage, ForwardDispatch, ForwardLogin, HttpStatusCode,
    ProxyBypassList, ProxyHelperExit, ProxyHelperQuery, ProxyLookupFailure, ProxyOriginTlsFailure,
    ProxyPacShortage, ProxyRoute, ProxyRouteFailure, ProxyScheme, ProxySettingsFailure,
    ProxySettingsNews, ProxySettingsOrigin, RoutePosition, SspiCleanup,
};
pub use server::{
    AdmissionRejection, HandlerWaitFailure, PathOperation, ServerCause, ServerConnection,
    ServerIdentityStage, ServerPhase, ServerRefusal, ServerSecurity, ServerStreak, ServerTransport,
    ServerWaitsFor, StubPhase,
};
pub use sftp::{SftpEnd, SftpPipeOp, SftpTimeout};
#[doc(hidden)]
pub use straumr_base::nothing_locked;
pub use subject::EventSubject;
pub use thread::ThreadRole;
#[doc(hidden)]
pub use thread::{NamedThread, ThreadHandle};
pub use tls::{
    TlsAlertCode, TlsCause, TlsFailure, TlsFailureClass, TlsFailureLimit, TlsGroupCode,
    TlsHandshake, TlsMismatch, TlsRetry, TlsSuiteCode, TlsVersionCode,
};
pub use tls_events::{
    CertificateRejection, CrlRejection, StapleRejection, TlsCrl, TlsRole, TlsRootLoad,
    TlsSystemVerdict, TlsVerifierLimit,
};
pub use ws::{WsCleanup, WsFailure, WsRefusal, WsRole};

/// Whether this build includes event dispatch, for drivers that defer reports.
#[doc(hidden)]
pub const REPORTING: bool = cfg!(feature = "observer");

/// One launch attempt, stable across delayed reap reports and PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperInvocation {
    pub query: ProxyHelperQuery,
    pub number: std::num::NonZeroU64,
}
impl HelperInvocation {
    pub fn new(query: ProxyHelperQuery) -> Self {
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            query,
            number: allocate(&LAST),
        }
    }
}

/// What a process was started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessOwner {
    /// The SFTP session with this number, which mostly speaks through `ssh`.
    SftpSession(SessionId),
    /// Reading proxy settings, by a program such as `gsettings`.
    ProxyHelper(HelperInvocation),
}

/// A step in ending a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStopOp {
    /// Killing it.
    Kill,
    /// Finding out that it has ended.
    Reap,
}

impl std::fmt::Display for ProcessStopOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kill => "killing the process",
            Self::Reap => "reaping the process",
        })
    }
}

mod event;
pub use event::{Event, HttpShutdown};

/// The one log target of the whole family, so that a single filter turns the
/// diagnostics on and [`enabled`] asks the logger about all of them at once.
/// There is no target for each crate: the name of an [`Event`] begins with its
/// component, and an observer can select by the event itself.
pub const LOG_TARGET: &str = "straumr";

macro_rules! levels {
    ($($level:ident),+) => {
        /// Severity of a diagnostic.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Level { $($level),+ }

        impl Level {
            const ALL: &'static [Self] = &[$(Self::$level),+];

            #[cfg(feature = "log")]
            const fn of_log(self) -> log::Level {
                match self { $(Self::$level => log::Level::$level),+ }
            }
        }
    };
}
levels!(Debug, Warn, Error);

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
            let _: $crate::Event = $event;
        }
    }};
}

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "observer"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(feature = "observer")]
type Observer = Box<dyn Fn(Event) + Send + Sync>;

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
    observer: impl Fn(Event) + Send + Sync + 'static,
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
impl std::error::Error for SetObserverError where Self: Send + Sync + 'static {}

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
        log::log_enabled!(target: LOG_TARGET, level.of_log())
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
pub fn emit(event: Event) {
    nothing_locked();
    #[cfg(feature = "observer")]
    if gather::hold(event) {
        return;
    }
    #[cfg(feature = "observer")]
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
    #[cfg(not(feature = "observer"))]
    let _ = event;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_keeps_the_level_of_the_first_failure() {
        let connection = ClientConnection::next(ClientPurpose::Application);
        let replay = |failure| Event::HttpReplay {
            connection,
            failure,
        };
        let tls = |failure| replay(HttpFailure::OriginTls(TlsCause::Tls(failure)));
        assert_eq!(tls(TlsFailure::Internal).level(), Level::Error);
        assert_eq!(tls(TlsFailure::Entropy).level(), Level::Warn);
        assert_eq!(tls(TlsFailure::Truncated).level(), Level::Debug);
        assert_eq!(replay(HttpFailure::Transport(None)).level(), Level::Debug);
    }

    /// There is one observer for the whole process. This is it for as long as the guard lives.
    #[cfg(feature = "observer")]
    pub(crate) fn observe(observer: fn(Event)) -> impl Drop {
        use straumr_base::Lock;
        static TURN: Lock<()> = Lock::new(());
        static OBSERVER: Lock<fn(Event)> = Lock::new(|_| {});
        struct Turn(#[expect(dead_code, reason = "held")] std::sync::MutexGuard<'static, ()>);
        impl Drop for Turn {
            fn drop(&mut self) {
                *OBSERVER.lock() = |_| {};
            }
        }
        let turn = TURN.lock();
        *OBSERVER.lock() = observer;
        let _already = set_observer(|event| {
            let observer = *OBSERVER.lock();
            observer(event);
        });
        Turn(turn)
    }

    #[cfg(feature = "observer")]
    #[test]
    fn observer_receives_structured_events() {
        use std::sync::Mutex;
        static SEEN: Mutex<Option<Event>> = Mutex::new(None);
        let _observer = observe(|event| *SEEN.lock().unwrap() = Some(event));
        let event = Event::TlsBundledRootsSkipped { count: 3 };
        report!(event);
        assert_eq!(*SEEN.lock().unwrap(), Some(event));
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
            Event::RsaBlindingCacheBusy
        });
        assert!(!evaluated.get());
    }
}
