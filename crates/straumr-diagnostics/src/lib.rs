//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! Events use closed, structured payloads. They carry no peer-provided text,
//! credentials, URLs, paths, protocol data, or raw errors.
#![forbid(unsafe_code)]

/// A diagnostic emitted by a member of the straumr family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    HttpAlternateAddress,
    HttpConnectionRetired,
    HttpDecodeRejected,
    HttpDialFailed,
    HttpDialFailureReused,
    HttpGoAway,
    HttpHeadRejected,
    HttpPingTimeout,
    HttpTlsFailed {
        certificate: bool,
        kind: std::io::ErrorKind,
    },
    HttpRedirect {
        cross_origin: bool,
    },
    ProxyDiscoveryUnavailable,
    ProxyMarkedDown,
    ProxyPacFallback,
    ProxyRouteFailed {
        proxied: bool,
        cause: ProxyRouteFailure,
    },
    ProxySettingsHelperMissing,
    ServerAcceptRetry {
        kind: std::io::ErrorKind,
    },
    ServerAccepted {
        id: u64,
        listener: usize,
    },
    ServerDrained {
        survivors: usize,
    },
    ServerFailed {
        id: u64,
        listener: usize,
        phase: ServerPhase,
        kind: std::io::ErrorKind,
    },
    ServerLingerLimit {
        id: u64,
    },
    ServerPanicked {
        id: u64,
        listener: usize,
        phase: ServerPhase,
    },
    ServerRejected {
        id: u64,
    },
    ServerRequestTimeout,
    ServerStopping {
        forced: bool,
    },
    ServerStubFailed {
        kind: std::io::ErrorKind,
    },
    ServerStubUnmatched,
    ServerTaskPanicked,
    SftpProcessStopFailed {
        kind: std::io::ErrorKind,
    },
    SftpProcessStopRequested,
    SftpReadFailed {
        stderr: bool,
        kind: std::io::ErrorKind,
    },
    SftpWorkerStartFailed {
        kind: std::io::ErrorKind,
    },
    TlsCertificateRejected {
        index: usize,
        cause: CertificateRejection,
    },
    TlsCrlSkipped(CrlRejection),
    TlsEntropyUnavailable,
    TlsExtraRootRejected {
        index: usize,
    },
    TlsKeyLogFailed {
        kind: std::io::ErrorKind,
    },
    TlsKeyLogUnavailable,
    TlsOversizedTicket,
    TlsReplayWindowFull,
    TlsResumptionDiscarded {
        eligible: bool,
    },
    TlsServerSelected12,
    TlsWindowsTrustRejected {
        policy: u32,
        status: u32,
    },
    WsCloseTimeout,
    WsIdleTimeout,
    WsPongSuppressed,
    WsRefusalWriteFailed {
        kind: std::io::ErrorKind,
    },
}

/// The stage of a server connection when its diagnostic occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPhase {
    Setup,
    Spawn,
    /// TLS only.
    Handshake,
    Head,
    Handler,
    Continue,
    Body,
    Completion,
    Response,
    Linger,
    Connection,
    /// A callback that took the connection over.
    Upgrade,
}

/// Severity of a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Warn,
    Error,
}

impl Event {
    /// Severity used by the log adapter and available to observers.
    pub const fn level(self) -> Level {
        match self {
            Self::ServerPanicked { .. } | Self::ServerTaskPanicked => Level::Error,
            Self::ProxyPacFallback
            | Self::HttpPingTimeout
            | Self::SftpReadFailed { .. }
            | Self::SftpProcessStopFailed { .. }
            | Self::ServerStubFailed { .. }
            | Self::TlsKeyLogFailed { .. }
            | Self::TlsKeyLogUnavailable
            | Self::WsRefusalWriteFailed { .. } => Level::Warn,
            _ => Level::Debug,
        }
    }
}

/// Failure reported for one proxy route attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyRouteFailure {
    OriginUnreachable(std::io::ErrorKind),
    ProxyUnreachable(std::io::ErrorKind),
    Io(std::io::ErrorKind),
    Timeout,
    OriginTls,
    ProxyTls { certificate: bool },
    Authentication,
    HttpRefusal(u16),
    SocksRefusal(u8),
    Closed,
    Protocol,
    Other,
}

/// Why a peer certificate could not be used as a path candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateRejection {
    Invalid,
    Expired,
    Revoked,
    UnknownIssuer,
    PathLimit,
}

/// Why a candidate revocation list was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlRejection {
    InvalidAlgorithm,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    MissingOrInvalidNumber,
    OutsideValidity,
    InvalidSignature,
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
    ($event:expr $(,)?) => {
        if false {
            let _: $crate::Event = $event;
        }
    };
}

#[cfg(feature = "observer")]
static OBSERVER: std::sync::OnceLock<fn(Event)> = std::sync::OnceLock::new();

/// Installs the process-wide callback once, returning the supplied callback
/// if one is already installed. The callback must be quick, must not panic,
/// and must not call back into straumr. Calls may arrive concurrently.
#[cfg(feature = "observer")]
pub fn set_observer(observer: fn(Event)) -> Result<(), fn(Event)> {
    OBSERVER.set(observer)
}

/// Reports an event from a straumr component.
#[inline]
pub fn emit(event: Event) {
    #[cfg(feature = "observer")]
    if let Some(observer) = OBSERVER.get() {
        observer(event);
    }
    #[cfg(feature = "log")]
    {
        let level = match event.level() {
            Level::Debug => log::Level::Debug,
            Level::Warn => log::Level::Warn,
            Level::Error => log::Level::Error,
        };
        log::log!(target: "straumr", level, "{event:?}");
    }
    #[cfg(not(feature = "observer"))]
    let _ = event;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "observer")]
    #[test]
    fn observer_receives_structured_events() {
        use std::sync::Mutex;
        static SEEN: Mutex<Option<Event>> = Mutex::new(None);
        set_observer(|event| *SEEN.lock().unwrap() = Some(event)).unwrap();
        let event = Event::TlsExtraRootRejected { index: 3 };
        report!(event);
        assert_eq!(*SEEN.lock().unwrap(), Some(event));
        assert!(set_observer(drop).is_err());
    }

    #[cfg(not(feature = "observer"))]
    #[test]
    fn disabled_reports_do_not_evaluate_payloads() {
        use std::cell::Cell;
        let evaluated = Cell::new(false);
        report!({
            evaluated.set(true);
            Event::HttpGoAway
        });
        assert!(!evaluated.get());
    }
}
