//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! Events can include numeric protocol codes. They carry no peer-provided
//! text, credentials, URLs, paths, message bodies, or raw errors. The one file
//! they name is a source file of straumr's own, in [`Event::HttpInvariant`].
#![forbid(unsafe_code)]

/// A diagnostic emitted by a member of the straumr family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    EntropyUnavailable,
    HttpAlternateAddress,
    HttpConnectionRetired {
        reason: HttpRetirement,
    },
    /// The content of a response could not be decoded. Its framing was fine.
    HttpDecodeRejected {
        coding: HttpCoding,
        cause: HttpDecodeRejection,
    },
    HttpDialFailed,
    HttpDialFailureReused,
    HttpGoAway,
    HttpHeadRejected,
    /// The HTTP client broke an invariant of its own, at this place in its source.
    /// The file is as the compiler was given it, as in the message of a panic.
    /// This is a bug in straumr. Please report it.
    HttpInvariant {
        file: &'static str,
        line: u32,
    },
    HttpOriginsEvicted {
        count: usize,
    },
    HttpPingTimeout,
    HttpTlsFailed {
        certificate: bool,
        kind: std::io::ErrorKind,
    },
    HttpRedirect {
        cross_origin: bool,
    },
    ProxyBypassEntrySkipped,
    ProxyDiscoveryUnavailable,
    ProxyMarkedDown,
    ProxyPacFallback,
    ProxyPacWorkerQuarantined,
    ProxyPasswordBackoff,
    ProxyPasswordRefused,
    ProxyRouteFailed {
        proxied: bool,
        cause: ProxyRouteFailure,
    },
    ProxySettingsHelperMissing,
    ProxySettingsRefreshed {
        succeeded: bool,
    },
    ProxySystemSettingsSelected(ProxySettingsOrigin),
    ProxyWpadCandidateFailed,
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
    /// So many connections were told to make room for peers that wait.
    ServerEvicted {
        count: usize,
    },
    ServerPollRegistrationFailed {
        id: u64,
        kind: std::io::ErrorKind,
    },
    ServerPollWaitFailed {
        kind: std::io::ErrorKind,
    },
    ServerPollWorkerSpawnFailed {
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
    SftpCloseRefused,
    SftpHostKeyAccepted,
    SftpProcessStopFailed {
        kind: std::io::ErrorKind,
    },
    SftpProcessStopRequested,
    SftpReadFailed {
        stderr: bool,
        kind: std::io::ErrorKind,
    },
    /// An interrupted upload may have left its temporary file on the server.
    SftpUploadTemporaryRetained {
        /// The client knows the temporary file remains.
        confirmed: bool,
    },
    SftpWorkerStartFailed {
        kind: std::io::ErrorKind,
    },
    TlsBlindingCacheBusy,
    /// So many of the compiled-in roots cannot be used and are not trusted.
    TlsBundledRootsSkipped {
        count: usize,
    },
    TlsCertificateRejected {
        index: usize,
        cause: CertificateRejection,
    },
    /// Final built-in path verdict, after considering alternate issuers.
    TlsPathVerificationFailed(CertificateRejection),
    TlsCrlSkipped(CrlRejection),
    TlsEntropyUnavailable,
    TlsExtraRootRejected {
        index: usize,
    },
    TlsKeyLogFailed {
        kind: std::io::ErrorKind,
    },
    TlsKeyLogUnavailable,
    /// One step of a candidate path failed: the certificate at `index` in
    /// the peer's chain did not chain to the anchor (`anchor`) or to the
    /// in-chain issuer it was tried with. Other paths may still succeed.
    TlsPathRejected {
        index: usize,
        anchor: bool,
        cause: CertificateRejection,
    },
    /// The platform verifier was handed no server name to check, so it
    /// refused without asking the platform.
    TlsPlatformNameMissing,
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

/// The content coding that a client was undoing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpCoding {
    Gzip,
    Brotli,
    Zstd,
}

/// Why content could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpDecodeRejection {
    /// It breaks the rules of its coding.
    Corrupt,
    /// The message is complete and its content is not.
    EndsEarly,
    /// Something follows the end of the content.
    TrailingData,
    /// It needs a dictionary, which the client does not have.
    DictionaryRequired,
    /// It needs a larger window than the client allows.
    Window,
}

/// First reason a client connection stopped accepting reservations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpRetirement {
    ForwardProxy,
    ReuseDisabled,
    Http1Reset,
    Http1NonPersistent,
    GoAway,
    /// Every HTTP/2 stream identifier has been used.
    StreamsExhausted,
    IdleTimeout,
    PoolDropped,
    PeerClosed,
    Failure,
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
            Self::HttpInvariant { .. } | Self::ServerPanicked { .. } | Self::ServerTaskPanicked => {
                Level::Error
            }
            Self::ProxyPacFallback
            | Self::HttpPingTimeout
            | Self::SftpReadFailed { .. }
            | Self::SftpProcessStopFailed { .. }
            | Self::ServerStubFailed { .. }
            | Self::TlsBundledRootsSkipped { .. }
            | Self::TlsKeyLogFailed { .. }
            | Self::TlsKeyLogUnavailable
            | Self::WsRefusalWriteFailed { .. } => Level::Warn,
            _ => Level::Debug,
        }
    }
}

/// Where the selected proxy settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsOrigin {
    Windows,
    MacOs,
    /// The settings that GNOME, MATE and others share.
    Gnome,
    Kde,
    NetworkManager,
    Application,
}

/// Failure reported for one proxy route attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyRouteFailure {
    OriginUnreachable(std::io::ErrorKind),
    ProxyUnreachable(std::io::ErrorKind),
    /// This host can use no address of whom it had to reach. It says nothing about
    /// them.
    NoRoute(std::io::ErrorKind),
    /// This side could not make, set up or look up for a socket.
    LocalSocket(std::io::ErrorKind),
    Io(std::io::ErrorKind),
    Timeout,
    OriginTls,
    ProxyTls {
        certificate: bool,
    },
    Authentication,
    HttpRefusal(u16),
    /// The reply code of a SOCKS proxy, whose meaning depends on the version.
    SocksRefusal {
        version: u8,
        code: u8,
    },
    Closed,
    Protocol,
    /// A target, a setting or a credential that cannot be used.
    Invalid,
    Unsupported,
    LoginCapacity,
    Entropy,
    /// A handshake driven against its contract, or one of its invariants
    /// broken.
    Misuse,
    /// Settings, PAC and lookup failures. Route attempts do not produce them
    /// today; they come before the routes.
    Lookup,
}

/// Why a peer certificate could not be used as a path candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateRejection {
    RejectedIssuer,
    Malformed,
    InvalidSerial,
    DisallowedKey,
    /// An issuer has a P-256 key, and the issuer policy does not accept that.
    P256Issuer,
    UnsupportedCritical,
    NotCa,
    /// The rejected keyUsage BIT STRING position (RFC 5280 section 4.2.1.3).
    KeyUsage(u8),
    Purpose,
    CaExtensionOnLeaf,
    ExactAnchorRequired,
    PathLen,
    MissingHost,
    UnsupportedNameForm,
    DnsConstraint,
    IpConstraint,
    EmailConstraint,
    UriConstraint,
    DirectoryConstraint,
    Policy,
    PolicyNodeLimit,
    PathDepthLimit,
    Distrusted,
    RevocationUndetermined,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    InvalidSignature,
    Expired,
    /// An OCSP response stapled on the certificate does not vouch for it.
    OcspResponse,
    Revoked,
    UnknownIssuer,
    SelfSigned,
    CertificateCountLimit,
    CertificateSizeLimit,
    ChainSizeLimit,
    ExpansionLimit,
    SignatureLimit,
    ClosureLimit,
    ComparisonLimit,
    /// Issued for another name than the one asked for.
    NameMismatch,
    /// No certificate was sent.
    Missing,
    /// A stapled CRL that cannot be read.
    StapledCrl,
    /// A verifier outside the built-in one refused, and gave no closer reason.
    Verifier,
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
    /// It does not revoke the certificate, and without a `nextUpdate` it does
    /// not vouch for it either.
    MissingNextUpdate,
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

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "observer"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(feature = "observer")]
static OBSERVER: std::sync::OnceLock<fn(Event)> = std::sync::OnceLock::new();

/// Installs the process-wide callback once, returning the supplied callback
/// if one is already installed. The callback must be quick, must not panic,
/// and must not call back into straumr. Calls may arrive concurrently.
#[cfg(feature = "observer")]
pub fn set_observer(observer: fn(Event)) -> Result<(), fn(Event)> {
    OBSERVER.set(observer)
}

/// Whether an observer is installed or the logger accepts at least one
/// diagnostic level for the `straumr` target.
pub fn enabled() -> bool {
    #[cfg(feature = "observer")]
    let observer = OBSERVER.get().is_some();
    #[cfg(not(feature = "observer"))]
    let observer = false;

    #[cfg(feature = "log")]
    let logging = [log::Level::Debug, log::Level::Warn, log::Level::Error]
        .into_iter()
        .any(|level| log::log_enabled!(target: "straumr", level));
    #[cfg(not(feature = "log"))]
    let logging = false;

    observer || logging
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
