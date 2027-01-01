//! One judgement of a route, before considering the evidence of a reply.
//!
//! What the diagnostics, the HTTP client and `io::Error` say of a failure comes from here.
//! There is no single word for whose fault it was: each of them needs more than that, such as the
//! status of a refusal, and would have to look at the error again. Nor does it say whether the
//! next route may be tried. That also depends on how far the proxy had come, so
//! `Standing::leaves_next` decides it.
use super::{DialTarget, HandshakeError, HandshakeInput, Incompatibility, RouteError, RouteStep};
use crate::model::ProxyRouteFailure as Cause;
use crate::socks::SocksReply;
use std::io;
use straumr_base::IoCode;
use straumr_dial::{DialKind, socket::InvalidAddress};
use straumr_dial::{TlsFault, TlsPeer};
use straumr_host::failure::io_code;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retry {
    Final,
    Unreachable,
    /// May try the next route, with no evidence against the peer.
    Inconclusive,
    CannotCarry,
    Timeout,
}
pub(crate) struct Assessment {
    pub step: Option<RouteStep>,
    pub cause: Cause,
    pub retry: Retry,
}

impl RouteError {
    pub fn step(&self) -> Option<RouteStep> {
        self.assess().step
    }
    pub(crate) fn assess(&self) -> Assessment {
        use Retry::{Final, Unreachable};
        use RouteStep as Step;
        let (step, cause, retry) = match self {
            Self::Dial {
                target,
                step,
                source,
            } => {
                let source = source.error();
                let io = IoCode {
                    kind: source.io_kind(),
                    raw: source.raw_os_error(),
                };
                // `DialFailure::new` leaves no `Expired`, which would be a failure of this side.
                let kind = straumr_dial::DialFailure::of(source)
                    .map_or(DialKind::Local, |failure| failure.kind());
                let (cause, retry) = match kind {
                    // The answer of a resolver is over a limit of this host, and nobody set it.
                    DialKind::Invalid(InvalidAddress::TooMany) => (Cause::LocalSocket(io), Final),
                    DialKind::Invalid(InvalidAddress::ZeroPort | InvalidAddress::Missing) => {
                        (Cause::Invalid, Final)
                    }
                    // We gave up on it ourselves, to make room for a later address.
                    DialKind::Retired | DialKind::UnknownName => {
                        (Cause::Io(io), Retry::Inconclusive)
                    }
                    DialKind::Local => (
                        source
                            .socket_failure()
                            .map_or(Cause::LocalSocket(io), Cause::Socket),
                        Final,
                    ),
                    DialKind::NoRoute => (Cause::NoRoute(io), Retry::Inconclusive),
                    DialKind::Unreachable | DialKind::Silent => (
                        match target {
                            DialTarget::Origin => Cause::OriginUnreachable(io),
                            DialTarget::Proxy => Cause::ProxyUnreachable(io),
                        },
                        Unreachable,
                    ),
                };
                (Some(Step::Dial(*target, *step)), cause, retry)
            }
            Self::BlockingStream => (None, Cause::BlockingStream, Final),
            Self::BlockingSetup(e) => (None, Cause::LocalSocket(io_code(e)), Final),
            Self::Timeout { step, limit, .. } => {
                (Some(*step), Cause::Timeout(*limit), Retry::Timeout)
            }
            Self::ProxyTlsSetup(e) => {
                let cause = match e.fault() {
                    straumr_dial::tls::TlsSetupFault::Policy => Cause::Invalid,
                    fault => {
                        use straumr_dial::TlsSetupError;
                        let raw = match e.as_ref() {
                            TlsSetupError::Worker(error) => io_code(error).raw,
                            TlsSetupError::Session(straumr_tls::tls::Error::Worker(
                                straumr_tls::model::TlsWorkerFailure::Start { code, .. },
                            )) => *code,
                            TlsSetupError::Roots(error) => {
                                error.shortage().and_then(|e| io_code(e).raw)
                            }
                            _ => None,
                        };
                        Cause::LocalTls(IoCode {
                            kind: fault.io_kind(),
                            raw,
                        })
                    }
                };
                (Some(Step::ProxyTls), cause, Final)
            }
            Self::ProxyTls(source) => (
                Some(Step::ProxyTls),
                Cause::ProxyTls(straumr_tls::failure_cause(source)),
                if TlsFault::of(source) == TlsFault::Transport {
                    Unreachable
                } else {
                    Final
                },
            ),
            Self::Handshake(error) => return error.assess().0,
        };
        Assessment { step, cause, retry }
    }
    pub(crate) fn unreachable(&self) -> bool {
        matches!(
            self.assess().retry,
            Retry::Unreachable | Retry::Inconclusive | Retry::Timeout
        )
    }
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        if let Self::ProxyTlsSetup(e) = self {
            return Some((TlsPeer::Proxy, e.tls()?));
        }
        if let Self::ProxyTls(source) = self {
            return Some((TlsPeer::Proxy, straumr_tls::tls::Error::of(source)?));
        }
        None
    }
}
/// What a driver can tell its caller. A provider that failed and a proxy
/// that refused a login have different owners even when both end the search.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HandshakeFault {
    Invalid,
    Unsupported,
    Misuse,
    Internal,
    Provider,
    Entropy,
    Capacity,
    Renewal,
    Required,
    Rejected,
    Refused(straumr_http_core::Status),
    Socks(SocksReply),
    Closed,
    Io(io::ErrorKind),
    Protocol,
    UnsupportedLogin,
}

impl HandshakeError {
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        use HandshakeFault::*;
        match self.assess().1 {
            Invalid | Misuse => io::ErrorKind::InvalidInput,
            Unsupported | UnsupportedLogin => io::ErrorKind::Unsupported,
            Io(kind) => kind,
            Closed => io::ErrorKind::UnexpectedEof,
            Protocol => io::ErrorKind::InvalidData,
            Required | Rejected => io::ErrorKind::PermissionDenied,
            Refused(_) | Socks(_) => io::ErrorKind::ConnectionRefused,
            Capacity | Renewal => io::ErrorKind::QuotaExceeded,
            Provider | Entropy | Internal => io::ErrorKind::Other,
        }
    }
    /// Whether the proxy did not take the login, whichever of the variants says how. Do not send
    /// the same one again if so. It can lock the account.
    pub fn login_refusal(&self) -> Option<straumr_dial::LoginRefusal> {
        match self.assess().1 {
            HandshakeFault::Required => Some(straumr_dial::LoginRefusal::Required),
            HandshakeFault::Rejected => Some(straumr_dial::LoginRefusal::Rejected),
            _ => None,
        }
    }
    pub(crate) fn assess(&self) -> (Assessment, HandshakeFault) {
        use HandshakeFault as Fault;
        use Retry::{Final, Unreachable};
        let login = Some(RouteStep::Login);
        let exchange = Some(RouteStep::Handshake);
        let (step, cause, retry, fault) = match self {
            Self::Io(e) => {
                // The diagnostics name what the system said. An `io::Error` has to keep the outer
                // kind, or a stream that a timeout has ended would seem to go on.
                let transport = straumr_tls::transport_error(e).unwrap_or(e);
                let kind = io_code(straumr_host::stream::ended_by(transport).unwrap_or(transport));
                (exchange, Cause::Io(kind), Unreachable, Fault::Io(e.kind()))
            }
            Self::Closed => (exchange, Cause::Closed, Unreachable, Fault::Closed),
            Self::Protocol(_) => (exchange, Cause::Protocol, Final, Fault::Protocol),
            Self::Refused { status } => (
                exchange,
                Cause::HttpRefusal(crate::model::HttpStatusCode(status.as_u16())),
                Final,
                Fault::Refused(*status),
            ),
            Self::Socks(reply) => (
                exchange,
                match reply {
                    SocksReply::V4(code) => Cause::Socks4Refusal(*code),
                    SocksReply::V5(code) => Cause::Socks5Refusal(*code),
                },
                Final,
                Fault::Socks(*reply),
            ),
            Self::AuthenticationRequired => {
                (login, Cause::AuthenticationRequired, Final, Fault::Required)
            }
            Self::AuthenticationRejected { remembered } => (
                login,
                Cause::PasswordRejected {
                    remembered: *remembered,
                },
                Final,
                Fault::Rejected,
            ),
            Self::HeaderRejected => (login, Cause::HeaderRejected, Final, Fault::Rejected),
            Self::ExchangeRejected => (login, Cause::ExchangeRejected, Final, Fault::Rejected),
            Self::LoginDenied { .. } => (login, Cause::LoginDenied, Final, Fault::Rejected),
            Self::LoginProvider(_) => (login, Cause::LoginProvider, Final, Fault::Provider),
            Self::DigestRenewalExhausted { remembered } => (
                login,
                Cause::DigestRenewalExhausted {
                    remembered: *remembered,
                },
                Final,
                Fault::Renewal,
            ),
            Self::DigestCountExhausted => {
                (login, Cause::DigestCountExhausted, Final, Fault::Capacity)
            }
            Self::LoginCapacity => (login, Cause::LoginCapacity, Final, Fault::Capacity),
            Self::Entropy(_) => (login, Cause::Entropy, Final, Fault::Entropy),
            Self::Misuse(_) => (None, Cause::Misuse, Final, Fault::Misuse),
            Self::Internal(_) => (None, Cause::Internal, Final, Fault::Internal),
            Self::Unsupported(feature) => match feature {
                Incompatibility::Ipv6ThroughSocks4 => (
                    None,
                    Cause::CannotCarry,
                    Retry::CannotCarry,
                    Fault::Unsupported,
                ),
                Incompatibility::NtlmWithoutUnicode => (
                    login,
                    Cause::UnsupportedLogin,
                    Final,
                    Fault::UnsupportedLogin,
                ),
                Incompatibility::ProviderScheme => {
                    (login, Cause::LoginProvider, Final, Fault::Provider)
                }
            },
            Self::Invalid(input) => (None, input.cause(), Final, Fault::Invalid),
            Self::InvalidConnect(_) | Self::InvalidLimit(_) => {
                (None, Cause::Invalid, Final, Fault::Invalid)
            }
        };
        (Assessment { step, cause, retry }, fault)
    }
}
impl HandshakeInput {
    fn cause(self) -> Cause {
        use HandshakeInput::*;
        match self {
            TargetHost | RequestUri | UnresolvedSocks4Target | UnresolvedSocks5Target => {
                Cause::InvalidTarget
            }
            BasicCredentials | DigestCredentials | NtlmCredentials | WindowsCredentials => {
                Cause::InvalidCredentials
            }
            TotalLimit | LoginLimit => Cause::Invalid,
        }
    }
}
