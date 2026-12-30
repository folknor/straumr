//! The operation represented by an error. Provider causes stay opaque.
//! A timeout, invalid input or invariant can be reported by either layer.
use super::*;

pub(crate) enum Failure<'a> {
    Lookup(Lookup<'a>),
    Route(RouteFault<'a>),
    Origin(Option<&'a io::Error>),
    Invalid(InvalidInput),
    Internal,
    Timeout(ConnectStep, TimeLimit, bool),
}
pub(crate) enum Lookup<'a> {
    Capacity,
    Environment,
    System,
    Read,
    Missing,
    Script,
    Pac(&'a PacFailureCause),
}
#[derive(Clone, Copy)]
pub(crate) enum RouteFault<'a> {
    Dial(DialTarget, DialStep, &'a DialError),
    BlockingSetup(&'a io::Error),
    Stream(&'a io::Error),
    ProxyTls(Option<&'a io::Error>),
    Login,
    Refused(straumr_http_core::Status),
    Socks(SocksReply),
    Closed,
    Protocol,
    Invalid,
    Unsupported,
    Capacity,
    Entropy,
    Misuse,
}
impl Error {
    pub(crate) fn failure(&self) -> Failure<'_> {
        use Failure::{Lookup as Before, Route};
        use RouteFault as R;
        match self {
            Self::Invalid(why) => Failure::Invalid(*why),
            Self::Internal(_) => Failure::Internal,
            Self::Timeout {
                step,
                limit,
                shared_out,
                ..
            } => Failure::Timeout(*step, *limit, *shared_out),
            Self::LookupCapacity => Before(Lookup::Capacity),
            Self::InvalidEnvironment(_) => Before(Lookup::Environment),
            Self::InvalidSystemSettings(_) => Before(Lookup::System),
            Self::SystemRead(_)
            | Self::SettingsThread(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings { .. }
            | Self::MacOsSettings(_)
            | Self::WinHttpSettings(_) => Before(Lookup::Read),
            Self::MissingEngine => Before(Lookup::Missing),
            Self::PacLookup { cause, .. } => Before(Lookup::Pac(cause)),
            Self::Script(_) => Before(Lookup::Script),
            Self::OriginTls(e) => Failure::Origin(Some(e)),
            Self::OriginTlsSetup(_) => Failure::Origin(None),
            Self::Dial {
                target,
                step,
                source,
            } => Route(R::Dial(*target, *step, source)),
            Self::BlockingSetup(e) => Route(R::BlockingSetup(e)),
            Self::Io(e) | Self::NotReady(e) => Route(R::Stream(e)),
            Self::ProxyTls { source, .. } => Route(R::ProxyTls(Some(source))),
            Self::ProxyTlsSetup(_) => Route(R::ProxyTls(None)),
            Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied { .. }
            | Self::LoginProvider(_)
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted => Route(R::Login),
            Self::Refused { status } => Route(R::Refused(*status)),
            Self::Socks(reply) => Route(R::Socks(*reply)),
            Self::Closed => Route(R::Closed),
            Self::Protocol(_) => Route(R::Protocol),
            Self::InvalidConnect(_) | Self::InvalidLimit(_) => Route(R::Invalid),
            Self::Unsupported(_) => Route(R::Unsupported),
            Self::LoginCapacity => Route(R::Capacity),
            Self::Entropy(_) => Route(R::Entropy),
            Self::Misuse(_) => Route(R::Misuse),
        }
    }
    /// Which operation this failure identifies. Input errors and internal
    /// invariants shared by several operations do not identify a step.
    pub fn step(&self) -> Option<ConnectStep> {
        use RouteFault as R;
        Some(match self.failure() {
            Failure::Lookup(_) => ConnectStep::Routes,
            Failure::Origin(_) => ConnectStep::OriginTls,
            Failure::Timeout(step, ..) => step,
            Failure::Route(R::Dial(target, step, _)) => ConnectStep::Dial(target, step),
            Failure::Route(R::ProxyTls(_)) => ConnectStep::ProxyTls,
            Failure::Route(R::Login | R::Capacity | R::Entropy) => ConnectStep::Login,
            Failure::Route(
                R::Stream(_) | R::Refused(_) | R::Socks(_) | R::Closed | R::Protocol,
            ) => ConnectStep::Handshake,
            Failure::Route(R::BlockingSetup(_) | R::Invalid | R::Unsupported | R::Misuse)
            | Failure::Internal
            | Failure::Invalid(_) => return None,
        })
    }
}
