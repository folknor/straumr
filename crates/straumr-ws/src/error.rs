//! Error types: protocol and usage errors on an open connection
//! ([`WsError`]) and opening-handshake refusals ([`RequestRefusal`]).

use std::{fmt, io, sync::Arc};

use straumr_base::entropy::EntropyError;
use straumr_base::{Known, Shown};

use crate::{PolicyRefusal, close::CloseCode, message::MessageKind};

mod call;
mod driver;
mod engine;
mod opening;
pub use call::{AdvanceError, AllocationFailed, InvalidControl, SendRefusal, ValueError};
pub use driver::{
    DriverAborted, Error, Interruption, InterruptionCause, IoFailure, IoOperation, Resume,
};
pub(crate) use engine::Disposition;
pub use engine::WsError;
pub use opening::{ConfigError, HeadReadError, RequestRefusal, ResponseRejected, UrlError};

/// The errors of this crate and of those below it, for [`Shown`].
///
/// A [`HeadReadError`] can hold anything. Those of the two handshakes here hold a rule.
fn known<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<Known<'a>> {
    let known = straumr_base::plain!(error;
        Error,
        AllocationFailed,
        WsError,
        SendRefusal,
        ValueError,
        AdvanceError,
        InvalidControl,
        crate::frame::EncodeError,
        crate::frame::DecodeError,
        crate::WrongUpgradeState,
        RequestRefusal,
        ResponseRejected,
        ConfigError,
        UrlError,
        HeadReadError<RequestRefusal>,
        HeadReadError<ResponseRejected>,
        crate::InvalidLimit,
        #[cfg(feature = "dial")]
        crate::DialError,
    );
    // The dialler includes the connections (HTTP core and TLS).
    // TLS itself visits crypto and time. Visit each family once.
    #[cfg(feature = "dial")]
    let known = known.or_else(|| straumr_dial::known(error));
    #[cfg(not(feature = "dial"))]
    let known = known.or_else(|| straumr_http_core::known(error));
    #[cfg(all(feature = "tls", not(feature = "dial")))]
    let known = known.or_else(|| straumr_tls::known(error));
    #[cfg(not(feature = "tls"))]
    let known = known.or_else(|| straumr_host::known(error));
    known
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.debug_tuple("Io").field(&Shown::new(&**e, known)).finish(),
            Self::Send(e) => f.debug_tuple("Send").field(e).finish(),
            Self::Setup(e) => f.debug_tuple("Setup").field(e).finish(),
            Self::Protocol(e) => f.debug_tuple("Protocol").field(e).finish(),
            Self::Request(e) => f.debug_tuple("Request").field(e).finish(),
            Self::Response(e) => f.debug_tuple("Response").field(e).finish(),
            Self::Config(e) => f.debug_tuple("Config").field(e).finish(),
            Self::Refused(e) => f.debug_tuple("Refused").field(e).finish(),
            Self::Runtime => f.write_str("Runtime"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

/// Whether `e` says "not now" rather than "broken". That includes a recall, which an application
/// answers in the same way. A deferral has no time in it, and news of a loss is the driver's.
pub(crate) fn is_timeout(e: &io::Error) -> bool {
    use straumr_host::AfterRead;
    match straumr_host::after_read(e) {
        AfterRead::NotReady | AfterRead::Recalled => true,
        AfterRead::Interrupted | AfterRead::Deferred | AfterRead::NewsOfLoss | AfterRead::Final => {
            false
        }
    }
}

/// Whether the stream says that the peer gave the reason, as a `TlsStream` does of an alert. That
/// explains a failed write, and is told in its place.
/// It is asked without naming its type, since anybody may bring one, whatever features this
/// crate has. The payload itself has to say so. A cause below it can be about another connection.
pub(crate) fn peer_explained(e: &io::Error) -> bool {
    e.get_ref()
        .is_some_and(|payload| straumr_base::SaidByPeer::marks(payload))
}

pub(crate) fn explanation(error: Error) -> Option<Error> {
    if let Error::Io(e) = &error
        && peer_explained(e)
    {
        Some(error)
    } else {
        straumr_base::panics::discard(error);
        None
    }
}

/// What prevented verification of the opening response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseRejectionKind {
    /// The client could not allocate storage.
    Allocation,
    /// The response exceeded a client limit.
    Limit,
    /// The response violated the protocol.
    Protocol,
}

impl ResponseRejected {
    /// Distinguish client resource limits from a protocol violation.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ResponseRejected, ResponseRejectionKind};
    /// assert_eq!(ResponseRejected::AcceptMismatch.kind(), ResponseRejectionKind::Protocol);
    /// ```
    #[must_use]
    pub const fn kind(&self) -> ResponseRejectionKind {
        match self {
            Self::AllocationFailed => ResponseRejectionKind::Allocation,
            Self::HeadTooLarge(_) => ResponseRejectionKind::Limit,
            Self::HttpHead(error) if crate::head::exceeds_budget(*error) => {
                ResponseRejectionKind::Limit
            }
            Self::HttpHead(_)
            | Self::MalformedHead
            | Self::MissingUpgrade
            | Self::MissingConnectionUpgrade
            | Self::AcceptMismatch
            | Self::UnexpectedExtension
            | Self::InvalidProtocol => ResponseRejectionKind::Protocol,
        }
    }
}
impl ResponseRejectionKind {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Allocation => "cannot retain the server's answer",
            Self::Limit => TOO_LARGE,
            Self::Protocol => "the server's answer breaks the rules",
        }
    }
}

const TOO_LARGE: &str = "the server's answer is larger than this client reads";

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.write_str(e.operation.failure()),
            Self::Send(_) => f.write_str("the WebSocket refused the call"),
            Self::Setup(_) => f.write_str("could not obtain randomness for WebSocket setup"),
            Self::Protocol(_) => f.write_str("the WebSocket connection failed"),
            Self::Request(_) => f.write_str("the opening request was refused"),
            Self::Response(e) => f.write_str(e.kind().message()),
            Self::Config(_) => f.write_str("the handshake cannot be sent as configured"),
            Self::Refused(r) => core::fmt::Display::fmt(r, f),
            Self::Runtime => f.write_str("a Tokio runtime with timers is required"),
            Self::Closed => f.write_str("the connection is closed"),
        }
    }
}

impl std::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(&**e),
            Self::Protocol(e) => Some(e),
            Self::Setup(e) => Some(e),
            Self::Send(e) => Some(e),
            Self::Request(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Config(e) => Some(e),
            Self::Runtime | Self::Closed | Self::Refused(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use super::*;

    #[test]
    fn test_ws_error_protocol_errors_map_to_close_codes() {
        assert_eq!(
            WsError::ReservedOpcode.close_code(),
            Some(CloseCode::PROTOCOL_ERROR)
        );
        assert_eq!(
            WsError::MessageTooLarge.close_code(),
            Some(CloseCode::MESSAGE_TOO_BIG)
        );
        for error in [
            WsError::UnexpectedEof,
            WsError::CloseTimeout,
            WsError::WriteTimeout,
        ] {
            assert_eq!(error.close_code(), None);
        }
        assert!(matches!(Error::from(SendRefusal::Busy), Error::Send(_)));
        assert!(matches!(
            Error::from(InvalidControl::ReasonTooLong),
            Error::Send(SendRefusal::Invalid(InvalidControl::ReasonTooLong))
        ));
    }

    #[test]
    fn what_a_stream_quotes_is_in_no_debug() {
        let error = Error::from(io::Error::new(io::ErrorKind::BrokenPipe, "hunter2"));
        assert_eq!(
            std::format!("{error:?}"),
            "Io(Custom { kind: BrokenPipe, .. })"
        );
        let error = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(std::format!("{error:?}"), "Io(Kind(BrokenPipe))");
    }

    /// What a message leaves out is its source, and whoever prints both reads
    /// nothing twice.
    #[test]
    fn a_message_does_not_repeat_its_source() {
        for error in [
            Error::from(io::Error::from(io::ErrorKind::BrokenPipe)),
            Error::from(WsError::InvalidUtf8),
            Error::from(SendRefusal::Busy),
            Error::Setup(EntropyError::Unavailable),
            Error::Response(ResponseRejected::AllocationFailed),
            Error::from(RequestRefusal::NotGet),
            Error::from(ResponseRejected::AcceptMismatch),
            Error::from(ResponseRejected::HeadTooLarge(crate::head::test_limit())),
            Error::from(ConfigError::InvalidHost),
        ] {
            let source = std::error::Error::source(&error).unwrap().to_string();
            assert!(!error.to_string().contains(&source), "{error} / {source}");
        }
    }

    #[test]
    fn a_limit_of_this_end_is_no_fault_of_the_server() {
        use straumr_http_core::HttpRule;
        assert_eq!(
            ResponseRejected::AllocationFailed.kind(),
            ResponseRejectionKind::Allocation
        );
        assert_eq!(
            ResponseRejected::AcceptMismatch.kind(),
            ResponseRejectionKind::Protocol
        );
        let says = |why| Error::from(why).to_string();
        assert_eq!(
            says(ResponseRejected::HeadTooLarge(crate::head::test_limit())),
            TOO_LARGE
        );
        let mut scan = straumr_http_core::UpgradeHeadScan::default();
        let many = [&b"GET / HTTP/1.1\r\n"[..], &b"a:\r\n".repeat(1 << 17)].concat();
        let many = scan.request(&many, many.len() + 1).unwrap_err();
        assert_eq!(many.limit(), Some(straumr_http_core::LimitKind::Headers));
        assert_eq!(
            ResponseRejected::HttpHead(many).kind(),
            ResponseRejectionKind::Limit
        );
        assert_eq!(says(ResponseRejected::HttpHead(many)), TOO_LARGE);
        let broken = says(ResponseRejected::HttpHead(HttpRule::InvalidStatus));
        assert_eq!(broken, says(ResponseRejected::AcceptMismatch));
        assert_ne!(broken, TOO_LARGE);
    }

    #[test]
    fn driver_preserves_fragment_refusal() {
        let reason = SendRefusal::FragmentInProgress {
            kind: MessageKind::Text,
        };
        assert!(matches!(
            Error::from(reason),
            Error::Send(actual) if actual == reason
        ));
        for reason in [SendRefusal::CloseAlreadySent, SendRefusal::ConnectionFailed] {
            assert!(matches!(Error::from(reason), Error::Closed));
        }
    }

    #[test]
    fn test_errors_display_states_rule() {
        assert_eq!(
            SendRefusal::ConnectionFailed.to_string(),
            "the connection failed"
        );
        assert_eq!(
            InvalidControl::ReasonTooLong.to_string(),
            "close reason over 123 bytes"
        );
        assert!(
            Error::Refused(
                crate::Refusal::new(straumr_http_core::status::NOT_FOUND, [].into_iter()).unwrap()
            )
            .to_string()
            .contains("404")
        );
        assert_eq!(RequestRefusal::UnsupportedVersion.status(), 426);
    }
}

#[cfg(test)]
#[test]
fn subprotocol_errors_identify_the_handshake_stage() {
    let offer = RequestRefusal::InvalidProtocol.to_string();
    let selection = ResponseRejected::InvalidProtocol.to_string();
    let config = ConfigError::InvalidProtocol(0).to_string();
    assert_ne!(offer, selection);
    assert_ne!(offer, config);
    assert_ne!(selection, config);
}

impl IoOperation {
    pub(crate) fn failure(self) -> &'static str {
        match self {
            IoOperation::Read => "reading the WebSocket stream failed",
            IoOperation::Write => "writing the WebSocket stream failed",
            IoOperation::Flush => "flushing the WebSocket stream failed",
            IoOperation::Shutdown => "ending WebSocket output failed",
            IoOperation::Opening => "opening the WebSocket stream failed",
            IoOperation::Other => "the stream of the WebSocket failed",
        }
    }
}
