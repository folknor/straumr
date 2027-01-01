//! Why there is no connection.

use std::fmt;

use straumr_base::entropy::EntropyError;
use straumr_http_core::{HttpRule, OverLimit};

use super::Refusal;
use crate::opening::{ConfigError, fields, head};

/// The request could not be prepared. Nothing is to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparationError {
    /// Invalid local handshake options.
    Config(ConfigError),
    /// The opening request could not be buffered.
    Allocation(crate::memory::AllocationFailed),
    /// A nonce or initial masking keys could not be obtained.
    Setup(EntropyError),
}

impl fmt::Display for PreparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config(_) => "the handshake cannot be sent as configured",
            Self::Allocation(_) => "could not buffer the opening request",
            Self::Setup(_) => "could not obtain randomness for WebSocket setup",
        })
    }
}

impl std::error::Error for PreparationError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::Allocation(e) => Some(e),
            Self::Setup(e) => Some(e),
        }
    }
}
impl straumr_base::QuotesNobody for PreparationError {}

/// The server has answered, and did not switch protocols.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotOpened {
    /// It sent a final HTTP response declining the upgrade.
    Refused(Refusal),
    /// Its answer could not be verified.
    Response(ResponseRejected),
}

impl From<ResponseRejected> for NotOpened {
    fn from(error: ResponseRejected) -> Self {
        Self::Response(error)
    }
}

impl fmt::Display for NotOpened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Response(e) => f.write_str(e.summary()),
        }
    }
}

impl std::error::Error for NotOpened
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(_) => None,
            Self::Response(e) => Some(e),
        }
    }
}
impl straumr_base::QuotesNobody for NotOpened {}

/// Why the client could not verify an opening response.
///
/// ```compile_fail
/// straumr_ws::ResponseRejected::AcceptMismatch.status();
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseRejected {
    /// The client could not retain the answer.
    AllocationFailed,
    /// The response version lacks HTTP/1.1 semantics.
    UnsupportedHttpVersion,
    /// HTTP parsing failed before the WebSocket rules could be checked.
    HttpHead(HttpRule),
    /// The response heads have more bytes than
    /// [`ClientHandshake::max_response_head`](crate::ClientHandshake::max_response_head), or one that
    /// [`ClientHandshake::verify`](crate::ClientHandshake::verify) puts together has more than
    /// straumr-http-core allows. Too many fields are an [`HttpHead`](Self::HttpHead).
    HeadTooLarge(OverLimit),
    /// The combined `Upgrade` value is not exactly `websocket` (ignoring case).
    MissingUpgrade,
    /// No `Connection` field listing `upgrade`.
    MissingConnectionUpgrade,
    /// A `Connection` field that is no list of tokens, whatever else it has.
    InvalidConnection,
    /// `Sec-WebSocket-Accept` is missing or does not match
    /// the key that was sent.
    AcceptMismatch,
    /// The server accepted an extension that was not
    /// offered: this client offers none, so any `Sec-WebSocket-Extensions`.
    UnexpectedExtension,
    /// Invalid, repeated, or unoffered subprotocol.
    InvalidProtocol,
}

impl fmt::Display for ResponseRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocationFailed => f.write_str("cannot allocate opening storage"),
            Self::HttpHead(error) => error.fmt(f),
            Self::UnsupportedHttpVersion => f.write_str("the response is not HTTP/1.1"),
            Self::HeadTooLarge(limit) => limit.fmt(f),
            Self::MissingUpgrade => f.write_str("missing `Upgrade: websocket`"),
            Self::MissingConnectionUpgrade => f.write_str("missing `Connection: upgrade`"),
            Self::InvalidConnection => f.write_str("malformed Connection"),
            Self::AcceptMismatch => {
                write!(f, "{} does not match the key", fields::ACCEPT_FIELD)
            }
            Self::UnexpectedExtension => {
                f.write_str("server accepted an extension that was not offered")
            }
            Self::InvalidProtocol => f.write_str("invalid or unoffered subprotocol"),
        }
    }
}

/// As for [`RequestRefusal`](crate::RequestRefusal), the rule in `HttpHead` is the message, not a source.
impl core::error::Error for ResponseRejected
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ResponseRejected {}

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
    /// For an error that has this one as its source, and so does not repeat it.
    pub(crate) const fn summary(&self) -> &'static str {
        self.kind().message()
    }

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
            Self::HttpHead(error) if head::exceeds_budget(*error) => ResponseRejectionKind::Limit,
            Self::HttpHead(_)
            | Self::UnsupportedHttpVersion
            | Self::MissingUpgrade
            | Self::MissingConnectionUpgrade
            | Self::InvalidConnection
            | Self::AcceptMismatch
            | Self::UnexpectedExtension
            | Self::InvalidProtocol => ResponseRejectionKind::Protocol,
        }
    }
}
impl ResponseRejectionKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Allocation => "cannot retain the server's answer",
            Self::Limit => TOO_LARGE,
            Self::Protocol => "the server's answer breaks the rules",
        }
    }
}

const TOO_LARGE: &str = "the server's answer is larger than this client reads";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_of_this_end_is_no_fault_of_the_server() {
        assert_eq!(
            ResponseRejected::AllocationFailed.kind(),
            ResponseRejectionKind::Allocation
        );
        assert_eq!(
            ResponseRejected::AcceptMismatch.kind(),
            ResponseRejectionKind::Protocol
        );
        let says = |why| NotOpened::from(why).to_string();
        assert_eq!(
            says(ResponseRejected::HeadTooLarge(head::test_limit())),
            TOO_LARGE
        );
        let mut scan = straumr_http_core::h1::UpgradeHeadScan::default();
        let many = [&b"GET / HTTP/1.1\r\n"[..], &b"a:\r\n".repeat(1 << 17)].concat();
        let straumr_http_core::h1::UpgradeScanError::Peer(many) =
            scan.request(&many, many.len() + 1).unwrap_err()
        else {
            panic!("expected header limit")
        };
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
}
