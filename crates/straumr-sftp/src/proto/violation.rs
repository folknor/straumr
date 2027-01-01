use super::{Op, StatusCode};
use crate::text::ForeignText;
use std::fmt;
/// Why a decoded response cannot satisfy a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mismatch {
    /// Wrong response type, including success without a required body.
    Kind,
    /// A name lookup requires exactly one name.
    Names(crate::model::NameCount),
    /// A nonempty data reply must fit the request.
    Data {
        /// Requested length.
        asked: crate::model::ReadLength,
        /// Actual reply length.
        received: crate::model::ByteCount,
    },
    /// Malformed extension payload.
    Extension(Box<Violation>),
}

/// How the server broke the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// It sent text where a message has to begin, as a login script that prints
    /// something does. This is the beginning of it.
    NotSftp(ForeignText),
    /// A message of no bytes, or of more than are accepted.
    MessageLength(crate::model::MessageLength),
    /// A message with a type that no reply has.
    MessageType(crate::model::MessageType),
    /// A message ends before its fields do.
    Truncated,
    /// A message goes on after its last field.
    TrailingBytes,
    /// Attributes with flags that version 3 does not have.
    AttributeFlags(crate::model::AttributeFlags),
    /// A handle longer than the protocol allows.
    HandleTooLong,
    /// Another protocol version than 3.
    Version(crate::model::ProtocolVersion),
    /// VERSION began before INIT had been sent.
    EarlyVersion,
    /// A second version message.
    SecondVersion,
    /// A reply with the number of no open request.
    UnknownReply(crate::model::RequestId),
    /// A reply to a request that has not been sent.
    EarlyReply(Op),
    /// A reply of the wrong kind, or with contents that do not fit the request.
    UnfitReply(Op, Mismatch),
    /// A status that only a client may make up for itself, such as a lost
    /// connection. It does not say what became of the request.
    ClientStatus(Op, StatusCode),
    /// A path that is empty or holds a NUL byte, in the reply to this request.
    BadPath(Op),
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSftp(text) => write!(f, "the server sent text instead of SFTP: {text}"),
            Self::MessageLength(length) => write!(f, "bad message length {length}"),
            Self::MessageType(kind) => write!(f, "unexpected message type {kind}"),
            Self::Truncated => f.write_str("a message ends early"),
            Self::TrailingBytes => f.write_str("a message has bytes left over"),
            Self::AttributeFlags(flags) => write!(f, "unknown attribute flags {:#x}", flags.get()),
            Self::HandleTooLong => f.write_str("a handle is too long"),
            Self::Version(version) => write!(
                f,
                "the server speaks SFTP version {version}, not {}",
                crate::proto::kinds::PROTOCOL_VERSION
            ),
            Self::EarlyVersion => f.write_str("VERSION before INIT was sent"),
            Self::SecondVersion => f.write_str("a second version message"),
            Self::UnknownReply(id) => write!(f, "a reply to unknown request {id}"),
            Self::EarlyReply(op) => {
                write!(f, "a reply to a request for {op} that was not yet sent")
            }
            Self::UnfitReply(op, why) => write!(
                f,
                "a reply that does not fit the request for {op} ({why:?})"
            ),
            Self::ClientStatus(op, code) => write!(
                f,
                "status {} in reply to {op}, which a server must not send",
                code.as_raw()
            ),
            Self::BadPath(op) => write!(f, "an invalid path in reply to {op}"),
        }
    }
}

// quotes: the text that a server sent in place of a message.
impl std::error::Error for Violation where Self: Send + Sync + 'static {}

/// Why a [`Decoder`](super::Decoder) gives no message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The server broke the protocol. This decoder is spent.
    Violation(Violation),
    /// An earlier call has failed, and nothing was taken of this input.
    Failed,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violation(violation) => violation.fmt(f),
            Self::Failed => f.write_str("the decoder has failed before"),
        }
    }
}

// quotes: what the violation quotes.
impl std::error::Error for DecodeError where Self: Send + Sync + 'static {}

/// A request that does not fit its limit. Nothing of it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTooLong {
    /// The request.
    pub operation: Op,
    /// The longest body, in bytes.
    pub limit: usize,
}

impl fmt::Display for RequestTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the {} request exceeds {} bytes",
            self.operation, self.limit
        )
    }
}

impl std::error::Error for RequestTooLong
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for RequestTooLong {}
