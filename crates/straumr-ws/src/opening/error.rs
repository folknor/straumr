//! Configuration and opening head errors.

use std::fmt;

use straumr_http_core::{FieldRule, fields::ReservedHeader};

use crate::budget::InvalidLimit;

/// What is wrong with a list of subprotocols: an offer, of either end's making, or what a server
/// prefers. An index is zero-based and counts the names before it, over all fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubprotocolFault {
    /// The list has no name, though it needs one.
    Empty,
    /// The name at this index is no token.
    Malformed(usize),
    /// The name at this index was there before.
    Repeated(usize),
    /// An offer with more names than are accepted.
    TooMany {
        /// Those that were read: of a received offer all up to the first one too many.
        count: usize,
        /// Supported maximum.
        limit: usize,
    },
}

impl fmt::Display for SubprotocolFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("no subprotocol in the list"),
            Self::Malformed(i) => write!(f, "no token at index {i} of the subprotocols"),
            Self::Repeated(i) => write!(f, "the subprotocol at index {i} was there before"),
            Self::TooMany { count, limit } => {
                write!(f, "{count} subprotocols or more, maximum {limit}")
            }
        }
    }
}
impl std::error::Error for SubprotocolFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for SubprotocolFault {}

/// Why an extra header cannot be sent with an opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderFault {
    /// HTTP or the connection manages it.
    Reserved(ReservedHeader),
    /// `Origin`, which has a setting of its own, or a `Sec-WebSocket-` field. The handshake writes them.
    Handshake,
    /// Its name or its value is malformed.
    Field(FieldRule),
}

impl fmt::Display for HeaderFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved(reason) => reason.fmt(f),
            Self::Handshake => f.write_str("the handshake writes this header itself"),
            Self::Field(rule) => rule.fmt(f),
        }
    }
}
/// The inner errors print themselves, so they are no sources as well.
impl std::error::Error for HeaderFault
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for HeaderFault {}

/// Invalid handshake options or response writer arguments.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Request budget outside the supported interval.
    Limit(InvalidLimit),
    /// Invalid request host.
    InvalidHost,
    /// A Host allowlist needs at least one entry.
    EmptyHosts,
    /// Zero-based index of a bad Host allowlist entry.
    HostEntry(usize),
    /// Invalid Origin header.
    InvalidOrigin,
    /// An Origin allowlist needs at least one entry.
    EmptyOrigins,
    /// Zero-based index of a bad Origin allowlist entry.
    OriginEntry(usize),
    /// The request target is not a path and optional query.
    InvalidTarget,
    /// The serialized opening request is more than
    /// [`ClientHandshake::max_request_head`](crate::ClientHandshake::max_request_head).
    RequestTooLarge {
        /// Serialized length.
        bytes: usize,
        /// Configured byte ceiling.
        limit: usize,
    },
    /// The response including extra headers exceeds its budget.
    ResponseTooLarge {
        /// Serialized length.
        bytes: usize,
        /// Configured byte ceiling.
        limit: usize,
    },
    /// The subprotocols to offer, or those that a server speaks.
    InvalidProtocol(SubprotocolFault),
    /// An extra header cannot be sent.
    Header {
        /// Which one of the extra headers, from zero.
        index: usize,
        /// Why.
        fault: HeaderFault,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(limit) => limit.fmt(f),
            Self::InvalidHost => f.write_str("invalid configured host"),
            Self::EmptyHosts => f.write_str("the host allowlist is empty"),
            Self::HostEntry(i) => write!(f, "invalid host at index {i}"),
            Self::InvalidOrigin => f.write_str("invalid configured origin"),
            Self::EmptyOrigins => f.write_str("the origin allowlist is empty"),
            Self::OriginEntry(i) => write!(f, "invalid origin at index {i}"),
            Self::InvalidTarget => f.write_str("invalid request target"),
            Self::RequestTooLarge { bytes, limit } => {
                write!(f, "opening request of {bytes} bytes exceeds {limit}")
            }
            Self::ResponseTooLarge { bytes, limit } => {
                write!(f, "opening response of {bytes} bytes exceeds {limit}")
            }
            Self::InvalidProtocol(_) => f.write_str("invalid configured subprotocols"),
            Self::Header { index, .. } => {
                write!(f, "the extra handshake header at index {index} was refused")
            }
        }
    }
}

impl std::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidProtocol(fault) => Some(fault),
            Self::Header { fault, .. } => Some(fault),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for ConfigError {}

/// An opening head could not be appended. The destination is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadError {
    /// Invalid fields or a head beyond its limit.
    Config(ConfigError),
    /// Storage for the head or its field references was unavailable.
    Allocation(crate::memory::AllocationFailed),
}

impl From<ConfigError> for HeadError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}
impl From<crate::memory::AllocationFailed> for HeadError {
    fn from(error: crate::memory::AllocationFailed) -> Self {
        Self::Allocation(error)
    }
}
impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Allocation(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for HeadError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for HeadError {}
