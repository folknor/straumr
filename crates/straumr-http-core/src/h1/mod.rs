//! HTTP/1.0 and HTTP/1.1 (RFC 9112): the text of a head, the framing of a body, and the
//! connection as a state machine on either side.
//!
//! [`ServerConn`] and [`ClientConn`] stand on the same scanner, framing rules and body
//! decoder, so a request smuggled past one is refused by the other for the same reason.
//! [`parse_request_head`], [`parse_response_head`], [`UpgradeHeadScan`] and
//! [`ChunkedDecoder`] are those rules for a caller that keeps the bytes itself.
//!
//! Nothing here knows of HTTP/2. What both have is at the root of the crate.

mod buffer;
mod chunked;
mod client;
mod decoder;
mod draft;
pub(crate) mod encoder;
mod error;
mod framing;
pub(crate) mod interpret;
pub(crate) mod lines;
mod parse;
pub(crate) mod parts;
mod plan;
mod raw;
mod request;
mod request_head;
mod response;
mod response_head;
mod scanner;
mod server;
mod upgrade;
mod upgrade_scan;
mod version;

pub use chunked::{ChunkStep, ChunkedDecoder};
pub use client::{ClientConn, ClientEvent};
pub use encoder::BodyToken;
pub use error::ParseError;
pub use framing::{BodyFraming, CloseReason, Persistence};
pub use interpret::Membership;
pub use parse::{Parsed, ParsedRequest, ParsedResponse, parse_request_head, parse_response_head};
pub use raw::{RawHead, StartLine};
pub use request::{Request, Submission};
pub use request_head::RequestHead;
pub use response::{BodyPlan, ResponseHeadRef, ResponseSource};
pub use response_head::{OwnedResponseHead, ResponseContext, ResponseHead};
pub use server::{PreparedResponse, Progress, ServerConn, ServerEvent};
pub use upgrade::{UpgradeAnswer, UpgradeRequest};
pub use upgrade_scan::{UpgradeHeadScan, UpgradeScanError};

/// Delivery of validated trailing fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Trailers {
    #[default]
    Discard,
    Report,
}

/// Delivery of interim responses, independent of the Continue handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Informational {
    #[default]
    Discard,
    Report,
}
pub use version::Version;
