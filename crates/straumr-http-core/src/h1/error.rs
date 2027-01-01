//! Why a stateless parser gives nothing.

use crate::HttpRule;
use std::fmt;

/// Why [`parse_request_head`](crate::h1::parse_request_head) or
/// [`parse_response_head`](crate::h1::parse_response_head)
/// gives no head.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParseError {
    /// The peer's head was refused.
    Peer(HttpRule),
    /// The caller's slice has no room for the next field, though
    /// [`Limits::max_headers`](crate::Limits::max_headers) allows it. The peer is not
    /// at fault. Parse again with a longer slice.
    FewSlots,
    /// [`ChunkedDecoder::decode`](crate::h1::ChunkedDecoder::decode) got fewer bytes than
    /// [`ChunkStep::NeedMore`](crate::h1::ChunkStep::NeedMore) told the caller to keep. The
    /// peer is not at fault, and the decoder is as it was before the call.
    ShortInput {
        /// How many bytes were to be kept.
        kept: usize,
        /// How many there are.
        given: usize,
    },
}
impl From<HttpRule> for ParseError {
    fn from(error: HttpRule) -> Self {
        Self::Peer(error)
    }
}
impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Peer(error) => fmt::Display::fmt(error, f),
            Self::FewSlots => f.write_str("the slice for the fields of a head is too short"),
            Self::ShortInput { kept, given } => write!(
                f,
                "input of {given} bytes, where {kept} were left from the last call"
            ),
        }
    }
}
impl std::error::Error for ParseError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ParseError {}
impl From<ParseError> for std::io::Error {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::Peer(error) => error.into(),
            ParseError::FewSlots | ParseError::ShortInput { .. } => {
                Self::new(std::io::ErrorKind::InvalidInput, error)
            }
        }
    }
}
