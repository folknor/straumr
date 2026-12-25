//! Outgoing message builders.
#[cfg(feature = "client")]
pub(crate) mod request;
pub(crate) mod response;
use crate::OutgoingBody;
use bytes::Bytes;
use std::fmt;

/// How an outgoing message's body is supplied.
// In two steps, since a `Bytes` has room to tell itself from one other variant
// and no more. The size of straumr-server's `Reply` depends on it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum OutBody {
    /// The whole body, sent with `content-length`.
    Full(Bytes),
    Unbuffered(Framing),
}

/// What is known of a body whose bytes are not here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    /// Nothing was said of one, so there is none.
    Empty,
    /// Streamed afterwards with exactly this many bytes.
    Length(u64),
    /// Streamed afterwards with chunked encoding.
    Chunked,
}

impl OutBody {
    /// The whole body, unless it is streamed.
    #[inline]
    pub(crate) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Full(b) => Some(b),
            Self::Unbuffered(Framing::Empty) => Some(&[]),
            Self::Unbuffered(Framing::Length(_) | Framing::Chunked) => None,
        }
    }

    #[inline]
    pub(crate) fn outgoing(&self) -> OutgoingBody {
        match self {
            Self::Full(b) => OutgoingBody::Full(b.len() as u64),
            Self::Unbuffered(Framing::Empty) => OutgoingBody::Empty,
            Self::Unbuffered(Framing::Length(n)) => OutgoingBody::Length(*n),
            Self::Unbuffered(Framing::Chunked) => OutgoingBody::Chunked,
        }
    }
}

impl fmt::Debug for OutBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(b) => write!(f, "{:?}", crate::Hidden(b)),
            Self::Unbuffered(Framing::Empty) => f.write_str("none"),
            Self::Unbuffered(Framing::Length(n)) => write!(f, "streamed, {n} bytes"),
            Self::Unbuffered(Framing::Chunked) => f.write_str("streamed, chunked"),
        }
    }
}
