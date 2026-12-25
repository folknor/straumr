//! Outgoing message builders.
#[cfg(feature = "client")]
pub(crate) mod request;
pub(crate) mod response;
use std::{borrow::Cow, fmt};

/// How an outgoing message's body is supplied.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum OutBody {
    /// Nothing was said of one, so there is none.
    Empty,
    /// The whole body, sent with `content-length`.
    Full(Cow<'static, [u8]>),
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
            Self::Empty => Some(&[]),
            Self::Full(b) => Some(b),
            Self::Length(_) | Self::Chunked => None,
        }
    }
}

impl fmt::Debug for OutBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("none"),
            Self::Full(b) => write!(f, "{:?}", crate::Hidden(b)),
            Self::Length(n) => write!(f, "streamed, {n} bytes"),
            Self::Chunked => f.write_str("streamed, chunked"),
        }
    }
}
