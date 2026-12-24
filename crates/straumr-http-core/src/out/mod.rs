//! Outgoing message builders.
#[cfg(feature = "client")]
pub(crate) mod request;
pub(crate) mod response;
use alloc::{borrow::Cow, format, string::String};

/// How an outgoing message's body is supplied.
#[derive(Clone, Debug, PartialEq, Eq)]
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

pub(crate) fn body_debug(body: &OutBody) -> String {
    match body {
        OutBody::Empty => "none".into(),
        OutBody::Full(b) => format!("{} bytes", b.len()),
        OutBody::Length(n) => format!("streamed, {n} bytes"),
        OutBody::Chunked => "streamed, chunked".into(),
    }
}
