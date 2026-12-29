//! Field views and outgoing message semantics shared by HTTP/1 and HTTP/2.
use crate::{
    UsageError,
    redact::{Hidden, Name},
    status::{ResponseKind, Status, must_be_empty},
};
use std::fmt;

/// One field: a name, a value, and whether it must never be put in a
/// dynamic table (the never-indexed representation, RFC 7541 section
/// 6.2.3, which a proxy must keep when it forwards the field).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeaderField<'a> {
    /// The name, as sent (HTTP/2 requires lowercase; the connection checks).
    pub name: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// Never indexed.
    pub sensitive: bool,
}

impl<'a> HeaderField<'a> {
    /// A field that may be indexed.
    #[must_use]
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: false,
        }
    }

    /// A field that must never be indexed.
    #[must_use]
    pub const fn sensitive(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: true,
        }
    }
}
impl fmt::Debug for HeaderField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Name(self.name).text().filter(|_| !self.sensitive) {
            Some(name) => f.write_str(name)?,
            None => Hidden(self.name).fmt(f)?,
        }
        write!(f, ": {:?}", Hidden(self.value))?;
        if self.sensitive {
            f.write_str(" (never indexed)")?;
        }
        Ok(())
    }
}

/// How the body of a response written with
/// [`crate::ServerConn::write_head`] is supplied.
///
/// # Examples
///
/// ```
/// use straumr_http_core::OutgoingBody;
///
/// let body = b"hello";
/// let full = OutgoingBody::Full(body.len() as u64);
/// assert_ne!(full, OutgoingBody::Chunked);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutgoingBody {
    /// No body, and nothing said of one: `content-length: 0`, or no length
    /// for a status that never carries a body, and for `HEAD`, since what
    /// `GET` would be sent is not known (RFC 9110 section 8.6). The length of
    /// a `205` is zero for `HEAD` too.
    Empty,
    /// A body of exactly this many bytes that the caller writes itself,
    /// right after the head (for example with one vectored write of head and
    /// body); sent with `content-length`, to `HEAD` as well and also if it is
    /// zero. The response is complete once the caller has written them.
    Full(u64),
    /// A streamed body of exactly this many bytes, sent with
    /// `content-length` through `send_body` and `end_body`.
    Length(u64),
    /// A streamed body with chunked encoding (close-delimited to an
    /// HTTP/1.0 client), through `send_body` and `end_body`.
    Chunked,
}

/// What a response head says of its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announced {
    Nothing,
    Length(u64),
    /// A body comes, or would for `GET`, and its length is not known.
    Unmeasured,
}

impl OutgoingBody {
    /// What the head of this kind and status says of the body, on HTTP/1.1 and
    /// HTTP/2 alike, or that the response cannot have such a one.
    #[inline]
    pub(crate) fn announce(
        self,
        kind: ResponseKind,
        status: Status,
    ) -> Result<Announced, UsageError> {
        let framed = matches!(kind, ResponseKind::Body | ResponseKind::Head);
        let must_be_empty = must_be_empty(kind, status);
        let empty = match self {
            Self::Empty | Self::Full(0) => true,
            Self::Length(0) => framed,
            _ => false,
        };
        // One of unknown length is refused as well: that of a 205 is known.
        if (!framed || must_be_empty) && !empty {
            return Err(UsageError::BodyNotAllowed);
        }
        Ok(match self {
            _ if !framed => Announced::Nothing,
            // It may only be told what GET would be, and nobody has said that.
            Self::Empty if kind == ResponseKind::Head && !must_be_empty => Announced::Nothing,
            Self::Empty => Announced::Length(0),
            Self::Full(n) | Self::Length(n) => Announced::Length(n),
            Self::Chunked => Announced::Unmeasured,
        })
    }
}
