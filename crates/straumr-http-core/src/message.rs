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

/// A body declaration for an outgoing message.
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
    /// `content-length` through `send_body` and `end_body`. For HEAD and 304
    /// this describes the selected representation without sending its bytes.
    Length(u64),
    /// A streamed body with chunked encoding (close-delimited to an
    /// HTTP/1.0 client), through `send_body` and `end_body`.
    Chunked,
}

/// What the head says of its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Announced {
    Nothing,
    Length(u64),
    /// A body comes, or would for `GET`, and its length is not known.
    Unmeasured,
}

/// The method and status decide once what can follow the head.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ResponseRules {
    pub(crate) kind: ResponseKind,
    pub(crate) empty_only: bool,
}

impl ResponseRules {
    pub(crate) fn new(method: crate::method::Kind, status: Status) -> Self {
        let kind = crate::status::response_kind(method, status);
        Self {
            kind,
            empty_only: must_be_empty(kind, status),
        }
    }
    /// What the head of this kind and status says of the body, on HTTP/1.1 and
    /// HTTP/2 alike, or that the response cannot have such a one.
    #[inline]
    pub(crate) fn announce(self, body: OutgoingBody) -> Result<Announced, UsageError> {
        let Self {
            kind,
            empty_only: must_be_empty,
        } = self;
        // A 304 can declare the selected representation's length, but
        // cannot supply that representation (RFC 9110 section 8.6).
        if kind == ResponseKind::NotModified
            && let OutgoingBody::Length(n) = body
        {
            return Ok(Announced::Length(n));
        }
        let framed = kind.allows_framing_fields() && kind != ResponseKind::NotModified;
        let empty = match body {
            OutgoingBody::Empty | OutgoingBody::Full(0) => true,
            OutgoingBody::Length(0) => framed,
            _ => false,
        };
        // One of unknown length is refused as well: that of a 205 is known.
        if (!framed || must_be_empty) && !empty {
            return Err(UsageError::BodyNotAllowed);
        }
        Ok(match body {
            _ if !framed => Announced::Nothing,
            // It may only be told what GET would be, and nobody has said that.
            OutgoingBody::Empty if kind == ResponseKind::Head && !must_be_empty => {
                Announced::Nothing
            }
            OutgoingBody::Empty => Announced::Length(0),
            OutgoingBody::Full(n) | OutgoingBody::Length(n) => Announced::Length(n),
            OutgoingBody::Chunked => Announced::Unmeasured,
        })
    }
}

/// The state of a request's Expect handshake. A timer permits an attempt,
/// but only accepted data or successful finalization starts the upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinueState {
    /// No wait was requested.
    Open,
    /// No body has been accepted.
    Waiting,
    /// The peer sent 100 Continue.
    Continued,
    /// The sender has committed body data or framing.
    Started,
    /// A final response arrived while the sender still waited.
    Declined,
}

impl ContinueState {
    /// Decide once when preparing the upload.
    pub fn new(wait: bool) -> Self {
        if wait { Self::Waiting } else { Self::Open }
    }
    /// Whether this 100 releases a wait.
    pub fn continued(&mut self) -> bool {
        if *self != Self::Waiting {
            return false;
        }
        *self = Self::Continued;
        true
    }
    /// Record accepted bytes or final framing.
    pub fn started(&mut self) {
        if *self != Self::Declined {
            *self = Self::Started;
        }
    }
    /// Whether the final response declines an unstarted, uninvited upload.
    pub fn final_response(&mut self) -> bool {
        if *self == Self::Waiting {
            *self = Self::Declined;
        }
        *self == Self::Declined
    }
}

impl Announced {
    pub(crate) fn length(self) -> Option<u64> {
        match self {
            Self::Length(n) => Some(n),
            Self::Nothing | Self::Unmeasured => None,
        }
    }

    pub(crate) fn has_content(self) -> bool {
        !matches!(self, Self::Nothing | Self::Length(0))
    }
}

impl OutgoingBody {
    /// The length to write for a request, if any. An unknown length
    /// needs streaming framing on HTTP/1.1.
    ///
    /// # Errors
    /// CONNECT has no framing, and TRACE can carry no content.
    pub fn request_length(self, method: &crate::Method) -> Result<Option<u64>, crate::PeerError> {
        Ok(self.request_framing(method.into())?.length())
    }

    fn request_framing(self, method: crate::method::Kind) -> Result<Announced, crate::PeerError> {
        use crate::method::Kind;
        let announcement = match self {
            Self::Empty | Self::Full(0) if !method.announce_empty() => Announced::Nothing,
            Self::Empty => Announced::Length(0),
            Self::Full(n) | Self::Length(n) => Announced::Length(n),
            Self::Chunked => Announced::Unmeasured,
        };
        // RFC 9110 §§8.6, 9.3.6, 9.3.8. Never generate framing on
        // CONNECT, even an explicit zero. TRACE permits a known zero.
        if let Some(error) = method.content_refusal()
            && (announcement.has_content()
                || (method == Kind::Connect && announcement != Announced::Nothing))
        {
            return Err(error);
        }
        Ok(announcement)
    }

    pub(crate) fn announce_request(
        self,
        method: crate::method::Kind,
        expects: bool,
    ) -> Result<Announced, UsageError> {
        let announcement = self
            .request_framing(method)
            .map_err(|_refusal| UsageError::BodyNotAllowed)?;
        if expects && !announcement.has_content() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ContinueNeedsBody,
            ));
        }
        Ok(announcement)
    }
}
