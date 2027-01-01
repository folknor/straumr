//! A response as its parts, and what is left to do behind its head.

use super::{BodyToken, lines::write_upgrade};
use crate::{
    OutgoingBody, Output, Response, UsageError,
    field_line::write_field,
    fields::check_response_field,
    redact::{Hidden, Name},
};
use std::fmt;

/// What the caller must do after [`crate::h1::PreparedResponse::commit`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::h1::BodyPlan;
///
/// let plan = BodyPlan::Raw(5);
/// assert!(matches!(plan, BodyPlan::Raw(5)));
/// ```
// Exhaustive: the drivers in straumr-server match every plan, and a new
// one is a change they have to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyPlan {
    /// The response is complete: there is no body left to send (an empty
    /// body, a `HEAD` request whatever body the response declares, a status
    /// without a body, an upgrade, or a full body the buffered `respond`
    /// calls already wrote into the output).
    None,
    /// Write the [`OutgoingBody::Full`] bytes as they are, right after the
    /// head; the connection already counts the response as complete.
    Raw(u64),
    /// Pass this token to [`crate::h1::ServerConn::send_body`] and finish with
    /// [`crate::h1::ServerConn::end_body`] or [`crate::h1::ServerConn::end_body_with_trailers`].
    Stream(BodyToken),
}

/// A response head described with borrowed data, for
/// [`crate::h1::ServerConn::prepare_response`]: nothing is copied into an owned builder and
/// nothing is allocated.
///
/// The fields are validated when the head is prepared, with the same rules as
/// [`crate::Response::header`]: token names, no framing or connection fields (the
/// connection writes those), no control bytes or surrounding whitespace in
/// values. A `date` field among them stops a date passed to `commit`
/// from being added. `upgrade` names the protocol of a `101 Switching
/// Protocols`, as [`crate::Response::switching_protocols`] does, or those of a `426
/// Upgrade Required`, as [`crate::Response::upgrade_required`] does.
///
/// The struct is built with a literal, so its fields are public and it is
/// not `#[non_exhaustive]`; use [`ResponseHeadRef::new`] to start from the
/// defaults.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{OutgoingBody, h1::ResponseHeadRef};
///
/// let fields: &[(&str, &[u8])] = &[("content-type", b"text/plain")];
/// let head = ResponseHeadRef {
///     status: straumr_http_core::FinalStatus::OK.into(),
///     fields,
///     body: OutgoingBody::Full(5),
///     close: false,
///     upgrade: None,
/// };
/// assert_eq!(head, ResponseHeadRef::new(straumr_http_core::FinalStatus::OK, fields, OutgoingBody::Full(5)));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseHeadRef<'a> {
    /// The response status.
    pub status: crate::AnswerStatus,
    /// The fields, in order, as `(name, value)`.
    pub fields: &'a [(&'a str, &'a [u8])],
    /// How the body is supplied.
    pub body: OutgoingBody,
    /// Close the connection after this response.
    pub close: bool,
    /// The protocol a `101` switches to, or the comma-separated ones that a
    /// `426` names without switching.
    pub upgrade: Option<&'a str>,
}

/// Shows the names of the fields and the length of every value, that of
/// `upgrade` included.
impl fmt::Debug for ResponseHeadRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Fields<'a>(&'a [(&'a str, &'a [u8])]);
        impl fmt::Debug for Fields<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                crate::redact::preview(
                    f,
                    self.0
                        .iter()
                        .map(|&(name, value)| (Name(name.as_bytes()), Hidden(value))),
                )
            }
        }
        f.debug_struct("ResponseHeadRef")
            .field("status", &self.status)
            .field("fields", &Fields(self.fields))
            .field("body", &self.body)
            .field("close", &self.close)
            .field("upgrade", &self.upgrade.map(|p| Hidden(p.as_bytes())))
            .finish()
    }
}

impl<'a> ResponseHeadRef<'a> {
    /// A head with `status`, `fields`, and `body`; no close, no upgrade.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{OutgoingBody, h1::ResponseHeadRef};
    ///
    /// let head = ResponseHeadRef::new(straumr_http_core::FinalStatus::NO_CONTENT, &[], OutgoingBody::Empty);
    /// assert!(!head.close);
    /// ```
    #[must_use]
    pub fn new(
        status: impl Into<crate::AnswerStatus>,
        fields: &'a [(&'a str, &'a [u8])],
        body: OutgoingBody,
    ) -> Self {
        Self {
            status: status.into(),
            fields,
            body,
            close: false,
            upgrade: None,
        }
    }
}

/// The immutable input to response preparation. Both representations
/// supply the same metadata. Only the storage of their fields differs.
pub struct ResponseSource<'a> {
    pub(super) status: crate::AnswerStatus,
    pub(super) body: OutgoingBody,
    pub(super) close: bool,
    pub(super) upgrade: Option<&'a [u8]>,
    fields: Lines<'a>,
}
enum Lines<'a> {
    Built(&'a crate::AnswerHead),
    /// Those of one owner behind those of another.
    Borrowed([&'a [(&'a str, &'a [u8])]; 2]),
}
impl<'a, B: crate::Payload> From<&'a Response<B>> for ResponseSource<'a> {
    fn from(r: &'a Response<B>) -> Self {
        Self::built(r, r.outgoing_body())
    }
}
impl<'a> ResponseSource<'a> {
    /// A driver with a separate source supplies its declaration here.
    pub fn built(r: &'a crate::AnswerHead, body: OutgoingBody) -> Self {
        Self {
            status: r.status(),
            body,
            close: r.closes(),
            upgrade: r.upgrade_protocol(),
            fields: Lines::Built(r),
        }
    }
}
impl<'a> From<&ResponseHeadRef<'a>> for ResponseSource<'a> {
    fn from(r: &ResponseHeadRef<'a>) -> Self {
        Self::from(*r)
    }
}
impl<'a> From<ResponseHeadRef<'a>> for ResponseSource<'a> {
    fn from(r: ResponseHeadRef<'a>) -> Self {
        Self {
            status: r.status,
            body: r.body,
            close: r.close,
            upgrade: r.upgrade.map(str::as_bytes),
            fields: Lines::Borrowed([r.fields, &[]]),
        }
    }
}
impl<'a> ResponseSource<'a> {
    /// With `more` fields behind those of a borrowed head.
    pub(super) fn followed_by(mut self, more: &'a [(&'a str, &'a [u8])]) -> Self {
        if let Lines::Borrowed([_, behind]) = &mut self.fields {
            *behind = more;
        }
        self
    }
}
impl ResponseSource<'_> {
    /// Looks for the errors that the response has by itself, and says whether it brings its
    /// own `date`.
    pub(super) fn check(&self) -> Result<bool, UsageError> {
        let fields = match self.fields {
            Lines::Built(r) => {
                r.validate()?;
                return Ok(r.has_date());
            }
            Lines::Borrowed(fields) => fields,
        };
        self.status.as_status().check_upgrade(self.upgrade)?;
        let mut has_date = false;
        for (index, &(name, value)) in fields.into_iter().flatten().enumerate() {
            has_date |= check_response_field(name, value)
                .map_err(|e| e.at(crate::FieldSection::Response.field(index)))?;
        }
        Ok(has_date)
    }

    pub(super) fn write_fields<O: Output + ?Sized>(&self, out: &mut O) {
        if let Some(protocol) = self.upgrade {
            write_upgrade(out, protocol);
        }
        let fields = match self.fields {
            Lines::Built(r) => return out.put(r.fields()),
            Lines::Borrowed(fields) => fields,
        };
        for &(name, value) in fields.into_iter().flatten() {
            write_field(out, name, value);
        }
    }
}
