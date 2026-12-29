//! Outgoing field sections: checked whole, then encoded.
//!
//! Beginning a field block uses up the table size updates that wait for one,
//! and encoding a field can change the HPACK table the peer mirrors. Neither
//! can be undone, so every way a section can be refused has to come before
//! its block begins. A [`Section`] is what has passed: only the constructors
//! here make one, each with its own kind's rules, and encoding it cannot fail.

use super::error::Malformed;
use super::fields::{self, ResponseFraming};
use super::{RequestParts, SendError, StatusField};
use crate::h2::hpack::{Encoder, HeaderField};
use crate::{
    headers::LowercaseFields,
    method::Kind,
    status::{must_be_empty, response_kind},
};

/// A field section the peer may be sent.
///
/// The regular fields are read twice, to check them and to encode them. They
/// are borrowed plain bytes, so both readings see the same
/// fields; an iterator could yield others the second time.
pub(super) struct Section<'a> {
    pseudo: Pseudo<'a>,
    fields: Fields<'a>,
    /// Where a name with uppercase in it is lowercased, one at a time.
    name: Vec<u8>,
    end_stream: bool,
}

/// Regular fields, in order.
#[derive(Clone, Copy)]
pub(super) enum Fields<'a> {
    /// With names in any case.
    Any(&'a [HeaderField<'a>]),
    Lowercase(&'a LowercaseFields),
}

impl<'a> From<&'a [HeaderField<'a>]> for Fields<'a> {
    fn from(fields: &'a [HeaderField<'a>]) -> Self {
        Self::Any(fields)
    }
}

impl<'a> From<&'a LowercaseFields> for Fields<'a> {
    fn from(fields: &'a LowercaseFields) -> Self {
        Self::Lowercase(fields)
    }
}

impl Fields<'_> {
    /// Gives `to` each of them with its name in lowercase, for which `name` has room.
    fn each<E>(
        self,
        name: &mut Vec<u8>,
        mut to: impl FnMut(HeaderField<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        match self {
            Self::Any(fields) => fields
                .iter()
                .try_for_each(|&field| to(lowered(field, name))),
            Self::Lowercase(fields) => fields
                .iter()
                .try_for_each(|(name, value)| to(HeaderField::new(name.as_bytes(), value))),
        }
    }
}

enum Pseudo<'a> {
    Request {
        method: HeaderField<'a>,
        authority: HeaderField<'a>,
        target: Option<(HeaderField<'a>, HeaderField<'a>)>,
    },
    /// The status, in digits, and whether it is never indexed.
    Response([u8; 3], bool),
    Trailers,
}

impl<'a> Section<'a> {
    /// A request head and its DATA length, if known.
    pub(super) fn request(
        request: &'a RequestParts<'a>,
        end_stream: bool,
    ) -> Result<(Self, Option<u64>), SendError> {
        let kind = Kind::from(&request.method);
        let connect =
            fields::Form::of(request.method.as_str().as_bytes(), false) == fields::Form::Connect;
        if connect && request.authority.endpoint().port().is_none() {
            return Err(SendError::Field(Malformed::Authority));
        }
        let target = match request.path {
            None if connect => None,
            Some(path)
                if !connect && crate::TargetForm::allows_path(kind, path.as_str().as_bytes()) =>
            {
                Some((request.scheme, path.as_str()))
            }
            _ => return Err(SendError::Field(Malformed::Path)),
        };
        let marks = request.marks;
        let mut section = Self {
            pseudo: Pseudo::Request {
                method: HeaderField {
                    name: b":method",
                    value: request.method.as_str().as_bytes(),
                    sensitive: marks.method,
                },
                authority: HeaderField {
                    name: b":authority",
                    value: request.authority.as_str().as_bytes(),
                    sensitive: marks.authority,
                },
                target: target.map(|(scheme, path)| {
                    (
                        HeaderField {
                            name: b":scheme",
                            value: scheme.as_str().as_bytes(),
                            sensitive: marks.scheme,
                        },
                        HeaderField {
                            name: b":path",
                            value: path.as_bytes(),
                            sensitive: marks.path,
                        },
                    )
                }),
            },
            fields: request.fields.into(),
            name: Vec::new(),
            end_stream,
        };
        let trace = kind == Kind::Trace;
        let mut expects_continue = false;
        let length = section.check(|field| {
            fields::check_regular(field)?;
            if field.name == b"expect" {
                expects_continue |=
                    crate::grammar::list_elements(field.value).any(crate::fields::is_continue);
            }
            check_trace(trace, field)?;
            // The authority has its own pseudo-field.
            if field.name == b"host" {
                return Err(Malformed::Authority);
            }
            Ok(())
        })?;
        let bodyless = end_stream || connect || trace;
        if bodyless && length.is_some_and(|n| n > 0) {
            return Err(SendError::Body);
        }
        if expects_continue && (bodyless || length == Some(0)) {
            return Err(SendError::Body);
        }
        // An open TRACE or CONNECT has no request content. The stream lifts
        // this limit only when a successful CONNECT switches to tunnel mode.
        Ok((section, if trace || connect { Some(0) } else { length }))
    }

    /// The head of a response to `method`, and what may follow it. The
    /// section ends the stream when asked to, and also when the head is
    /// final and no body can follow.
    pub(super) fn response(
        method: Kind,
        field: StatusField,
        fields: impl Into<Fields<'a>>,
        end_stream: bool,
    ) -> Result<(Self, ResponseFraming), SendError> {
        let StatusField { status, sensitive } = field;
        let informational = status.is_informational();
        if ResponseFraming::status(status, end_stream).is_err() {
            return Err(SendError::Status);
        }
        let kind = response_kind(method, status);
        let code = status.as_u16();
        let digit = |n: u16| b'0' + (n % 10) as u8;
        let mut section = Self {
            pseudo: Pseudo::Response(
                [digit(code / 100), digit(code / 10), digit(code)],
                sensitive,
            ),
            fields: fields.into(),
            name: Vec::new(),
            end_stream,
        };
        let length = section.check(|field| {
            fields::check_response_field(field)?;
            if field.name == b"content-length" && !kind.allows_framing_fields() {
                return Err(Malformed::ContentLength);
            }
            Ok(())
        })?;
        let framing = if must_be_empty(kind, status) {
            // Asked here: the framing of a HEAD no longer says what it declared.
            if length.is_some_and(|n| n > 0) {
                return Err(SendError::Body);
            }
            ResponseFraming::Empty
        } else {
            ResponseFraming::new(kind, length)
        };
        section.end_stream |= !informational && framing == ResponseFraming::Empty;
        if framing.check_end(section.end_stream).is_err() {
            return Err(SendError::Body);
        }
        Ok((section, framing))
    }

    /// Trailers, which end the stream.
    pub(super) fn trailers(fields: &'a [HeaderField<'a>], trace: bool) -> Result<Self, SendError> {
        let mut section = Self {
            pseudo: Pseudo::Trailers,
            fields: fields.into(),
            name: Vec::new(),
            end_stream: true,
        };
        // The rule leaves no content-length to report.
        let _ = section.check(|field| {
            fields::check_trailer(field)?;
            check_trace(trace, field)
        })?;
        Ok(section)
    }

    /// Holds every regular field, lowercased, to `rule`, in order. Returns
    /// the `content-length`, of which there may be one.
    fn check(
        &mut self,
        mut rule: impl FnMut(&HeaderField<'_>) -> Result<(), Malformed>,
    ) -> Result<Option<u64>, SendError> {
        let mut length = None;
        let checked = self.fields.each(&mut self.name, |field| {
            rule(&field)?;
            if field.name == b"content-length" {
                crate::grammar::add_content_length(&mut length, field.value)
                    .map_err(|_| Malformed::ContentLength)?;
            }
            Ok(())
        });
        checked.map_err(SendError::Field)?;
        Ok(length)
    }

    /// Whether the section ends its stream, which may be more than the
    /// caller asked for: see [`response`](Self::response).
    pub(super) const fn end_stream(&self) -> bool {
        self.end_stream
    }

    /// Appends the section's field block to `out`.
    pub(super) fn encode(mut self, encoder: &mut Encoder, out: &mut Vec<u8>) {
        // Begun even for a section without fields: a table size change goes
        // out with the next block, whatever is in it.
        let mut block = encoder.begin(out);
        self.visit(|f| block.field(f));
    }

    pub(super) fn size(&mut self) -> usize {
        let mut bytes = 0usize;
        self.visit(|field| bytes = bytes.saturating_add(field.size()));
        bytes
    }

    fn visit(&mut self, mut visit: impl FnMut(HeaderField<'_>)) {
        match &self.pseudo {
            Pseudo::Request {
                method,
                authority,
                target,
            } => {
                visit(*method);
                if let Some((scheme, _)) = target {
                    visit(*scheme);
                }
                visit(*authority);
                if let Some((_, path)) = target {
                    visit(*path);
                }
            }
            Pseudo::Response(status, sensitive) => visit(HeaderField {
                name: b":status",
                value: status,
                sensitive: *sensitive,
            }),
            Pseudo::Trailers => {}
        }
        let Ok(()) = self.fields.each(&mut self.name, |field| {
            visit(field);
            Ok::<_, std::convert::Infallible>(())
        });
    }
}

fn check_trace(trace: bool, field: &HeaderField<'_>) -> Result<(), Malformed> {
    if trace && crate::fields::trace_credential(field.name, field.sensitive) {
        return Err(Malformed::TraceCredential);
    }
    Ok(())
}

/// `field` with its name in lowercase, as HTTP/2 sends it, and otherwise as
/// it was: still sensitive if it was marked so.
fn lowered<'a>(field: HeaderField<'a>, name: &'a mut Vec<u8>) -> HeaderField<'a> {
    if !field.name.iter().any(u8::is_ascii_uppercase) {
        return field;
    }
    name.clear();
    name.extend(field.name.iter().map(u8::to_ascii_lowercase));
    HeaderField { name, ..field }
}

#[cfg(test)]
mod tests;
