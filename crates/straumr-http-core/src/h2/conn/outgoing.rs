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
use crate::{HeaderField, h2::hpack::Encoder};
use crate::{
    headers::LowercaseFields,
    message::{Announced, ResponseRules},
    method::Kind,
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
    add_zero: bool,
}

/// Regular fields, in order.
#[derive(Clone, Copy)]
pub(super) enum Fields<'a> {
    /// With names in any case.
    Any(&'a [HeaderField<'a>]),
    Prepared(&'a LowercaseFields, ResponseRules, Announced),
}

impl<'a> From<&'a [HeaderField<'a>]> for Fields<'a> {
    fn from(fields: &'a [HeaderField<'a>]) -> Self {
        Self::Any(fields)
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
            Self::Prepared(fields, ..) => fields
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
        let kind = Kind::from(request.target.method());
        let connect = kind == Kind::Connect;
        let target = request
            .target
            .scheme_path()
            .map(|(scheme, path)| (scheme, path.as_str()));
        let marks = request.marks;
        let mut section = Self {
            pseudo: Pseudo::Request {
                method: HeaderField {
                    name: b":method",
                    value: request.target.method().as_str().as_bytes(),
                    sensitive: marks.method,
                },
                authority: HeaderField {
                    name: b":authority",
                    value: request.target.authority().as_str().as_bytes(),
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
            add_zero: false,
            end_stream,
        };
        let trace = kind == Kind::Trace;
        let mut expects_continue = false;
        let length = section.check(|field| {
            fields::check_regular(field)?;
            expects_continue |= crate::fields::expects_continue(field.name, field.value);
            check_trace(trace, field)?;
            // The authority has its own pseudo-field.
            if crate::fields::Role::of(field.name) == crate::fields::Role::Host {
                return Err(Malformed::Authority);
            }
            Ok(())
        })?;
        use crate::OutgoingBody;
        // An open CONNECT reserves the stream for a tunnel, not an upload.
        let body = match length {
            Some(n) => OutgoingBody::Length(n),
            None if end_stream || connect => OutgoingBody::Empty,
            None => OutgoingBody::Chunked,
        };
        let announcement = body.announce_request(kind, expects_continue).map_err(|e| {
            if matches!(
                e,
                crate::UsageError::InvalidState(crate::InvalidState::ContinueNeedsBody)
            ) {
                SendError::ContinueNeedsBody
            } else {
                SendError::BodyForbidden
            }
        })?;
        if end_stream && announcement.has_content() {
            return Err(SendError::PrematureEnd);
        }
        section.add_zero = length.is_none() && announcement == Announced::Length(0);
        Ok((section, if connect { Some(0) } else { length }))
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
        let fields = fields.into();
        let rules = match fields {
            Fields::Prepared(_, rules, _) => rules,
            Fields::Any(_) => ResponseRules::new(method, status),
        };
        let kind = rules.kind;
        if ResponseFraming::status(kind, end_stream).is_err() {
            return Err(if kind.is_interim() {
                SendError::InterimEnd
            } else {
                SendError::Upgrade
            });
        }
        let code = status.as_u16();
        let digit = |n: u16| b'0' + (n % 10) as u8;
        let mut section = Self {
            pseudo: Pseudo::Response(
                [digit(code / 100), digit(code / 10), digit(code)],
                sensitive,
            ),
            fields,
            name: Vec::new(),
            add_zero: false,
            end_stream,
        };
        let length = match fields {
            // The immutable builder has checked the fields and generated the
            // only length. Do not parse it back out of its decimal spelling.
            Fields::Prepared(_, _, announcement) => announcement.length(),
            Fields::Any(_) => {
                let length = section.check(|field| {
                    fields::check_response_field(field)?;
                    if crate::fields::Role::of(field.name) == crate::fields::Role::Length
                        && !kind.allows_framing_fields()
                    {
                        return Err(Malformed::ContentLength);
                    }
                    Ok(())
                })?;
                // Raw fields declare only an optional length. If omitted,
                // DATA and END_STREAM delimit any content.
                if let Some(n) = length {
                    rules
                        .announce(crate::OutgoingBody::Length(n))
                        .map_err(|_error| SendError::BodyForbidden)?
                        .length()
                } else {
                    None
                }
            }
        };
        let framing = if rules.empty_only {
            ResponseFraming::Empty
        } else {
            ResponseFraming::new(kind, length)
        };
        section.end_stream |= framing == ResponseFraming::Empty;
        if framing.check_end(section.end_stream).is_err() {
            return Err(SendError::PrematureEnd);
        }
        Ok((section, framing))
    }

    /// Trailers, which end the stream.
    pub(super) fn trailers(fields: &'a [HeaderField<'a>], trace: bool) -> Result<Self, SendError> {
        let mut section = Self {
            pseudo: Pseudo::Trailers,
            fields: fields.into(),
            name: Vec::new(),
            add_zero: false,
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
        let section = match self.pseudo {
            Pseudo::Request { .. } => crate::FieldSection::Request,
            Pseudo::Response(..) => crate::FieldSection::Response,
            Pseudo::Trailers => crate::FieldSection::Trailers,
        };
        let mut index = 0;
        let checked = self.fields.each(&mut self.name, |field| {
            rule(&field)?;
            if crate::fields::Role::of(field.name) == crate::fields::Role::Length {
                crate::grammar::add_content_length(&mut length, field.value)
                    .map_err(|_| Malformed::ContentLength)?;
            }
            index += 1;
            Ok(())
        });
        checked.map_err(|e| SendError::Field(section.field(index), e))?;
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
        if self.add_zero {
            visit(HeaderField::new(b"content-length", b"0"));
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
