//! Adapter for HTTP layers that expose individual fields instead of a raw
//! buffer. Build the validated spans directly as we copy the components.

use super::scanner::{Field, Span};
use crate::{HttpError, Limits, ParsedRequest, fields::validate_field, grammar::is_token};
#[cfg(feature = "client")]
use crate::{Method, ParsedResponse};
use alloc::vec::Vec;

/// Scratch storage for interpreting HTTP/1.1 heads supplied as parts.
/// Field values must already have surrounding HTTP whitespace removed.
/// Reconstructed heads have the same 32 MiB ceiling as wire heads.
/// Use a parsed head directly when one is available.
#[derive(Default)]
pub struct HeadBuffer {
    bytes: Vec<u8>,
    fields: Vec<Field>,
}

impl HeadBuffer {
    /// Build a request view, checking the start line, Host and framing as
    /// for a wire request. The limit covers the complete reconstructed head.
    ///
    /// # Errors
    ///
    /// Returns an HTTP error on malformed input or budget exhaustion.
    pub fn request<'h>(
        &mut self,
        method: &str,
        target: &str,
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<ParsedRequest<'_>, HttpError> {
        if !is_token(method.as_bytes()) {
            return Err(HttpError::InvalidMethod);
        }
        let start = self.build(
            &[method.as_bytes(), b" ", target.as_bytes(), b" HTTP/1.1"],
            headers,
            max_bytes,
        )?;
        ParsedRequest::interpret(
            &self.bytes,
            start,
            &self.fields,
            &Limits::new().with_max_body(u64::MAX),
        )
    }

    /// Build a response view with the framing of the given request method.
    /// The limit covers the complete reconstructed head.
    ///
    /// # Errors
    ///
    /// Returns an HTTP error on malformed input or budget exhaustion.
    #[cfg(feature = "client")]
    pub fn response<'h>(
        &mut self,
        method: Method,
        status: u16,
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<ParsedResponse<'_>, HttpError> {
        let line = format!("HTTP/1.1 {status} ");
        let start = self.build(&[line.as_bytes()], headers, max_bytes)?;
        ParsedResponse::interpret(
            &self.bytes,
            start,
            &self.fields,
            &Limits::new().with_max_body(u64::MAX),
            method,
        )
    }

    fn build<'h>(
        &mut self,
        line: &[&[u8]],
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<Span, HttpError> {
        self.bytes.clear();
        self.fields.clear();
        // Keep all offsets representable, including the terminating CRLF.
        let limit = max_bytes.min(2 * crate::limits::HARD_CAP);
        let mut append = |part: &[u8]| {
            let start = self.bytes.len();
            if part.len() > limit - start {
                return Err(HttpError::HeadersTooLarge);
            }
            self.bytes.extend_from_slice(part);
            Ok(Span::new(start, self.bytes.len()))
        };
        for part in line {
            append(part)?;
        }
        let end = append(b"\r\n")?;
        for (name, value) in headers {
            validate_field(name, value)?;
            let name = append(name.as_bytes())?;
            append(b": ")?;
            let value = append(value)?;
            append(b"\r\n")?;
            self.fields.push(Field { name, value });
        }
        append(b"\r\n")?;
        Ok(Span {
            start: 0,
            end: end.start,
        })
    }
}
