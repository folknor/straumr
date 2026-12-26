//! Adapter for HTTP layers that expose individual fields instead of a raw
//! buffer. Build the validated spans directly as we copy the components.

use crate::headers::FieldBlock;
use crate::{Limits, ParsedRequest, PeerError, fields::check_field_parts};
#[cfg(feature = "client")]
use crate::{Method, ParsedResponse};

/// Scratch storage for interpreting HTTP/1.1 heads supplied as parts.
/// Field values must already have surrounding HTTP whitespace removed.
/// Reconstructed heads have the same ceilings as wire heads, 32 MiB and 65,536 fields.
/// Use a parsed head directly when one is available.
#[derive(Default)]
pub struct HeadBuffer {
    block: FieldBlock,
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
        method: &crate::Method,
        target: &str,
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<ParsedRequest<'_>, PeerError> {
        let start = self.build(
            &crate::wire::request_line(method.as_str().as_bytes(), target.as_bytes()),
            headers,
            max_bytes,
        )?;
        ParsedRequest::interpret(
            &self.block.bytes,
            start,
            &self.block.fields,
            &Limits::new().with_max_body(crate::BodyLimit(u64::MAX)),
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
        status: crate::Status,
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<ParsedResponse<'_>, PeerError> {
        let line = format!("HTTP/1.1 {status} ");
        let start = self.build(&[line.as_bytes()], headers, max_bytes)?;
        ParsedResponse::interpret(
            &self.block.bytes,
            start,
            &self.block.fields,
            &Limits::new().with_max_body(crate::BodyLimit(u64::MAX)),
            method,
        )
    }

    /// Returns the length of the start line without its CRLF.
    fn build<'h>(
        &mut self,
        line: &[&[u8]],
        headers: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        max_bytes: usize,
    ) -> Result<usize, PeerError> {
        self.block.clear();
        // Keep all offsets representable, including the terminating CRLF.
        let limit = max_bytes.min(2 * crate::limits::HARD_CAP);
        for part in line {
            if part.len() > limit - self.block.bytes.len() {
                return Err(PeerError::HeadersTooLarge);
            }
            self.block.bytes.extend_from_slice(part);
        }
        let end = self.block.bytes.len();
        if limit - end < 4 {
            return Err(PeerError::HeadersTooLarge);
        }
        self.block.bytes.extend_from_slice(b"\r\n");
        for (name, value) in headers {
            check_field_parts(name, value)?;
            // The index of the fields can take more room than they do.
            if self.block.fields.len() >= crate::limits::MAX_FIELDS {
                return Err(PeerError::TooManyHeaders);
            }
            self.block
                .push(name, value, limit - 2)
                .map_err(|_| PeerError::HeadersTooLarge)?;
        }
        self.block.bytes.extend_from_slice(b"\r\n");
        Ok(end)
    }
}
