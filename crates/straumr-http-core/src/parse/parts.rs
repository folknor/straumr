//! Heads put together from parts, for a message that did not come as HTTP/1.1
//! text. They are written out and read by the scanner of the wire, so its rules
//! and limits hold for them too.

use super::scanner::{HeadKind, LineScan, Scan};
use crate::{Limits, Output, PeerError, fields::check_field_parts, headers::FieldBlock};

struct Bounded {
    bytes: Vec<u8>,
    room: usize,
}

impl Output for Bounded {
    fn put(&mut self, part: &[u8]) {
        let left = self.room - self.bytes.len();
        self.bytes.extend_from_slice(&part[..part.len().min(left)]);
    }
}

/// The block of a head with this start line, given without its CRLF, and the length
/// of that line. The caller has made sure that nothing in the line can end it.
///
/// A name or value that could do so is refused here, since the scanner would take
/// what follows for a field of its own. So is whitespace around a value: on the wire
/// it is no part of the value, and a part is the value alone, as in HTTP/2 and in the
/// messages made here.
pub(crate) fn build<'f>(
    start_line: &[&[u8]],
    fields: impl IntoIterator<Item = (&'f str, &'f [u8])>,
    limits: &Limits,
    kind: HeadKind,
) -> Result<(FieldBlock, usize), PeerError> {
    let most = if kind == HeadKind::Bounded {
        limits.max_head_bytes()
    } else {
        limits.max_start_line() + limits.max_header_bytes()
    };
    let mut out = Bounded {
        bytes: Vec::new(),
        // One byte over the budget is enough for the scanner to refuse it, by
        // the limit that is broken first.
        room: most + 1,
    };
    for part in start_line {
        out.put(part);
    }
    out.put(b"\r\n");
    let mut fields = fields.into_iter();
    while out.bytes.len() < out.room
        && let Some((name, value)) = fields.next()
    {
        check_field_parts(name, value)?;
        crate::wire::write_field(&mut out, name, value);
    }
    out.put(b"\r\n");

    let bytes = out.bytes;
    let mut lines = LineScan::new();
    let mut fields = Vec::new();
    match lines.advance(&bytes, limits, kind, &mut fields)? {
        Scan::Done(len) if len == bytes.len() => {}
        // Only a head that was cut off can be anything else.
        _ => return Err(PeerError::HeadersTooLarge),
    }
    Ok((FieldBlock { bytes, fields }, lines.start_line()))
}
