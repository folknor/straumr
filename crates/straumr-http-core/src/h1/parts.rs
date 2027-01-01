//! Heads put together from parts, for a message that did not come as HTTP/1.1
//! text. They are written out and read by the scanner of the wire, so its rules
//! and limits hold for them too.

use super::scanner::{HeadKind, LineScan, ScanResult};
use crate::{
    HttpRule, Limits, Output, field_line::write_field, fields::check_field_parts,
    headers::IndexedHead,
};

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
) -> Result<ScannedBlock, HttpRule> {
    let mut out = Bounded {
        bytes: Vec::new(),
        // One byte over the budget is enough for the scanner to refuse it, by
        // the limit that is broken first.
        room: limits.max_head_bytes().0 + 1,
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
        write_field(&mut out, name, value);
    }
    out.put(b"\r\n");

    scan(out.bytes, limits)
}

pub(crate) struct ScannedBlock {
    pub(crate) block: IndexedHead,
    lines: LineScan,
}
impl ScannedBlock {
    pub(crate) fn view(&self) -> super::scanner::ScannedHead<'_> {
        self.lines.finished(&self.block.bytes, &self.block.fields)
    }
}

pub(crate) fn scan(bytes: Vec<u8>, limits: &Limits) -> Result<ScannedBlock, HttpRule> {
    let mut lines = LineScan::new();
    let mut fields = Vec::new();
    // Whole, it ends in the only empty line there is. Cut off, it is longer than a
    // head may be, and the scanner never waits for more behind that.
    match lines.advance(&bytes, limits, HeadKind::Head, &mut fields)? {
        ScanResult::Done(len) if len == bytes.len() => {}
        scan => unreachable!("{scan:?} in a head of {}", bytes.len()),
    }
    Ok(ScannedBlock {
        block: IndexedHead {
            bytes: bytes.into(),
            fields,
        },
        lines,
    })
}
