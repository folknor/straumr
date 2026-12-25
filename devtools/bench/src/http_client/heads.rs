//! The heads of the peer's answers, all made before the first request. In
//! HTTP/2 every field is a literal that names no entry of the dynamic table, so
//! a block means the same on any stream and as often as it is sent.

use super::peer::Script;
use straumr_http_core::h2::hpack::huffman;

/// How many different heads there are with [`Fields`]. Even one field in each
/// outgrows the client's dynamic table before the first comes again.
pub const HEADS: u64 = 256;

/// Response fields beyond the usual ones.
#[derive(Clone, Copy)]
pub struct Fields {
    pub count: usize,
    /// Bytes in each value.
    pub value: usize,
    pub huffman: bool,
    /// The client is told to put them into its dynamic table.
    pub index: bool,
}

pub struct Heads {
    all: Vec<Vec<u8>>,
    /// HTTP/1.1: that of a body that is never ended, which promises more than
    /// it gives.
    open: Vec<u8>,
}

pub fn name(field: usize) -> String {
    format!("x-bench-field-{field:02}")
}

/// The value of a field in the `head`-th answer of a connection. No two are the
/// same among [`HEADS`] answers.
pub fn value(head: u64, field: usize, len: usize) -> String {
    let mut text = format!("{:03}-{field:02}-", head % HEADS);
    let mut state = (head % HEADS + 1) * 0x9E37_79B9 + field as u64;
    while text.len() < len {
        // xorshift, for hexadecimal digits that do not repeat.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        text.push_str(&format!("{state:016x}"));
    }
    text.truncate(len);
    text
}

/// An integer of HPACK behind `bits` bits that are taken (RFC 7541 section 5.1).
fn integer(out: &mut Vec<u8>, taken: u8, bits: u32, n: usize) {
    let most = (1usize << bits) - 1;
    let byte = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
    if n < most {
        out.push(taken | byte(n));
        return;
    }
    out.push(taken | byte(most));
    let mut rest = n - most;
    while rest >= 128 {
        out.push(byte(rest % 128) | 0x80);
        rest /= 128;
    }
    out.push(byte(rest));
}

fn string(out: &mut Vec<u8>, text: &str, coded: bool) {
    if coded {
        integer(out, 0x80, 7, huffman::encoded_len(text.as_bytes()));
        huffman::encode(text.as_bytes(), out);
    } else {
        integer(out, 0, 7, text.len());
        out.extend_from_slice(text.as_bytes());
    }
}

impl Heads {
    pub fn new(script: &Script) -> Self {
        let heads = if script.fields.is_some() { HEADS } else { 1 };
        let make = |head| {
            if script.h2 {
                h2(script, head)
            } else {
                h1(script, head, 0)
            }
        };
        Self {
            all: (0..heads).map(make).collect(),
            open: h1(script, 0, 1),
        }
    }

    pub fn get(&self, head: u64) -> &[u8] {
        let at = head % self.all.len() as u64;
        usize::try_from(at)
            .ok()
            .and_then(|at| self.all.get(at))
            .map_or(&[], Vec::as_slice)
    }

    pub fn open(&self) -> &[u8] {
        &self.open
    }

    /// FNV-1a over all of them: two revisions that show the same here had the
    /// same heads to read.
    pub fn digest(&self) -> String {
        let bytes = self.all.iter().flatten();
        let hash = bytes.fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
        format!("fnv-{hash:016x}")
    }
}

fn h2(script: &Script, head: u64) -> Vec<u8> {
    // `:status: 200`, and two names of the static table without indexing.
    let mut out = vec![0x88];
    if !script.unsized_body {
        integer(&mut out, 0, 4, 28);
        string(&mut out, &script.content.len().to_string(), false);
    }
    if let Some(coding) = &script.coding {
        integer(&mut out, 0, 4, 26);
        string(&mut out, coding, false);
    }
    if let Some(fields) = script.fields {
        for field in 0..fields.count {
            out.push(if fields.index { 0x40 } else { 0 });
            string(&mut out, &name(field), fields.huffman);
            string(&mut out, &value(head, field, fields.value), fields.huffman);
        }
    }
    out
}

fn h1(script: &Script, head: u64, more: u64) -> Vec<u8> {
    let mut out = "HTTP/1.1 200 OK\r\n".to_owned();
    if script.unsized_body {
        out.push_str("transfer-encoding: chunked\r\n");
    } else {
        let len = script.content.len() + more;
        out.push_str(&format!("content-length: {len}\r\n"));
    }
    if let Some(coding) = &script.coding {
        out.push_str(&format!("content-encoding: {coding}\r\n"));
    }
    if let Some(fields) = script.fields {
        for field in 0..fields.count {
            let line = format!("{}: {}\r\n", name(field), value(head, field, fields.value));
            out.push_str(&line);
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}
