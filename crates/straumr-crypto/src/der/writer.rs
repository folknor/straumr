//! DER encoding helpers (allocation-based).

use super::{Oid, tag};
use alloc::vec::Vec;

use crate::SecretBytes;
use straumr_base::wipe::Zeroizing;

/// A single sized emission into the final destination. The sign octet is
/// part of the encoded length, including when it changes the header width.
struct Element<'a> {
    tag: u8,
    zero_prefix: bool,
    body: &'a [u8],
}

impl<'a> Element<'a> {
    fn raw(tag: u8, body: &'a [u8]) -> Self {
        Self {
            tag,
            zero_prefix: false,
            body,
        }
    }

    fn unsigned(tag: u8, bytes: &'a [u8]) -> Self {
        let body = super::integer_magnitude(bytes);
        Self {
            tag,
            zero_prefix: body[0] & 0x80 != 0,
            body,
        }
    }

    fn size(&self) -> usize {
        let prefix = usize::from(self.zero_prefix);
        let len = self.body.len() + prefix;
        let width = if len < 128 {
            0
        } else {
            (usize::BITS - len.leading_zeros()).div_ceil(8) as usize
        };
        2 + width + len
    }

    fn emit(self, out: &mut [u8]) {
        let prefix = usize::from(self.zero_prefix);
        let len = self.body.len() + prefix;
        let width = out.len() - len - 2;
        out[0] = self.tag;
        if width == 0 {
            out[1] = len.to_le_bytes()[0];
        } else {
            out[1] = 0x80 | u8::try_from(width).expect("length fits usize");
            let bytes = len.to_be_bytes();
            out[2..2 + width].copy_from_slice(&bytes[bytes.len() - width..]);
        }
        out[2 + width..2 + width + prefix].fill(0);
        out[2 + width + prefix..].copy_from_slice(self.body);
    }

    fn public(self) -> Vec<u8> {
        let mut out = alloc::vec![0; self.size()];
        self.emit(&mut out);
        out
    }

    fn secret(self) -> SecretBytes {
        let mut out = Zeroizing::new(alloc::vec![0; self.size()]);
        self.emit(&mut out);
        SecretBytes::new(out)
    }
}

/// Encodes a tag-length-value with the given `tag` wrapping `content`.
pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    Element::raw(tag, content).public()
}

/// Wraps `content` (the already-encoded elements) in a `SEQUENCE`.
pub fn encode_sequence(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::SEQUENCE, content)
}

/// Encodes an unsigned big-endian integer as a DER `INTEGER`, trimming leading
/// zeros and prepending `0x00` when needed to keep the value positive. The
/// empty slice is encoded as the canonical zero (`02 01 00`).
pub fn encode_integer(unsigned_be: &[u8]) -> Vec<u8> {
    encode_unsigned(tag::INTEGER, unsigned_be)
}

/// [`encode_integer`] under another `tag`, for an `INTEGER` with an IMPLICIT one.
pub fn encode_unsigned(tag: u8, unsigned_be: &[u8]) -> Vec<u8> {
    Element::unsigned(tag, unsigned_be).public()
}

/// Encodes an `OCTET STRING`.
pub fn encode_octet_string(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::OCTET_STRING, content)
}

/// Encodes a `BIT STRING` with zero unused bits.
pub fn encode_bit_string(bits: &[u8]) -> Vec<u8> {
    Element {
        tag: tag::BIT_STRING,
        zero_prefix: true,
        body: bits,
    }
    .public()
}

/// Encodes an `OBJECT IDENTIFIER`.
pub fn encode_oid(oid: Oid<'_>) -> Vec<u8> {
    encode_tlv(tag::OID, oid.body())
}

/// Encodes a `NULL`.
pub fn encode_null() -> Vec<u8> {
    encode_tlv(tag::NULL, &[])
}

/// Encodes a `BOOLEAN` (DER uses `0xFF` for true).
pub fn encode_boolean(value: bool) -> Vec<u8> {
    encode_tlv(tag::BOOLEAN, &[if value { 0xff } else { 0x00 }])
}

/// Encodes a string value with the given string `tag` (e.g.
/// [`tag::UTF8_STRING`], [`tag::PRINTABLE_STRING`], [`tag::UTC_TIME`]).
pub fn encode_string(tag: u8, s: &str) -> Vec<u8> {
    encode_tlv(tag, s.as_bytes())
}

/// Wraps `content` in a constructed context-specific tag `[n]`.
pub fn encode_context<const N: u8>(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::context::<N>(), content)
}

/// Every destination is guarded before its first write. Only exact-sized
/// slices are written, so a growing allocation cannot leave a copy behind.
pub(crate) struct SecretWriter;

impl SecretWriter {
    pub(crate) fn tlv(tag: u8, content: &[u8]) -> SecretBytes {
        Element::raw(tag, content).secret()
    }

    pub(crate) fn integer(bytes: &[u8]) -> SecretBytes {
        Element::unsigned(tag::INTEGER, bytes).secret()
    }

    pub(crate) fn concat(parts: &[&[u8]]) -> SecretBytes {
        let len = parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .expect("encoded key fits memory");
        let mut out = Zeroizing::new(alloc::vec![0; len]);
        let mut rest = &mut out[..];
        for part in parts {
            let (dst, tail) = rest.split_at_mut(part.len());
            dst.copy_from_slice(part);
            rest = tail;
        }
        SecretBytes::new(out)
    }
}

/// Encodes a nonnegative ENUMERATED value in one content octet.
pub fn encode_enumerated(value: super::SmallCode) -> Vec<u8> {
    let value = value.get();
    encode_tlv(tag::ENUMERATED, &[value])
}
