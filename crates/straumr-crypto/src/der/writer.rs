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

/// One complete short-tag element. This proves framing, not the grammar of
/// the value. Only the encoder can construct one from contents.
pub struct Encoded(Vec<u8>);

impl Encoded {
    pub fn tlv(tag: tag::Tag, contents: &[u8]) -> Self {
        Self(Element::raw(tag.byte(), contents).public())
    }
    pub fn integer(value: &[u8]) -> Self {
        Self(encode_integer(value))
    }
    pub fn oid(oid: Oid<'_>) -> Self {
        Self(encode_oid(oid))
    }
    pub fn octets(bytes: &[u8]) -> Self {
        Self(encode_octet_string(bytes))
    }
    pub fn bits(bytes: &[u8]) -> Self {
        Self(encode_bit_string(bytes))
    }
    pub fn explicit<const N: u8>(&self) -> Self {
        Self::tlv(tag::Tag::context::<N>(), self.as_ref())
    }
    pub fn sequence(fields: impl IntoIterator<Item = Self>) -> Self {
        fields.into_iter().collect::<Fields>().sequence()
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}
impl core::fmt::Debug for Encoded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encoded")
            .field("len", &self.0.len())
            .finish()
    }
}
impl AsRef<[u8]> for Encoded {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Consecutive complete elements awaiting their enclosing tag.
#[derive(Default)]
pub struct Fields(Vec<u8>);
impl Fields {
    pub fn push(&mut self, element: &Encoded) {
        self.0.extend_from_slice(element.as_ref());
    }
    pub fn sequence(self) -> Encoded {
        Encoded::tlv(tag::Tag::SEQUENCE, &self.0)
    }
}
impl FromIterator<Encoded> for Fields {
    fn from_iter<I: IntoIterator<Item = Encoded>>(elements: I) -> Self {
        let mut fields = Self::default();
        for element in elements {
            fields.push(&element);
        }
        fields
    }
}

pub(crate) struct SecretElement(SecretBytes);
impl SecretElement {
    pub(crate) fn into_bytes(self) -> SecretBytes {
        self.0
    }
}
impl AsRef<[u8]> for SecretElement {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}
pub(crate) struct Field<'a>(&'a [u8]);
impl<'a> From<&'a Encoded> for Field<'a> {
    fn from(element: &'a Encoded) -> Self {
        Self(element.as_ref())
    }
}
impl<'a> From<&'a SecretElement> for Field<'a> {
    fn from(element: &'a SecretElement) -> Self {
        Self(element.as_ref())
    }
}

/// Encodes a tag-length-value with the given `tag` wrapping `content`.
pub fn encode_tlv(tag: tag::Tag, content: &[u8]) -> Vec<u8> {
    Element::raw(tag.byte(), content).public()
}

/// Wraps `content` (the already-encoded elements) in a `SEQUENCE`.
pub fn encode_sequence(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::Tag::SEQUENCE, content)
}

/// Encodes an unsigned big-endian integer as a DER `INTEGER`, trimming leading
/// zeros and prepending `0x00` when needed to keep the value positive. The
/// empty slice is encoded as the canonical zero (`02 01 00`).
pub fn encode_integer(unsigned_be: &[u8]) -> Vec<u8> {
    encode_unsigned(tag::IntegerTag::INTEGER, unsigned_be)
}

/// [`encode_integer`] under another `tag`, for an `INTEGER` with an IMPLICIT one.
pub fn encode_unsigned(tag: tag::IntegerTag, unsigned_be: &[u8]) -> Vec<u8> {
    Element::unsigned(tag.0.byte(), unsigned_be).public()
}

/// Encodes an `OCTET STRING`.
pub fn encode_octet_string(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::Tag::OCTET_STRING, content)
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
    encode_tlv(tag::Tag::OID, oid.body())
}

/// Encodes a `NULL`.
pub fn encode_null() -> Vec<u8> {
    encode_tlv(tag::Tag::NULL, &[])
}

/// Encodes a `BOOLEAN` (DER uses `0xFF` for true).
pub fn encode_boolean(value: bool) -> Vec<u8> {
    encode_tlv(tag::Tag::BOOLEAN, &[if value { 0xff } else { 0x00 }])
}

/// Encodes a string value with the given string `tag` (e.g.
/// [`tag::UTF8_STRING`], [`tag::PRINTABLE_STRING`], [`tag::UTC_TIME`]).
pub fn encode_string(tag: tag::TextTag, s: &str) -> Vec<u8> {
    encode_tlv(tag.0, s.as_bytes())
}

/// Wraps `content` in a constructed context-specific tag `[n]`.
pub fn encode_context<const N: u8>(content: &[u8]) -> Vec<u8> {
    encode_tlv(tag::Tag::context::<N>(), content)
}

/// Every destination is guarded before its first write. Only exact-sized
/// slices are written, so a growing allocation cannot leave a copy behind.
pub(crate) struct SecretWriter;

impl SecretWriter {
    pub(crate) fn tlv(tag: tag::Tag, content: &[u8]) -> SecretElement {
        SecretElement(Element::raw(tag.byte(), content).secret())
    }

    pub(crate) fn integer(bytes: &[u8]) -> SecretElement {
        SecretElement(Element::unsigned(tag::INTEGER, bytes).secret())
    }

    pub(crate) fn sequence(parts: &[Field<'_>]) -> SecretElement {
        let len = parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.0.len()))
            .expect("encoded key fits memory");
        let mut out = Zeroizing::new(alloc::vec![0; len]);
        let mut rest = &mut out[..];
        for &Field(part) in parts {
            let (dst, tail) = rest.split_at_mut(part.len());
            dst.copy_from_slice(part);
            rest = tail;
        }
        Self::tlv(tag::Tag::SEQUENCE, &out)
    }
}

/// Encodes a nonnegative ENUMERATED value in one content octet.
pub fn encode_enumerated(value: super::SmallCode) -> Vec<u8> {
    let value = value.get();
    encode_tlv(tag::Tag::ENUMERATED, &[value])
}
