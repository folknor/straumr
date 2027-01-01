//! Minimal ASN.1 DER (Distinguished Encoding Rules) reader and writer.
//!
//! Reads and writes key and certificate fields, including integers, booleans,
//! strings, object identifiers, sequences and sets. The [`Reader`] borrows
//! its input. Encoding helpers return owned buffers.

mod algorithm;
mod oid;
mod pem;
mod writer;
pub(crate) use writer::SecretWriter;
pub use writer::encode_unsigned;

pub use algorithm::{AlgorithmIdentifier, Parameters, algorithm_identifier};
pub use oid::{InvalidOidArcs, Oid, OidBuf};
pub(crate) use pem::private_candidate;
pub use pem::{
    CheckedPemLabel, PemBlock, PemBlocks, PemError, PemLabel, base64_decode, base64_decode_secret,
    base64_encode, pem_blocks, pem_decode, pem_decode_secret, pem_encode, pem_encode_secret,
};
pub use writer::{
    encode_bit_string, encode_boolean, encode_context, encode_enumerated, encode_integer,
    encode_null, encode_octet_string, encode_oid, encode_sequence, encode_string, encode_tlv,
};

/// DER tag bytes for the supported types.
pub mod tag {
    /// `BOOLEAN`.
    pub const BOOLEAN: u8 = 0x01;
    /// `INTEGER`.
    pub const INTEGER: u8 = 0x02;
    /// `BIT STRING`.
    pub const BIT_STRING: u8 = 0x03;
    /// `OCTET STRING`.
    pub const OCTET_STRING: u8 = 0x04;
    /// `NULL`.
    pub const NULL: u8 = 0x05;
    /// `OBJECT IDENTIFIER`.
    pub const OID: u8 = 0x06;
    /// `UTF8String`.
    pub const UTF8_STRING: u8 = 0x0c;
    /// `PrintableString`.
    pub const PRINTABLE_STRING: u8 = 0x13;
    /// `IA5String`.
    pub const IA5_STRING: u8 = 0x16;
    /// `UTCTime`.
    pub const UTC_TIME: u8 = 0x17;
    /// `GeneralizedTime`.
    pub const GENERALIZED_TIME: u8 = 0x18;
    /// `SEQUENCE` (constructed).
    pub const SEQUENCE: u8 = 0x30;
    /// `SET` (constructed).
    pub const SET: u8 = 0x31;

    /// ENUMERATED.
    pub const ENUMERATED: u8 = 0x0a;
    /// TeletexString.
    pub const TELETEX_STRING: u8 = 0x14;
    /// BMPString.
    pub const BMP_STRING: u8 = 0x1e;
    /// UniversalString.
    pub const UNIVERSAL_STRING: u8 = 0x1c;

    /// A context number that fits in one identifier octet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ShortTag(u8);
    impl ShortTag {
        /// Checks a runtime context number.
        pub const fn new(n: u8) -> Option<Self> {
            if n < 31 { Some(Self(n)) } else { None }
        }
        /// Primitive tag.
        pub const fn primitive(self) -> u8 {
            0x80 | self.0
        }
        /// Constructed tag.
        pub const fn constructed(self) -> u8 {
            0xa0 | self.0
        }
    }
    /// Primitive context tag checked at compile time.
    pub const fn context_primitive<const N: u8>() -> u8 {
        const { ShortTag::new(N).unwrap().primitive() }
    }
    /// Constructed context tag checked at compile time.
    pub const fn context<const N: u8>() -> u8 {
        const { ShortTag::new(N).unwrap().constructed() }
    }
}

/// An error encountered while decoding DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Ran out of input before a structure was complete.
    Truncated,
    /// A tag did not match what was expected.
    UnexpectedTag {
        /// The tag the parser required.
        expected: u8,
        /// The tag actually found.
        found: u8,
    },
    /// A length was non-minimal, indefinite, or too large.
    InvalidLength,
    /// A value was structurally invalid (e.g. a malformed `NULL` or
    /// unsupported `BIT STRING` padding).
    Malformed,
    /// Unconsumed bytes remained after parsing.
    TrailingData,
    /// There is no DER to decode, for want of the PEM block or the Base64 around it.
    Pem(PemError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => f.write_str("unexpected end of DER input"),
            Error::UnexpectedTag { expected, found } => {
                write!(
                    f,
                    "unexpected DER tag {found:#04x} (expected {expected:#04x})"
                )
            }
            Error::InvalidLength => f.write_str("invalid DER length encoding"),
            Error::Malformed => f.write_str("malformed DER value"),
            Error::TrailingData => f.write_str("trailing data after DER value"),
            Error::Pem(error) => error.fmt(f),
        }
    }
}

/// [`Error::Pem`] passes on what the [`PemError`] says and is no layer of its own.
impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Error {}

impl From<PemError> for Error {
    fn from(error: PemError) -> Self {
        Self::Pem(error)
    }
}

/// A nonnegative ENUMERATED code that fits one content octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmallCode(u8);
impl SmallCode {
    /// Checks the single-octet domain.
    pub const fn new(value: u8) -> Option<Self> {
        if value < 128 { Some(Self(value)) } else { None }
    }
    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}
/// A cursor that reads DER values from a borrowed byte slice.
#[derive(Clone)]
pub struct Reader<'a> {
    end: usize,
    data: &'a [u8],
}

impl core::fmt::Debug for Reader<'_> {
    // The unread bytes can be a private key.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader").finish_non_exhaustive()
    }
}

impl<'a> Reader<'a> {
    /// Creates a reader over `data`.
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Reader {
            end: data.len(),
            data,
        }
    }

    /// Offset of the next octet in the original input. A nested SEQUENCE or SET OF
    /// keeps its parent's coordinates, including the enclosing headers.
    pub fn position(&self) -> usize {
        self.end - self.data.len()
    }

    /// Opens the sole SEQUENCE and rejects trailing data outside it.
    pub fn only_sequence(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut outer = Self::new(bytes);
        let sequence = outer.read_sequence()?;
        outer.finish()?;
        Ok(sequence)
    }

    /// Returns true if all input has been consumed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// Reads a DER length (definite form only, minimally encoded).
    ///
    /// Most elements are shorter than 128 octets, and a certificate has more than a hundred of
    /// them, so the readers of those can be inlined and the rest is a call.
    #[inline]
    fn read_length(&mut self) -> Result<usize, Error> {
        let first = self.read_u8()?;
        if first < 0x80 {
            Ok(first as usize)
        } else {
            self.read_long_length(first)
        }
    }

    /// The rest of a length whose `first` octet says how many more there are.
    fn read_long_length(&mut self, first: u8) -> Result<usize, Error> {
        let count = (first & 0x7f) as usize;
        // 0x80 is the (forbidden) indefinite form; cap multi-byte lengths at
        // what usize can hold.
        if count == 0 || count > core::mem::size_of::<usize>() {
            return Err(Error::InvalidLength);
        }
        // X.690 §8.1.3.5 / DER §10.1: the long form must use the minimum number
        // of length octets, so the first length octet MUST NOT be 0x00 (e.g.
        // `0x82 0x00 0xFF` is non-canonical - `0x81 0xFF` is the only valid
        // encoding of 255). Reject the leading-zero padding outright.
        let first_len_octet = self.read_u8()?;
        if first_len_octet == 0x00 {
            return Err(Error::InvalidLength);
        }
        let mut len = first_len_octet as usize;
        for _ in 1..count {
            len = (len << 8) | self.read_u8()? as usize;
        }
        // Must have used the short form if it fit.
        if len < 0x80 {
            return Err(Error::InvalidLength);
        }
        Ok(len)
    }

    /// Reads one identifier octet.
    ///
    /// X.690 §8.1.2.4: an identifier octet whose low five bits are all set
    /// (`tag & 0x1f == 0x1f`) introduces the *high-tag-number* form, where the
    /// tag number continues in one or more further octets. This reader models a
    /// tag as a single byte, so it would consume the first continuation octet
    /// as the LENGTH and assign a different element boundary than a conformant
    /// parser would - and `read_element` hands those boundaries straight to
    /// signature verification. No ASN.1 structure this crate supports uses a
    /// tag number ≥ 31, so the form is rejected outright. Only
    /// [`read_unknown`](Self::read_unknown) takes it, and with it the framing of a `SET OF`.
    #[inline]
    fn read_tag(&mut self) -> Result<u8, Error> {
        let tag = self.read_u8()?;
        // DER has no end-of-contents marker. Universal tag 15 is reserved.
        if tag & 0x1f == 0x1f || matches!(tag, 0 | 0x20 | 15 | 0x2f) {
            return Err(Error::Malformed);
        }
        Ok(tag)
    }

    /// Reads a `SET OF`, returning a sub-reader over its elements, which have to be in
    /// the order of their complete encodings (X.690 §11.6). Equal ones may repeat.
    ///
    /// They are framed as [`read_unknown`](Self::read_unknown) does, since the values of an
    /// attribute can be of any type. Whoever knows the type reads each of them as that.
    pub fn read_set_of(&mut self) -> Result<Self, Error> {
        self.read_tagged_set_of(tag::SET)
    }

    /// [`read_set_of`](Self::read_set_of) under another `tag`, for a set with an
    /// IMPLICIT one.
    pub fn read_tagged_set_of(&mut self, tag: u8) -> Result<Self, Error> {
        let bytes = self.read_tlv(tag)?;
        let mut elements = Self::new(bytes);
        let mut previous: &[u8] = &[];
        while !elements.is_empty() {
            let current = elements.read_unknown()?.encoded();
            if current < previous {
                return Err(Error::Malformed);
            }
            previous = current;
        }
        Ok(Self {
            data: bytes,
            end: self.position(),
        })
    }

    /// Reads exactly the codes supported by encode_enumerated.
    pub fn read_enumerated(&mut self) -> Result<SmallCode, Error> {
        SmallCode::new(self.read_enumerated_octet()?).ok_or(Error::Malformed)
    }
    /// Reads one ENUMERATED octet. The status or reason decoder checks its code.
    pub fn read_enumerated_octet(&mut self) -> Result<u8, Error> {
        match self.read_tlv(tag::ENUMERATED)? {
            [value] => Ok(*value),
            _ => Err(Error::Malformed),
        }
    }

    /// Reads a tag-length-value with the given `expected_tag`, returning the
    /// value bytes.
    #[inline]
    pub fn read_tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], Error> {
        let tag = self.read_tag()?;
        if tag != expected_tag {
            return Err(Error::UnexpectedTag {
                expected: expected_tag,
                found: tag,
            });
        }
        let len = self.read_length()?;
        self.take(len)
    }

    /// Reads a `SEQUENCE`, returning a sub-reader over its contents.
    #[inline]
    pub fn read_sequence(&mut self) -> Result<Reader<'a>, Error> {
        let data = self.read_tlv(tag::SEQUENCE)?;
        Ok(Reader {
            data,
            end: self.position(),
        })
    }

    /// Reads an `INTEGER`, returning its raw (big-endian, possibly
    /// `0x00`-prefixed) content bytes.
    pub fn read_integer_body(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::INTEGER)
    }

    /// Reads an `INTEGER`, enforcing the DER canonical-encoding rules from
    /// X.690 §8.3:
    ///   * length ≥ 1 (empty INTEGER is invalid),
    ///   * no unnecessary leading 0x00 (`02 02 00 7f` ⇒ rejected in favour of
    ///     `02 01 7f`),
    ///   * no unnecessary leading 0xff (catches negative encodings that
    ///     should have used a shorter representation),
    ///   * the value must be non-negative (high bit of the first byte
    ///     must be clear, unless a leading 0x00 was needed to keep it
    ///     non-negative).
    ///
    /// This is the form to use for any unsigned INTEGER on the wire - ECDSA
    /// `r`/`s`, RSA `n`/`e`/`d`, serial numbers, etc. - where strict-DER
    /// matters for signature non-malleability and cross-implementation
    /// equality.
    pub fn read_unsigned_integer(&mut self) -> Result<UnsignedInteger<'a>, Error> {
        unsigned_integer(self.read_tlv(tag::INTEGER)?)
    }

    /// Reads an `OCTET STRING`.
    #[inline]
    pub fn read_octet_string(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::OCTET_STRING)
    }

    /// Reads an `OBJECT IDENTIFIER`, whatever the size of its arcs.
    #[inline]
    pub fn read_oid(&mut self) -> Result<Oid<'a>, Error> {
        Oid::from_body(self.read_tlv(tag::OID)?)
    }

    /// Reads a `NULL`.
    pub fn read_null(&mut self) -> Result<(), Error> {
        if self.read_tlv(tag::NULL)?.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// Reads a `BIT STRING`, returning its bits. Only the common case of zero
    /// unused bits is supported.
    pub fn read_bit_string(&mut self) -> Result<&'a [u8], Error> {
        self.read_implicit_bits(tag::BIT_STRING)
    }

    /// Reads an octet-aligned BIT STRING under the supplied tag.
    pub(crate) fn read_implicit_bits(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        match self.read_tlv(tag)?.split_first() {
            Some((0, rest)) => Ok(rest),
            _ => Err(Error::Malformed),
        }
    }

    /// Reads a `BOOLEAN`.
    pub fn read_boolean(&mut self) -> Result<bool, Error> {
        match self.read_tlv(tag::BOOLEAN)? {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(Error::Malformed),
        }
    }

    /// Returns the tag of the next value without consuming it, or `None` at end
    /// of input. Useful for optional / `DEFAULT` fields.
    ///
    /// This is the raw identifier octet; the high-tag-number form
    /// (`tag & 0x1f == 0x1f`, X.690 §8.1.2.4) is not decoded here - it simply
    /// will not match any tag this crate looks for, and the subsequent read
    /// rejects it.
    #[inline]
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// Reads a single element with a short tag.
    pub fn read_element(&mut self) -> Result<DerElement<'a>, Error> {
        let start = self.data;
        self.read_tag()?;
        self.finish_element(start)
    }

    fn finish_element(&mut self, start: &'a [u8]) -> Result<DerElement<'a>, Error> {
        let tag = &start[..start.len() - self.data.len()];
        let len = self.read_length()?;
        let body = self.take(len)?;
        Ok(DerElement {
            encoded: &start[..start.len() - self.data.len()],
            tag,
            body,
        })
    }

    /// What has not been read yet.
    pub fn remaining(&self) -> &'a [u8] {
        self.data
    }

    /// [`read_element`](Self::read_element) for a type that is not known here, such as the
    /// value of an `otherName` or the parameters of an algorithm. So its tag number can be
    /// 31 or more, in as many octets as it takes and no more (X.690 §8.1.2.4).
    pub fn read_unknown(&mut self) -> Result<DerElement<'a>, Error> {
        let start = self.data;
        if self.peek_tag().is_some_and(|tag| tag & 0x1f == 0x1f) {
            self.read_u8()?;
            let mut octet = self.read_u8()?;
            // A leading zero, or a number that fits the first octet.
            if octet == 0x80 || octet < 0x1f {
                return Err(Error::Malformed);
            }
            while octet & 0x80 != 0 {
                octet = self.read_u8()?;
            }
        } else {
            self.read_tag()?;
        }
        self.finish_element(start)
    }

    /// Succeeds only if all input has been consumed.
    #[inline]
    pub fn finish(self) -> Result<(), Error> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }
}

/// Whether `body`, the contents of a `BIT STRING` with its count of unused bits,
/// is the one encoding DER has for these bits.
pub fn is_canonical_bit_string(body: &[u8]) -> bool {
    match body {
        [0, ..] => true,
        [unused @ 1..=7, .., last] => last & ((1 << unused) - 1) == 0,
        _ => false,
    }
}

/// An unsigned big-endian value without its leading zeros. Zero keeps one octet, and an
/// empty input is zero. This makes a value canonical and checks nothing.
pub fn integer_magnitude(bytes: &[u8]) -> &[u8] {
    match unsigned_magnitude(bytes).0 {
        [] => &[0],
        magnitude => magnitude,
    }
}

/// Returns the unpadded magnitude and bit length of a public big-endian value.
pub(crate) fn unsigned_magnitude(bytes: &[u8]) -> (&[u8], usize) {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    let magnitude = &bytes[start..];
    let bits = magnitude.first().map_or(0, |top| {
        (magnitude.len() - 1)
            .saturating_mul(8)
            .saturating_add(8 - top.leading_zeros() as usize)
    });
    (magnitude, bits)
}

/// Checks the body of an INTEGER as [`Reader::read_unsigned_integer`] does, for whoever
/// has read it already. Its sign octet stays.
pub fn unsigned_integer(body: &[u8]) -> Result<UnsignedInteger<'_>, Error> {
    match body {
        [] | [0, 0..=127, ..] | [128..=255, ..] => Err(Error::Malformed),
        _ => Ok(UnsignedInteger(body)),
    }
}

/// The value of `body`, the contents of a nonnegative INTEGER, or `None` if it does not
/// fit. What is no DER is an error, so a caller can take a large value for a limit or for
/// a fault of its own.
pub fn unsigned_u32(body: &[u8]) -> Result<Option<u32>, Error> {
    Ok(unsigned_integer(body)?.as_u32())
}

/// A complete TLV. Only the framing has been checked.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DerElement<'a> {
    encoded: &'a [u8],
    tag: &'a [u8],
    body: &'a [u8],
}
impl core::fmt::Debug for DerElement<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerElement").finish_non_exhaustive()
    }
}
impl<'a> DerElement<'a> {
    /// Requires exactly one complete element, including for high tag numbers.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(der);
        let element = r.read_unknown()?;
        r.finish()?;
        Ok(element)
    }
    /// All identifier octets.
    pub const fn tag(self) -> &'a [u8] {
        self.tag
    }
    /// Contents without the header.
    pub const fn body(self) -> &'a [u8] {
        self.body
    }
    /// The entire encoding, including the header.
    pub const fn encoded(self) -> &'a [u8] {
        self.encoded
    }
    /// First identifier octet and contents. After Reader::read_element this octet is the full tag.
    pub const fn parts(self) -> (u8, &'a [u8]) {
        (self.tag[0], self.body)
    }
}

/// A canonical nonnegative DER INTEGER.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnsignedInteger<'a>(&'a [u8]);
impl core::fmt::Debug for UnsignedInteger<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnsignedInteger").finish_non_exhaustive()
    }
}
impl<'a> UnsignedInteger<'a> {
    /// Contents including any required sign octet.
    pub const fn body(self) -> &'a [u8] {
        self.0
    }
    /// Magnitude without sign padding. Zero keeps one octet.
    pub fn magnitude(self) -> &'a [u8] {
        match self.0 {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => self.0,
        }
    }
    /// Number of significant bits.
    pub fn bit_len(self) -> usize {
        unsigned_magnitude(self.0).1
    }
    /// Converts values up to and including u32::MAX.
    pub fn as_u32(self) -> Option<u32> {
        let bytes = self.magnitude();
        (bytes.len() <= 4).then(|| bytes.iter().fold(0, |n, &b| (n << 8) | u32::from(b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn debug_omits_the_unread_key() {
        let key = encode_octet_string(b"private");
        let der = encode_sequence(&[encode_integer(&[0]), key].concat());
        let mut fields = Reader::only_sequence(&der).unwrap();
        fields.read_unsigned_integer().unwrap().body();
        assert_eq!(alloc::format!("{fields:?}"), "Reader { .. }");
    }

    #[test]
    fn high_context_number_requires_long_form() {
        assert!(tag::ShortTag::new(31).is_none());
        assert_eq!(tag::context::<30>(), 0xbe);
        assert_eq!(tag::context_primitive::<30>(), 0x9e);
    }

    #[test]
    fn enumerated_status_range() {
        for value in [0, 127] {
            let value = SmallCode::new(value).unwrap();
            let der = encode_enumerated(value);
            assert_eq!(Reader::new(&der).read_enumerated(), Ok(value));
        }
        assert!(SmallCode::new(128).is_none());
        for body in [&[][..], &[0, 1], &[128]] {
            let der = encode_tlv(tag::ENUMERATED, body);
            assert!(Reader::new(&der).read_enumerated().is_err());
        }
    }

    #[test]
    fn roundtrip_sequence_of_integers() {
        let seq =
            encode_sequence(&[encode_integer(&[1]), encode_integer(&[0x01, 0x00, 0x01])].concat());
        // SEQUENCE { INTEGER 1, INTEGER 65537 }
        assert_eq!(
            seq,
            vec![0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01]
        );

        let mut r = Reader::new(&seq);
        let mut inner = r.read_sequence().unwrap();
        assert_eq!(inner.read_integer_body().unwrap(), &[0x01]);
        assert_eq!(inner.read_integer_body().unwrap(), &[0x01, 0x00, 0x01]);
        inner.finish().unwrap();
        r.finish().unwrap();
    }

    #[test]
    fn integer_high_bit_gets_zero_prefix() {
        // 0x80 has its top bit set, so DER prepends 0x00 to keep it positive.
        assert_eq!(encode_integer(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        // Leading zeros are stripped.
        assert_eq!(encode_integer(&[0x00, 0x00, 0x2a]), vec![0x02, 0x01, 0x2a]);
    }

    /// Where the type is unknown a high tag number is one element like any other,
    /// in its one encoding.
    #[test]
    fn reads_an_element_of_any_tag() {
        for good in [
            &[0x05u8, 0][..],
            &[0x9f, 0x1f, 0],
            &[0xbf, 0x81, 0x00, 2, 5, 0],
        ] {
            let mut r = Reader::new(good);
            assert_eq!(
                r.read_unknown().map(crate::der::DerElement::encoded),
                Ok(good),
                "{good:02x?}"
            );
            assert!(r.is_empty());
        }
        for bad in [
            &[][..],
            &[0x00, 0],
            &[0x9f],
            &[0x9f, 0x1e, 0],
            &[0x9f, 0x80, 0x1f, 0],
            &[0x9f, 0x81],
            &[0x9f, 0x1f],
            &[0x9f, 0x1f, 1],
            &[0x9f, 0x1f, 0x80, 0, 0],
        ] {
            assert!(Reader::new(bad).read_unknown().is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn long_form_length() {
        let content = vec![0xabu8; 200];
        let tlv = encode_octet_string(&content);
        // 200 = 0xC8 needs long form: 0x81 0xC8.
        assert_eq!(&tlv[..2], &[0x04, 0x81]);
        assert_eq!(tlv[2], 200);
        let mut r = Reader::new(&tlv);
        assert_eq!(r.read_octet_string().unwrap(), &content[..]);
    }

    #[test]
    fn rejects_non_minimal_long_form_length() {
        // X.690 §8.1.3.5 / DER §10.1: a long-form length whose leading length
        // octet is 0x00 is non-canonical. `0x04 0x82 0x00 0xFF` encodes length
        // 255 in two octets when `0x81 0xFF` is the only valid form - reject it.
        assert_eq!(
            Reader::new(&[0x04, 0x82, 0x00, 0xFF]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // The canonical `0x81 0xFF` form for the same length is accepted.
        let content = vec![0xabu8; 255];
        let mut tlv = vec![0x04, 0x81, 0xFF];
        tlv.extend_from_slice(&content);
        assert_eq!(Reader::new(&tlv).read_octet_string().unwrap(), &content[..]);
        // A long form encoding a value that fits in short form is still
        // rejected (existing rule, unchanged): `0x81 0x7F`.
        assert_eq!(
            Reader::new(&[0x04, 0x81, 0x7F]).read_octet_string(),
            Err(Error::InvalidLength)
        );
    }

    /// X.690 §8.1.3 / §10.1: the only length forms DER permits are the short
    /// form and a minimal definite long form. Everything else - the
    /// indefinite marker `0x80`, the reserved `0xFF`, more length octets than
    /// `usize` can hold, and a length that overruns the enclosing element -
    /// must be an error, never a panic or a silent re-slice.
    #[test]
    fn rejects_indefinite_reserved_and_oversized_lengths() {
        // Indefinite form (BER only).
        assert_eq!(
            Reader::new(&[0x30, 0x80, 0x00, 0x00])
                .read_sequence()
                .map(|_| ()),
            Err(Error::InvalidLength)
        );
        // 0xFF is reserved for future extension.
        assert_eq!(
            Reader::new(&[0x04, 0xff, 0x00]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // Nine length octets never fit a usize.
        assert_eq!(
            Reader::new(&[0x04, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9]).read_octet_string(),
            Err(Error::InvalidLength)
        );
        // Four length octets encoding 2^32 − 1: representable (on every
        // target), but far past the end of the input - no overflow, just
        // truncation.
        assert_eq!(
            Reader::new(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]).read_octet_string(),
            Err(Error::Truncated)
        );
        // Eight length octets of 0xFF: either too wide for the target's
        // usize (32-bit) or a length beyond the buffer (64-bit); both are
        // errors and neither wraps.
        let huge = [0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            Reader::new(&huge).read_octet_string(),
            Err(Error::InvalidLength) | Err(Error::Truncated)
        ));
        // An inner element may not extend past its enclosing SEQUENCE: the
        // OCTET STRING claims 5 octets, the SEQUENCE only holds 3.
        let mut inner = Reader::new(&[0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00])
            .read_sequence()
            .unwrap();
        assert_eq!(inner.read_octet_string(), Err(Error::Truncated));
    }

    /// X.690 §8.3 (INTEGER), §8.2 / §11.1 (BOOLEAN), §8.8 (NULL), §8.6 (BIT
    /// STRING) canonical-form rules on the strict readers.
    #[test]
    fn framed_views() {
        let e = DerElement::from_der(&[0x9f, 31, 1, 7]).unwrap();
        assert_eq!(e.tag(), &[0x9f, 31]);
        assert_eq!(e.body(), &[7]);
        assert!(DerElement::from_der(&[5, 0, 5, 0]).is_err());
        let n = unsigned_integer(&[0, 128]).unwrap();
        assert_eq!(n.magnitude(), &[128]);
        assert_eq!(n.bit_len(), 8);
        assert_eq!(unsigned_u32(&[1, 0, 0, 0, 0]), Ok(None));
        assert_eq!(unsigned_u32(&[0, 0]), Err(Error::Malformed));
    }
    #[test]
    fn rejects_non_canonical_primitive_values() {
        // INTEGER: empty, negative, and non-minimal leading zero all fail the
        // unsigned reader; a needed leading zero and plain zero pass.
        for bad in [
            &[0x02u8, 0x00][..],
            &[0x02, 0x01, 0x80],
            &[0x02, 0x02, 0x00, 0x7f],
        ] {
            assert_eq!(
                Reader::new(bad)
                    .read_unsigned_integer()
                    .map(crate::der::UnsignedInteger::body),
                Err(Error::Malformed),
                "{bad:02x?}"
            );
        }
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0x00, 0x80])
                .read_unsigned_integer()
                .unwrap()
                .body(),
            &[0x00, 0x80]
        );
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x00])
                .read_unsigned_integer()
                .unwrap()
                .body(),
            &[0x00]
        );
        // BOOLEAN: DER TRUE is exactly 0xFF; any other non-zero octet, or a
        // multi-octet body, is rejected.
        assert_eq!(Reader::new(&[0x01, 0x01, 0xff]).read_boolean(), Ok(true));
        assert_eq!(Reader::new(&[0x01, 0x01, 0x00]).read_boolean(), Ok(false));
        for bad in [
            &[0x01u8, 0x01, 0x01][..],
            &[0x01, 0x02, 0x00, 0x00],
            &[0x01, 0x00],
        ] {
            assert_eq!(
                Reader::new(bad).read_boolean(),
                Err(Error::Malformed),
                "{bad:02x?}"
            );
        }
        // NULL carries no content.
        assert_eq!(
            Reader::new(&[0x05, 0x01, 0x00]).read_null(),
            Err(Error::Malformed)
        );
        // BIT STRING: the unused-bits octet is mandatory, and this reader only
        // accepts zero unused bits (all key / signature uses).
        assert_eq!(
            Reader::new(&[0x03, 0x00]).read_bit_string(),
            Err(Error::Malformed)
        );
        assert_eq!(
            Reader::new(&[0x03, 0x02, 0x01, 0xfe]).read_bit_string(),
            Err(Error::Malformed)
        );
    }

    /// Nobody gets an identifier from here that is not in its one encoding.
    #[test]
    fn an_identifier_is_checked_as_it_is_read() {
        let read = |body: &[u8]| {
            Reader::new(&encode_tlv(tag::OID, body))
                .read_oid()
                .map(drop)
        };
        assert_eq!(read(&[0x2a, 3]), Ok(()));
        for body in [&[][..], &[0x2a, 0x80, 1], &[0x2a, 0x86]] {
            assert_eq!(read(body), Err(Error::Malformed), "{body:02x?}");
        }
    }

    #[test]
    fn rejects_malformed() {
        // Truncated: claims 5 bytes but only 2 follow.
        assert_eq!(
            Reader::new(&[0x04, 0x05, 0x01, 0x02]).read_octet_string(),
            Err(Error::Truncated)
        );
        // Wrong tag.
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x01]).read_octet_string(),
            Err(Error::UnexpectedTag {
                expected: tag::OCTET_STRING,
                found: tag::INTEGER
            })
        );
        // Trailing data.
        let mut r = Reader::new(&[0x02, 0x01, 0x01, 0xff]);
        r.read_integer_body().unwrap();
        assert_eq!(r.finish(), Err(Error::TrailingData));
    }

    #[test]
    fn bit_string_and_null() {
        let bs = encode_bit_string(&[0xde, 0xad]);
        assert_eq!(bs, vec![0x03, 0x03, 0x00, 0xde, 0xad]);
        assert_eq!(Reader::new(&bs).read_bit_string().unwrap(), &[0xde, 0xad]);

        let n = encode_null();
        assert_eq!(n, vec![0x05, 0x00]);
        Reader::new(&n).read_null().unwrap();
    }

    #[test]
    fn rejects_reserved_universal_tags() {
        for tag in [0, 15, 0x20, 0x2f] {
            assert_eq!(
                Reader::new(&[tag, 0])
                    .read_element()
                    .map(crate::der::DerElement::encoded),
                Err(Error::Malformed)
            );
            assert!(Reader::new(&[tag | 0x80, 0]).read_element().is_ok());
        }
    }

    /// X.690 §8.1.2.4: an identifier octet with the low five bits all set
    /// introduces the high-tag-number form, where the tag number continues in
    /// further octets. This reader models a tag as one byte, so accepting the
    /// form would make it read the first continuation octet as the LENGTH and
    /// carve a *different* element than a conformant parser - and
    /// `read_element` is what scopes the bytes a signature covers. Reject it.
    #[test]
    fn rejects_high_tag_number_form() {
        // `[0x3f, 0x81, 0x00, ...]`: conformant readers see tag number 128 with
        // length 4; this reader would see length 0x81 -> 0x00 (long form).
        // Either way, the two disagree, so it must not be parsed at all.
        let ambiguous: &[u8] = &[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01, 0xff];
        assert_eq!(
            Reader::new(ambiguous)
                .read_element()
                .map(crate::der::DerElement::parts),
            Err(Error::Malformed)
        );
        assert_eq!(
            Reader::new(ambiguous)
                .read_element()
                .map(crate::der::DerElement::encoded),
            Err(Error::Malformed)
        );
        assert_eq!(
            Reader::new(ambiguous).read_tlv(tag::SEQUENCE),
            Err(Error::Malformed)
        );

        // Every class/constructedness combination of the form is rejected.
        for tag in [0x1fu8, 0x3f, 0x5f, 0x7f, 0x9f, 0xbf, 0xdf, 0xff] {
            let buf = [tag, 0x01, 0x00, 0x00];
            assert_eq!(
                Reader::new(&buf)
                    .read_element()
                    .map(crate::der::DerElement::parts),
                Err(Error::Malformed),
                "tag {tag:#04x}"
            );
        }

        // A high-tag element nested inside a SEQUENCE is rejected too, rather
        // than silently mis-slicing the members.
        let seq = encode_sequence(&[0x3f, 0x81, 0x00, 0x02, 0x01, 0x01]);
        let mut r = Reader::new(&seq).read_sequence().unwrap();
        assert_eq!(
            r.read_element().map(crate::der::DerElement::encoded),
            Err(Error::Malformed)
        );

        // Low-tag-number tags are unaffected.
        let ok = encode_integer(&[0x2a]);
        assert_eq!(
            Reader::new(&ok).read_element().unwrap().parts(),
            (tag::INTEGER, &[0x2a][..])
        );
        assert_eq!(Reader::new(&ok).read_element().unwrap().encoded(), &ok[..]);
    }
}

#[test]
fn nested_sequence_positions_include_headers() {
    let bytes = [0x30, 7, 0x30, 3, 2, 1, 4, 5, 0];
    let mut seq = Reader::only_sequence(&bytes).unwrap();
    assert_eq!(seq.position(), 2);
    let mut inner = seq.read_sequence().unwrap();
    assert_eq!(inner.position(), 4);
    assert_eq!(inner.read_integer_body().unwrap(), [4]);
    assert_eq!(inner.position(), 7);
    assert_eq!(seq.position(), 7);
}
