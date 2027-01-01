use super::{Error, Fault, Oid, SmallCode, UnsignedInteger, tag};

/// A cursor that reads DER values from a borrowed byte slice.
#[derive(Clone)]
pub struct Reader<'a> {
    end: usize,
    // Keep key framing failures relative to the outer document, including
    // algorithm parameters and embedded SEC 1 and PKCS#1 values. Other
    // document grammars supply their own field context.
    pub(super) key: bool,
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
            key: false,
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
        Self::new(bytes).into_sequence()
    }

    pub(crate) fn key(data: &'a [u8]) -> Self {
        Self {
            key: true,
            ..Self::new(data)
        }
    }

    pub(crate) fn at(data: &'a [u8], position: usize, key: bool) -> Self {
        Self {
            end: position + data.len(),
            data,
            key,
        }
    }

    pub(crate) fn into_sequence(self) -> Result<Self, Error> {
        let mut outer = self;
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
        if tag::Tag::new(tag).is_none() {
            let fault = if tag & 31 == 31 {
                Fault::HighTag
            } else {
                Fault::ReservedTag
            };
            return Err(Error::At {
                position: self.position() - 1,
                expected: None,
                fault,
            });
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
        let contents = self.read_nested(tag)?;
        let mut elements = contents.clone();
        let mut previous: &[u8] = &[];
        while !elements.is_empty() {
            let position = elements.position();
            let current = elements.read_unknown()?.encoded();
            if current < previous {
                return Err(Error::invalid(position, tag, Fault::SetOrder));
            }
            previous = current;
        }
        Ok(contents)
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
        let position = self.position();
        self.tlv(expected_tag)
            .map_err(|error| self.locate(error, position, Some(expected_tag)))
    }

    fn locate(&self, error: Error, position: usize, expected: Option<u8>) -> Error {
        let fault = match error {
            Error::At { fault, .. } => fault,
            _ if !self.key => return error,
            Error::UnexpectedTag { found, .. } => Fault::UnexpectedTag(found),
            Error::Truncated => Fault::Truncated,
            Error::InvalidLength => Fault::InvalidLength,
            Error::Malformed => Fault::Contents,
            _ => return error,
        };
        Error::At {
            position,
            expected,
            fault,
        }
    }

    fn tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], Error> {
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
        self.read_nested(tag::SEQUENCE)
    }

    pub(crate) fn read_nested(&mut self, tag: u8) -> Result<Self, Error> {
        let data = self.read_tlv(tag)?;
        Ok(Reader {
            data,
            end: self.position(),
            key: self.key,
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
        let position = self.position();
        super::unsigned_at(self.read_tlv(tag::INTEGER)?, position)
    }

    /// Reads an `OCTET STRING`.
    #[inline]
    pub fn read_octet_string(&mut self) -> Result<&'a [u8], Error> {
        self.read_tlv(tag::OCTET_STRING)
    }

    /// Reads an `OBJECT IDENTIFIER`, whatever the size of its arcs.
    #[inline]
    pub fn read_oid(&mut self) -> Result<Oid<'a>, Error> {
        let position = self.position();
        Oid::from_body(self.read_tlv(tag::OID)?)
            .map_err(|e| self.locate(e, position, Some(tag::OID)))
    }

    /// Reads a `NULL`.
    pub fn read_null(&mut self) -> Result<(), Error> {
        let position = self.position();
        if self.read_tlv(tag::NULL)?.is_empty() {
            Ok(())
        } else {
            Err(self.locate(Error::Malformed, position, Some(tag::NULL)))
        }
    }

    /// Reads a `BIT STRING`, returning its bits. Only the common case of zero
    /// unused bits is supported.
    pub fn read_bit_string(&mut self) -> Result<&'a [u8], Error> {
        self.read_implicit_bits(tag::BIT_STRING)
    }

    /// Reads an octet-aligned BIT STRING under the supplied tag.
    pub(crate) fn read_implicit_bits(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let position = self.position();
        match self.read_tlv(tag)?.split_first() {
            Some((0, rest)) => Ok(rest),
            _ => Err(self.locate(Error::Malformed, position, Some(tag))),
        }
    }

    /// Reads a `BOOLEAN`.
    pub fn read_boolean(&mut self) -> Result<bool, Error> {
        let position = self.position();
        match self.read_tlv(tag::BOOLEAN)? {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(Error::invalid(position, tag::BOOLEAN, Fault::Boolean)),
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
        self.element(false)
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
        self.element(true)
    }

    fn element(&mut self, high: bool) -> Result<DerElement<'a>, Error> {
        let position = self.position();
        self.any_tlv(high)
            .map_err(|e| self.locate(e, position, None))
    }

    fn any_tlv(&mut self, high: bool) -> Result<DerElement<'a>, Error> {
        let start = self.data;
        if high && self.peek_tag().is_some_and(|tag| tag & 0x1f == 0x1f) {
            self.read_u8()?;
            let mut octet = self.read_u8()?;
            // A leading zero, or a number that fits the first octet.
            if octet == 0x80 || octet < 0x1f {
                return Err(Error::At {
                    position: self.position() - 2,
                    expected: None,
                    fault: Fault::HighTag,
                });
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
            if self.key {
                return Err(Error::trailing(self.position()));
            }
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
