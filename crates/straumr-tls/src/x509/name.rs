//! X.509 distinguished names (a small, common subset of RDNSequence).

use alloc::string::String;
use alloc::vec::Vec;

use super::{Error, oid};
use crate::der::{
    Reader, encode_sequence, encode_string, encode_tlv, is_canonical_bit_string, oid_tlv,
    parse_oid, tag,
};

/// A distinguished name with the most common attributes. Encodes/decodes as an
/// X.501 `RDNSequence` (one single-valued RDN per present attribute).
///
/// Read from a certificate, a request or a CRL it is a view that leaves out
/// every other attribute. Such a name is refused as [`Error::UnsupportedName`]
/// if an attribute not listed here has a value that is no string, but for an
/// `x500UniqueIdentifier`, which can be a BIT STRING.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DistinguishedName {
    /// `countryName` (C).
    pub country: Option<String>,
    /// `organizationName` (O).
    pub organization: Option<String>,
    /// `organizationalUnitName` (OU).
    pub organizational_unit: Option<String>,
    /// `commonName` (CN).
    pub common_name: Option<String>,
    /// PKCS#9 `emailAddress` (RFC 5280 §4.1.2.6 legacy attribute; encoded
    /// as an IA5String and placed last, after the CN).
    pub email_address: Option<String>,
}

impl DistinguishedName {
    /// An empty name.
    pub fn new() -> Self {
        Self::default()
    }

    /// A name with only a common name set.
    pub fn common_name(cn: &str) -> Self {
        DistinguishedName {
            common_name: Some(String::from(cn)),
            ..Self::default()
        }
    }

    /// Builder setter for the organization.
    pub fn with_organization(mut self, o: &str) -> Self {
        self.organization = Some(String::from(o));
        self
    }

    /// Builder setter for the country.
    pub fn with_country(mut self, c: &str) -> Self {
        self.country = Some(String::from(c));
        self
    }

    /// Builder setter for the organizational unit.
    pub fn with_organizational_unit(mut self, ou: &str) -> Self {
        self.organizational_unit = Some(String::from(ou));
        self
    }

    /// Builder setter for the PKCS#9 `emailAddress` attribute.
    pub fn with_email_address(mut self, email: &str) -> Self {
        self.email_address = Some(String::from(email));
        self
    }

    /// Encodes the name as a DER `RDNSequence` (`SEQUENCE OF RelativeDistinguishedName`).
    pub(crate) fn to_der(&self) -> Vec<u8> {
        let mut rdns = Vec::new();
        // Conventional ordering: C, O, OU, CN.
        if let Some(c) = &self.country {
            rdns.extend_from_slice(&rdn(oid::COUNTRY, tag::PRINTABLE_STRING, c));
        }
        if let Some(o) = &self.organization {
            rdns.extend_from_slice(&rdn(oid::ORGANIZATION, tag::UTF8_STRING, o));
        }
        if let Some(ou) = &self.organizational_unit {
            rdns.extend_from_slice(&rdn(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, ou));
        }
        if let Some(cn) = &self.common_name {
            rdns.extend_from_slice(&rdn(oid::COMMON_NAME, tag::UTF8_STRING, cn));
        }
        if let Some(email) = &self.email_address {
            rdns.extend_from_slice(&rdn(oid::EMAIL_ADDRESS, tag::IA5_STRING, email));
        }
        encode_sequence(&rdns)
    }

    /// [`Self::to_der`] for a name that is going to be signed. Readers refuse
    /// some that the fields can hold, this crate's own among them: a control
    /// character, or one beyond ASCII in the country or the e-mail address.
    pub(crate) fn to_signable_der(&self) -> Result<Vec<u8>, Error> {
        let der = self.to_der();
        Self::skip(&mut Reader::new(&der))?;
        Ok(der)
    }

    /// Reads one `Name` (`RDNSequence`) from `reader`.
    pub(crate) fn decode(reader: &mut Reader) -> Result<Self, Error> {
        Self::decode_with_emails(reader, |_| {})
    }

    /// A constrained subject needs every emailAddress, including ones
    /// overwritten in the single display field.
    pub(crate) fn decode_with_emails(
        reader: &mut Reader,
        mut email: impl FnMut(&str),
    ) -> Result<Self, Error> {
        let mut dn = DistinguishedName::default();
        walk(reader, |oid, tag, value| {
            let field = match oid {
                oid::COMMON_NAME => &mut dn.common_name,
                oid::ORGANIZATION => &mut dn.organization,
                oid::ORGANIZATIONAL_UNIT => &mut dn.organizational_unit,
                oid::COUNTRY => &mut dn.country,
                oid::EMAIL_ADDRESS => &mut dn.email_address,
                // Not shown.
                _ => return Ok(()),
            };
            let text = decode_directory_string(tag, value)?;
            if oid == oid::EMAIL_ADDRESS {
                email(&text);
            }
            *field = Some(text);
            Ok(())
        })?;
        Ok(dn)
    }

    /// Reads past one `Name` with the checks of [`Self::decode`], for whoever
    /// only has to refuse a malformed one.
    pub(crate) fn skip(reader: &mut Reader) -> Result<(), Error> {
        walk(reader, |_, _, _| Ok(()))
    }
}

/// Reads one `Name` and hands the type, tag and contents of each attribute to
/// `f` once they are checked.
fn walk(
    reader: &mut Reader,
    mut f: impl FnMut(&[u64], u8, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = reader.read_sequence()?;
    while !seq.is_empty() {
        // RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
        // AttributeTypeAndValue. Every one of them counts: dropping some would
        // make two differently named certificates look the same.
        let mut set = seq.read_set_of()?;
        if set.is_empty() {
            return Err(Error::Malformed);
        }
        while !set.is_empty() {
            let mut atv = set.read_sequence()?;
            let oid = parse_oid(atv.read_oid()?)?;
            let (tag, value) = atv.read_any()?;
            // Strict DER: exactly `SEQUENCE { type, value }`.
            atv.finish()?;
            match ValueKind::of(&oid, tag)? {
                ValueKind::Text => check_text(tag, value)?,
                ValueKind::Bits if is_canonical_bit_string(value) => {}
                ValueKind::Bits => return Err(Error::Malformed),
            }
            f(&oid, tag, value)?;
        }
    }
    Ok(())
}

/// Control characters have no place in a name. They allow spoofing and log
/// injection where it is shown. Issuer and subject are linked by their raw
/// bytes and do not depend on this.
fn check_text(tag: u8, value: &[u8]) -> Result<(), Error> {
    let mut control = false;
    if matches!(
        tag,
        tag::UTF8_STRING | tag::PRINTABLE_STRING | tag::IA5_STRING
    ) && value.is_ascii()
    {
        // ASCII is valid UTF-8, and its control characters
        // (`char::is_control`, category Cc) are C0 and DEL.
        control = value.iter().any(|&b| b < 0x20 || b == 0x7f);
    } else {
        for_each_directory_char(tag, value, |c| control |= c.is_control())?;
    }
    if control {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// What an attribute value is by its attribute and its tag.
///
/// Names are compared, for constraints and to find the CRLs of an issuer, so a
/// value is read only if it is known when two are equal. Strings are prepared
/// as text. An `x500UniqueIdentifier` is a BIT STRING, equal if its bits are,
/// for which DER has one encoding. Some issuers put a string there, which
/// is text then. Of any other type it is not known, and passing over the
/// value could miss a CRL.
#[derive(Clone, Copy)]
enum ValueKind {
    Text,
    Bits,
}

impl ValueKind {
    fn of(oid: &[u64], tag: u8) -> Result<Self, Error> {
        match (oid, tag) {
            (
                _,
                tag::UTF8_STRING
                | tag::PRINTABLE_STRING
                | tag::IA5_STRING
                | TAG_TELETEX
                | TAG_BMP
                | TAG_UNIVERSAL,
            ) => Ok(Self::Text),
            (oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING) => Ok(Self::Bits),
            // These are strings by their definition.
            (
                oid::COMMON_NAME
                | oid::ORGANIZATION
                | oid::ORGANIZATIONAL_UNIT
                | oid::COUNTRY
                | oid::EMAIL_ADDRESS,
                _,
            ) => Err(Error::Malformed),
            _ => Err(Error::UnsupportedName),
        }
    }
}

/// An attribute value to compare with others of its attribute.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NameValue<'a> {
    Text(String),
    /// The contents of a BIT STRING, unused bits included.
    Bits(&'a [u8]),
}

impl<'a> NameValue<'a> {
    pub(crate) fn decode(oid: &[u8], tag: u8, value: &'a [u8]) -> Result<Self, Error> {
        Ok(match ValueKind::of(&parse_oid(oid)?, tag)? {
            ValueKind::Text => Self::Text(decode_directory_string(tag, value)?),
            ValueKind::Bits => Self::Bits(value),
        })
    }
}

#[cfg(test)]
fn email_addresses_in_name(name_der: &[u8]) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let mut reader = Reader::new(name_der);
    DistinguishedName::decode_with_emails(&mut reader, |s| out.push(String::from(s)))?;
    reader.finish()?;
    Ok(out)
}

/// `TeletexString` / `T61String` tag.
const TAG_TELETEX: u8 = 0x14;
/// `BMPString` (UTF-16BE) tag.
const TAG_BMP: u8 = 0x1e;
/// `UniversalString` (UTF-32BE) tag.
const TAG_UNIVERSAL: u8 = 0x1c;

/// Decodes an X.501 attribute value according to its ASN.1 string `tag`,
/// transcoding the wide string types to `String` rather than reinterpreting
/// their raw bytes as UTF-8 (which would silently mis-render and enable
/// display spoofing). Unrecognized / non-string tags are rejected.
fn decode_directory_string(tag: u8, value: &[u8]) -> Result<String, Error> {
    let mut s = String::new();
    for_each_directory_char(tag, value, |c| s.push(c))?;
    Ok(s)
}

/// The decoding behind [`decode_directory_string`]: feeds each character of
/// the attribute value to `f`, or fails on a malformed value or an
/// unaccepted tag. Shared with [`check_text`], which builds no string.
fn for_each_directory_char(tag: u8, value: &[u8], mut f: impl FnMut(char)) -> Result<(), Error> {
    match tag {
        // Both are repertoires within ASCII. A byte above it has no meaning
        // there, and one reader takes it for UTF-8 and another for Latin-1.
        // PrintableString has fewer characters still, but issuers put `*`,
        // `@`, `&` and `_` into it, which everybody reads the same way.
        tag::PRINTABLE_STRING | tag::IA5_STRING => {
            if !value.is_ascii() {
                return Err(Error::Malformed);
            }
            value.iter().for_each(|&b| f(b as char));
        }
        tag::UTF8_STRING => {
            core::str::from_utf8(value)
                .map_err(|_| Error::Malformed)?
                .chars()
                .for_each(f);
        }
        // BMPString: UTF-16BE code units. Reject odd-length bodies and any
        // ill-formed (lone-surrogate) sequence.
        TAG_BMP => {
            if !value.len().is_multiple_of(2) {
                return Err(Error::Malformed);
            }
            let units = value
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            for c in char::decode_utf16(units) {
                f(c.map_err(|_| Error::Malformed)?);
            }
        }
        // UniversalString: UTF-32BE scalar values. Reject lengths that aren't a
        // multiple of four and any value that isn't a valid Unicode scalar.
        TAG_UNIVERSAL => {
            if !value.len().is_multiple_of(4) {
                return Err(Error::Malformed);
            }
            for c in value.chunks_exact(4) {
                let cp = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
                f(char::from_u32(cp).ok_or(Error::Malformed)?);
            }
        }
        // TeletexString (T.61) has no single portable mapping; in practice CAs
        // emit Latin-1 in this slot. Decode each byte as a Latin-1 code point
        // (a lossless, unambiguous byte→scalar mapping) rather than guessing a
        // multi-byte charset or treating it as UTF-8.
        TAG_TELETEX => value.iter().for_each(|&b| f(b as char)),
        // Any other tag is not a directory string we accept.
        _ => return Err(Error::Malformed),
    }
    Ok(())
}

/// Encodes a single-attribute RDN: `SET { SEQUENCE { type OID, value } }`.
fn rdn(attr_oid: &[u64], value_tag: u8, value: &str) -> Vec<u8> {
    let atv = encode_sequence(&[oid_tlv(attr_oid), encode_string(value_tag, value)].concat());
    encode_tlv(tag::SET, &atv)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `skip` accepts exactly the names `decode` accepts and consumes the
    /// same bytes: checked on hand-built names in every string type, then on
    /// every single-byte corruption of them and a random multi-byte sweep.
    #[test]
    fn skip_agrees_with_decode() {
        fn atv(tag_byte: u8, value: &[u8]) -> Vec<u8> {
            let a =
                encode_sequence(&[oid_tlv(oid::COMMON_NAME), encode_tlv(tag_byte, value)].concat());
            encode_sequence(&encode_tlv(tag::SET, &a))
        }
        let mut names = alloc::vec![
            DistinguishedName::common_name("x")
                .with_organization("Corp")
                .with_country("FR")
                .with_organizational_unit("Unit")
                .with_email_address("a@example.com")
                .to_der(),
            atv(tag::UTF8_STRING, "h\u{e9}llo".as_bytes()),
            atv(tag::UTF8_STRING, b"bad\x01ctl"),
            atv(tag::UTF8_STRING, b"\xff\xfe"),
            atv(tag::PRINTABLE_STRING, b"ok"),
            atv(tag::IA5_STRING, b"tab\there"),
            atv(tag::IA5_STRING, "h\u{e9}".as_bytes()),
            atv(tag::PRINTABLE_STRING, "h\u{e9}".as_bytes()),
            atv(TAG_BMP, &[0x00, 0x41, 0xd8, 0x00]),
            atv(TAG_BMP, &[0x00, 0x41, 0x00]),
            atv(TAG_BMP, &[0x00, 0x41, 0x00, 0x42]),
            atv(TAG_UNIVERSAL, &[0, 0, 0, 0x41, 0, 0x11, 0, 0]),
            atv(TAG_UNIVERSAL, &[0, 0, 0, 0x41]),
            atv(TAG_TELETEX, &[0x41, 0xe9, 0x85]),
            atv(TAG_TELETEX, &[0x41, 0xe9]),
            atv(0x04, b"octets"),
            name_with(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[4, 0xa0]),
            name_with(oid::X500_UNIQUE_IDENTIFIER, 0x04, b"octets"),
            encode_sequence(&encode_tlv(tag::SET, &[])),
        ];
        names.push([names[0].clone(), alloc::vec![0x00]].concat());
        let agree = |der: &[u8]| {
            let mut a = Reader::new(der);
            let mut b = Reader::new(der);
            let d = DistinguishedName::decode(&mut a);
            let s = DistinguishedName::skip(&mut b);
            assert_eq!(d.is_ok(), s.is_ok(), "name {der:02x?}");
            if d.is_ok() {
                assert_eq!(a.is_empty(), b.is_empty());
                assert_eq!(a.read_element().ok(), b.read_element().ok());
            }
        };
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for der in &names {
            agree(der);
            for i in 0..der.len() {
                for v in [0x00u8, 0x01, 0x1f, 0x7f, 0x80, 0xff, der[i] ^ 0x20] {
                    let mut m = der.clone();
                    m[i] = v;
                    agree(&m);
                }
            }
            for _ in 0..500 {
                let mut m = der.clone();
                for _ in 0..1 + next() % 3 {
                    let i = usize::try_from(next() & usize::MAX as u64).unwrap() % m.len();
                    m[i] = next().to_le_bytes()[0];
                }
                agree(&m);
            }
        }
    }

    /// A name of one attribute.
    fn name_with(arcs: &[u64], tag_byte: u8, value: &[u8]) -> Vec<u8> {
        let atv = encode_sequence(&[oid_tlv(arcs), encode_tlv(tag_byte, value)].concat());
        encode_sequence(&encode_tlv(tag::SET, &atv))
    }

    /// Which values are read, and whose fault it is if one is not.
    #[test]
    fn values_that_are_no_strings() {
        const UID: &[u64] = &[2, 5, 4, 45];
        const PRIVATE: &[u64] = &[1, 3, 6, 1, 4, 1, 99_999, 1];
        for (arcs, tag_byte, value, expected) in [
            (UID, tag::BIT_STRING, &[0, 0x80][..], Ok(())),
            (UID, tag::BIT_STRING, &[7, 0x80], Ok(())),
            (UID, tag::BIT_STRING, &[0], Ok(())),
            (UID, tag::BIT_STRING, &[7, 0x81], Err(Error::Malformed)),
            (UID, tag::BIT_STRING, &[8, 0], Err(Error::Malformed)),
            (UID, tag::BIT_STRING, &[1], Err(Error::Malformed)),
            (UID, tag::BIT_STRING, &[], Err(Error::Malformed)),
            (UID, tag::UTF8_STRING, b"as text", Ok(())),
            (UID, tag::UTF8_STRING, b"\n", Err(Error::Malformed)),
            (UID, tag::INTEGER, &[1], Err(Error::UnsupportedName)),
            (PRIVATE, tag::UTF8_STRING, b"text", Ok(())),
            (PRIVATE, tag::UTF8_STRING, b"\xff", Err(Error::Malformed)),
            (
                PRIVATE,
                tag::BIT_STRING,
                &[0, 1],
                Err(Error::UnsupportedName),
            ),
            (PRIVATE, tag::SEQUENCE, &[], Err(Error::UnsupportedName)),
            (
                oid::COMMON_NAME,
                tag::BIT_STRING,
                &[0, 1],
                Err(Error::Malformed),
            ),
            (
                oid::EMAIL_ADDRESS,
                tag::OCTET_STRING,
                b"a@b",
                Err(Error::Malformed),
            ),
        ] {
            let der = name_with(arcs, tag_byte, value);
            let read = DistinguishedName::decode(&mut Reader::new(&der));
            // None of them is shown.
            let expected = expected.map(|()| DistinguishedName::default());
            assert_eq!(read, expected, "{arcs:?} {tag_byte:#x} {value:02x?}");
        }
    }

    /// `emailAddress` round-trips through the builder (as an IA5String,
    /// after the CN) and is picked up by the decoder; `email_addresses_in_name`
    /// sees every occurrence, in order, and ignores the other attributes.
    #[test]
    fn email_address_round_trip_and_raw_walk() {
        let dn = DistinguishedName::common_name("x")
            .with_organization("Corp")
            .with_email_address("alice@example.com");
        let der = dn.to_der();
        let decoded = DistinguishedName::decode(&mut Reader::new(&der)).unwrap();
        assert_eq!(decoded, dn);
        // Last RDN is the IA5String emailAddress.
        assert!(der.ends_with(&encode_string(tag::IA5_STRING, "alice@example.com")));
        assert_eq!(
            email_addresses_in_name(&der).unwrap(),
            alloc::vec![String::from("alice@example.com")]
        );
        // Two emailAddress RDNs: the walker keeps both.
        let two = encode_sequence(
            &[
                rdn(oid::COMMON_NAME, tag::UTF8_STRING, "x"),
                rdn(oid::EMAIL_ADDRESS, tag::IA5_STRING, "a@example.com"),
                rdn(oid::EMAIL_ADDRESS, tag::IA5_STRING, "b@example.org"),
            ]
            .concat(),
        );
        assert_eq!(
            email_addresses_in_name(&two).unwrap(),
            alloc::vec![String::from("a@example.com"), String::from("b@example.org")]
        );
        assert!(
            email_addresses_in_name(&DistinguishedName::common_name("x").to_der())
                .unwrap()
                .is_empty()
        );
        // Malformed names are refused, not read as "no addresses".
        assert!(email_addresses_in_name(&[0x30, 0x02, 0x31, 0x00]).is_err());
        assert!(email_addresses_in_name(&[0x04, 0x00]).is_err());
    }

    /// Builds a one-attribute `Name` (RDNSequence) DER whose single
    /// commonName carries `value` as a UTF8String body (verbatim bytes, so a
    /// NUL or control char survives into the encoding).
    fn name_with_cn(value: &[u8]) -> Vec<u8> {
        // commonName OID 2.5.4.3.
        let mut atv = alloc::vec![0x06u8, 0x03, 0x55, 0x04, 0x03];
        // value: UTF8String (0x0c) wrapping the raw bytes.
        atv.push(0x0c);
        atv.push(u8::try_from(value.len()).unwrap());
        atv.extend_from_slice(value);
        let atv = encode_sequence(&atv); // AttributeTypeAndValue SEQUENCE
        let set = encode_tlv(tag::SET, &atv); // RelativeDistinguishedName SET
        encode_sequence(&set) // Name SEQUENCE OF RDN
    }

    #[test]
    fn decode_accepts_clean_common_name() {
        let der = name_with_cn(b"example.com");
        let mut r = Reader::new(&der);
        let dn = DistinguishedName::decode(&mut r).unwrap();
        assert_eq!(dn.common_name.as_deref(), Some("example.com"));
    }

    /// Encodes one AttributeTypeAndValue SEQUENCE with `arcs` as the type and
    /// a UTF8String `value`.
    fn atv(arcs: &[u64], value: &str) -> Vec<u8> {
        encode_sequence(&[oid_tlv(arcs), encode_string(tag::UTF8_STRING, value)].concat())
    }

    #[test]
    fn decode_parses_multi_valued_rdn() {
        // One SET carrying two AttributeTypeAndValues (CN + O). Both must be
        // surfaced - dropping the trailing one would let two distinct names
        // render identically.
        let set = encode_tlv(
            tag::SET,
            &[atv(oid::COMMON_NAME, "leaf"), atv(oid::ORGANIZATION, "org")].concat(),
        );
        let unsorted = encode_sequence(&set);
        assert!(DistinguishedName::decode(&mut Reader::new(&unsorted)).is_err());
        let set = encode_tlv(
            tag::SET,
            &[atv(oid::ORGANIZATION, "org"), atv(oid::COMMON_NAME, "leaf")].concat(),
        );
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        let dn = DistinguishedName::decode(&mut r).unwrap();
        assert_eq!(dn.common_name.as_deref(), Some("leaf"));
        assert_eq!(dn.organization.as_deref(), Some("org"));
    }

    #[test]
    fn decode_rejects_empty_rdn_set() {
        // RelativeDistinguishedName ::= SET SIZE (1..MAX): an empty SET is
        // malformed.
        let set = encode_tlv(tag::SET, &[]);
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        assert!(DistinguishedName::decode(&mut r).is_err());
    }

    #[test]
    fn decode_rejects_trailing_bytes_inside_atv() {
        // An AttributeTypeAndValue with trailing garbage after the value must
        // be rejected, not silently accepted.
        let mut inner = [oid_tlv(oid::COMMON_NAME), encode_string(0x0c, "x")].concat();
        inner.push(0x00); // trailing junk inside the ATV SEQUENCE
        let set = encode_tlv(tag::SET, &encode_sequence(&inner));
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        assert!(DistinguishedName::decode(&mut r).is_err());
    }

    /// Builds a one-attribute commonName `Name` whose value carries the raw
    /// `body` under the given ASN.1 string `tag`.
    fn name_with_cn_tag(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut atv = alloc::vec![0x06u8, 0x03, 0x55, 0x04, 0x03];
        atv.push(tag);
        atv.push(u8::try_from(body.len()).unwrap());
        atv.extend_from_slice(body);
        let atv = encode_sequence(&atv);
        let set = encode_tlv(crate::der::tag::SET, &atv);
        encode_sequence(&set)
    }

    #[test]
    fn decode_transcodes_bmp_string() {
        // BMPString (0x1e) = UTF-16BE. "Aé" = 0x0041 0x00E9.
        let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00, 0xE9]);
        let mut r = Reader::new(&der);
        let dn = DistinguishedName::decode(&mut r).unwrap();
        assert_eq!(dn.common_name.as_deref(), Some("Aé"));
    }

    #[test]
    fn decode_transcodes_universal_string() {
        // UniversalString (0x1c) = UTF-32BE. "A" = 0x00000041.
        let der = name_with_cn_tag(0x1c, &[0x00, 0x00, 0x00, 0x41]);
        let mut r = Reader::new(&der);
        let dn = DistinguishedName::decode(&mut r).unwrap();
        assert_eq!(dn.common_name.as_deref(), Some("A"));
    }

    #[test]
    fn decode_teletex_as_latin1() {
        // TeletexString (0x14): byte 0xE9 is Latin-1 'é'.
        let der = name_with_cn_tag(0x14, &[0x41, 0xE9]);
        let mut r = Reader::new(&der);
        let dn = DistinguishedName::decode(&mut r).unwrap();
        assert_eq!(dn.common_name.as_deref(), Some("Aé"));
    }

    /// The bytes of `é` in UTF-8 are two characters in Latin-1. In a string of
    /// ASCII they are neither.
    #[test]
    fn decode_rejects_bytes_beyond_ascii_in_ascii_strings() {
        for (tag, body, name) in [
            (0x0c, "Aé".as_bytes(), Some("Aé")),
            (0x13, "Aé".as_bytes(), None),
            (0x16, "Aé".as_bytes(), None),
            (0x16, b"A\xe9", None),
            (0x13, b"*.a_b & c@d", Some("*.a_b & c@d")),
        ] {
            let der = name_with_cn_tag(tag, body);
            let dn = DistinguishedName::decode(&mut Reader::new(&der));
            assert_eq!(dn.ok().and_then(|dn| dn.common_name).as_deref(), name);
        }
    }

    #[test]
    fn decode_rejects_bmp_string_odd_length() {
        // An odd-length BMPString body is not valid UTF-16BE.
        let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00]);
        let mut r = Reader::new(&der);
        assert!(DistinguishedName::decode(&mut r).is_err());
    }

    #[test]
    fn decode_rejects_non_string_value_tag() {
        // An INTEGER (0x02) is not a directory string and must be rejected,
        // not byte-cast as UTF-8.
        let der = name_with_cn_tag(0x02, &[0x01]);
        let mut r = Reader::new(&der);
        assert!(DistinguishedName::decode(&mut r).is_err());
    }

    #[test]
    fn decode_rejects_control_chars_in_value() {
        for bad in [
            b"evil\x00name".as_slice(),
            b"line1\nline2".as_slice(),
            b"tab\there".as_slice(),
        ] {
            let der = name_with_cn(bad);
            let mut r = Reader::new(&der);
            assert!(
                DistinguishedName::decode(&mut r).is_err(),
                "should reject {bad:?}"
            );
        }
    }
}
