//! X.509 names (`Name`, an RDNSequence).

use alloc::string::String;
use alloc::vec::Vec;

use super::fault::{NameField, NameRule, PartyNameRule};
use super::{Error, oid};
use straumr_crypto::der::{
    Oid, Reader, encode_oid, encode_sequence, encode_string, encode_tlv, is_canonical_bit_string,
    tag,
};

/// The name of a subject or an issuer, exactly as it is encoded.
///
/// Certificates, requests and CRLs give their names as this type and are made
/// from it, so the subject of a CA is the very name that what it issues has as
/// its issuer. Two are equal if their encodings are, which is how a certificate
/// is linked to its issuer: the same text in another string type is another name.
///
/// One that exists can be read. A name is refused as [`Error::UnsupportedName`]
/// if it has an attribute whose value is no string, but for an
/// `x500UniqueIdentifier`, which can be a BIT STRING. It can be empty.
///
/// To write a new one from its common parts, use [`DistinguishedName`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name {
    der: Vec<u8>,
}

impl Name {
    /// Reads one DER `Name` with nothing after it.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_field(NameField::Name, der)
    }

    /// [`from_der`](Self::from_der) for whoever knows where the name stands.
    pub(crate) fn from_field(field: NameField, der: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        Self::skip(field, &mut reader)?;
        reader.finish()?;
        Ok(Self::from_checked_der(der))
    }

    /// An entire Name TLV already checked by `skip`.
    pub(super) fn from_checked_der(der: &[u8]) -> Self {
        Self { der: der.to_vec() }
    }

    /// Reads the `Name` that comes next in `reader`.
    pub(crate) fn decode(field: NameField, reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_field(field, reader.read_element()?)
    }

    /// Reads past one `Name` with the checks of [`Self::from_der`], for whoever
    /// only has to refuse a malformed one.
    pub(crate) fn skip(field: NameField, reader: &mut Reader<'_>) -> Result<(), Error> {
        walk(field, reader, |_, _| Ok(()))
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Whether it has no attributes at all.
    pub fn is_empty(&self) -> bool {
        self.der == EMPTY_NAME
    }

    /// Refuses, for whoever signs, a name that has attributes and is blank in all
    /// of them. It names nobody, and unlike an empty one it does not say so: a
    /// `subjectAltName` cannot stand in for it, and it falls under constraints on
    /// names. See [`walk`] for why it can be read.
    pub(crate) fn check_for_signing(&self, field: NameField) -> Result<(), Error> {
        let blank = |a: NameAttribute<'_>| matches!(a.value(), NameValue::Text(t) if is_blank(&t));
        if !self.is_empty() && self.attributes().all(blank) {
            return Err(field.breaks(NameRule::Blank));
        }
        Ok(())
    }

    /// Its relative distinguished names in order, each with all of its
    /// attributes. Nearly always that is one.
    pub fn rdns(&self) -> impl Iterator<Item = Vec<NameAttribute<'_>>> {
        let mut rdns: Vec<Vec<NameAttribute<'_>>> = Vec::new();
        walk(
            NameField::Name,
            &mut Reader::new(&self.der),
            |rdn, attribute| {
                if rdn == rdns.len() {
                    rdns.push(Vec::new());
                }
                rdns[rdn].push(attribute);
                Ok(())
            },
        )
        .expect("a name is read when it is made");
        rdns.into_iter()
    }

    /// Every attribute in order, whichever relative distinguished name it is
    /// in; [`rdns`](Self::rdns) keeps them apart. A type can come more than
    /// once, and whoever authorizes the name authorizes all of them.
    pub fn attributes(&self) -> impl Iterator<Item = NameAttribute<'_>> {
        self.rdns().flatten()
    }
}

/// The attributes by relative distinguished name, with their types as numbers.
impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.rdns()).finish()
    }
}

fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// The DER of a name without attributes.
pub(crate) const EMPTY_NAME: [u8; 2] = [0x30, 0];

/// One attribute of a [`Name`].
#[derive(Clone, PartialEq, Eq)]
pub struct NameAttribute<'a> {
    oid: Oid<'a>,
    kind: ValueKind,
    tag: u8,
    contents: &'a [u8],
    value_der: &'a [u8],
}

impl<'a> NameAttribute<'a> {
    /// The object identifier of its type, such as
    /// [`oid::COMMON_NAME`](super::oid::COMMON_NAME).
    pub fn oid(&self) -> Oid<'a> {
        self.oid
    }

    /// The ASN.1 tag of its value, which says what string type it is.
    pub fn tag(&self) -> u8 {
        self.tag
    }

    /// Its value as it is encoded, tag and length included.
    pub fn value_der(&self) -> &'a [u8] {
        self.value_der
    }

    /// Its value.
    pub fn value(&self) -> NameValue<'a> {
        NameValue::read(self.kind, self.tag, self.contents)
            .expect("the value is checked when the name is read")
    }
}

impl core::fmt::Debug for NameAttribute<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&self.oid, f)
    }
}

/// What can be given as the name of a subject or an issuer: a [`Name`], which is
/// used as it is, or a [`DistinguishedName`] to write one from.
pub trait ToName: sealed::Sealed {
    /// The name. It fails for a [`DistinguishedName`] with a part that is blank or
    /// has a character that its attribute cannot hold.
    fn to_name(&self) -> Result<Name, Error> {
        self.to_field(NameField::Name)
    }
}

mod sealed {
    use super::{DistinguishedName, Error, Name, NameField};

    pub trait Sealed {
        /// The name for this field, which is what an error speaks of.
        fn to_field(&self, field: NameField) -> Result<Name, Error>;
    }

    impl Sealed for Name {
        fn to_field(&self, _: NameField) -> Result<Name, Error> {
            Ok(self.clone())
        }
    }

    impl Sealed for DistinguishedName {
        fn to_field(&self, field: NameField) -> Result<Name, Error> {
            self.write(field)
        }
    }

    impl<T: Sealed + ?Sized> Sealed for &T {
        fn to_field(&self, field: NameField) -> Result<Name, Error> {
            (**self).to_field(field)
        }
    }
}

impl ToName for Name {}

impl ToName for DistinguishedName {}

impl<T: ToName + ?Sized> ToName for &T {}

/// The common parts of a new name, to write a [`Name`] from. Each takes a
/// relative distinguished name of its own, in the order of the fields here.
///
/// Nothing that is read is given as this type, and there is no way to it from a
/// [`Name`]: what these fields leave out would be missing from the name that is
/// written again, and that would be the name of somebody else.
#[derive(Clone, Default, PartialEq, Eq)]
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

impl core::fmt::Debug for DistinguishedName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DistinguishedName").finish_non_exhaustive()
    }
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

    /// The name with these attributes. It fails for one that no reader would
    /// take: a control character, or one beyond ASCII in the country or the
    /// e-mail address. It fails as well for a part that is empty or only white
    /// space (RFC 5280 appendix A.1 asks for a character at least). Leave such a
    /// part `None`.
    pub fn to_name(&self) -> Result<Name, Error> {
        self.write(NameField::Name)
    }

    fn write(&self, field: NameField) -> Result<Name, Error> {
        let parts = [
            &self.country,
            &self.organization,
            &self.organizational_unit,
            &self.common_name,
            &self.email_address,
        ];
        if parts.into_iter().flatten().any(|part| is_blank(part)) {
            return Err(field.breaks(NameRule::BlankPart));
        }
        Name::from_field(field, &self.to_der())
    }

    /// The DER of it, whether or not it can be read again.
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
}

/// The last common name of the subject that comes next in `reader`, and every
/// `emailAddress` in it: a name constraint applies to all of them.
pub(crate) fn read_subject(
    reader: &mut Reader<'_>,
) -> Result<(Option<String>, Vec<String>), Error> {
    let field = NameField::Subject;
    let mut common_name = None;
    let mut emails = Vec::new();
    walk(field, reader, |_, attribute| {
        let text = || {
            decode_directory_string(attribute.tag, attribute.contents)
                .map_err(|fault| field.breaks(fault.in_name()))
        };
        match attribute.oid {
            oid::COMMON_NAME => common_name = Some(text()?),
            oid::EMAIL_ADDRESS => emails.push(text()?),
            _ => {}
        }
        Ok(())
    })?;
    Ok((common_name, emails))
}

/// Reads one `Name` and hands each attribute to `f` once it is checked, with the
/// number of the relative distinguished name that it is in.
///
/// [`Error::UnsupportedName`] comes only once all the rest is found in order, so
/// it hides nothing that is wrong beside the values that are not supported. Those
/// are not looked into.
///
/// An empty string is read, even if the name has nothing else, although RFC 5280
/// appendix A.1 gives most attributes at least one character. Refusing it would
/// refuse a server over a value that vouches for nothing: hosts are found in the
/// `subjectAltName`, and names are linked by their bytes. Constraints on names
/// count it like any other. What is signed here is held to more, see
/// [`Name::check_for_signing`].
fn walk<'a>(
    field: NameField,
    reader: &mut Reader<'a>,
    mut f: impl FnMut(usize, NameAttribute<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = reader.read_sequence()?;
    let mut rdn = 0;
    let mut unsupported = false;
    while !seq.is_empty() {
        // RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
        // AttributeTypeAndValue. Every one of them counts: dropping some would
        // make two differently named certificates look the same.
        let mut set = seq.read_set_of()?;
        if set.is_empty() {
            return Err(field.breaks(NameRule::EmptyRdn));
        }
        while !set.is_empty() {
            let mut atv = set.read_sequence()?;
            let oid = atv.read_oid()?;
            // The value has whatever type the attribute gives it, so any tag will do. The first
            // octet of one with a number of 31 or more is that of no type known here.
            let value_der = atv.read_unknown()?;
            // Strict DER: exactly `SEQUENCE { type, value }`.
            atv.finish()?;
            let kind = match ValueKind::of(oid, value_der[0]) {
                Err(NoValue::Unsupported) => {
                    unsupported = true;
                    continue;
                }
                Err(NoValue::NotText) => return Err(field.breaks(NameRule::NotText)),
                Ok(kind) => kind,
            };
            let (tag, contents) = Reader::new(value_der).read_any()?;
            match kind {
                ValueKind::Text => check_text(tag, contents).map_err(|rule| field.breaks(rule))?,
                ValueKind::Bits if is_canonical_bit_string(contents) => {}
                ValueKind::Bits => return Err(field.breaks(NameRule::BitString)),
            }
            f(
                rdn,
                NameAttribute {
                    oid,
                    kind,
                    tag,
                    contents,
                    value_der,
                },
            )?;
        }
        rdn += 1;
    }
    if unsupported {
        return Err(Error::UnsupportedName);
    }
    Ok(())
}

/// Control characters have no place in a name. They allow spoofing and log
/// injection where it is shown. Issuer and subject are linked by their raw
/// bytes and do not depend on this.
fn check_text(tag: u8, value: &[u8]) -> Result<(), NameRule> {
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
        for_each_directory_char(tag, value, |c| control |= c.is_control())
            .map_err(NoString::in_name)?;
    }
    if control {
        return Err(NameRule::Control);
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
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    Text,
    Bits,
}

/// Why a value has no [`ValueKind`].
enum NoValue {
    /// The attribute is a string, and this is none.
    NotText,
    /// Nobody here knows the type.
    Unsupported,
}

impl ValueKind {
    fn of(oid: Oid<'_>, tag: u8) -> Result<Self, NoValue> {
        match (oid, tag) {
            (
                _,
                tag::UTF8_STRING
                | tag::PRINTABLE_STRING
                | tag::IA5_STRING
                | tag::TELETEX_STRING
                | tag::BMP_STRING
                | tag::UNIVERSAL_STRING,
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
            ) => Err(NoValue::NotText),
            _ => Err(NoValue::Unsupported),
        }
    }
}

/// The value of a [`NameAttribute`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameValue<'a> {
    /// A string, whichever type it is encoded in. A TeletexString is taken for
    /// Latin-1.
    Text(String),
    /// The contents of a BIT STRING, the first octet of which is the number of
    /// unused bits at the end.
    Bits(&'a [u8]),
}

impl core::fmt::Debug for NameValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Text(_) => "Text(..)",
            Self::Bits(_) => "Bits(..)",
        })
    }
}

impl<'a> NameValue<'a> {
    /// The value of an attribute of this type, if it can be read.
    pub(crate) fn decode(oid: Oid<'_>, tag: u8, value: &'a [u8]) -> Option<Self> {
        Self::read(ValueKind::of(oid, tag).ok()?, tag, value).ok()
    }

    fn read(kind: ValueKind, tag: u8, value: &'a [u8]) -> Result<Self, NoString> {
        Ok(match kind {
            ValueKind::Text => Self::Text(decode_directory_string(tag, value)?),
            ValueKind::Bits => Self::Bits(value),
        })
    }
}

/// Why some bytes are no directory string.
#[derive(Clone, Copy, Debug)]
enum NoString {
    /// The tag is of no type of string that is read here.
    Type,
    /// They are nothing that a string of this type can hold.
    Encoding,
}

impl NoString {
    /// The rule that a name breaks with it.
    fn in_name(self) -> NameRule {
        match self {
            Self::Type => NameRule::NotText,
            Self::Encoding => NameRule::Encoding,
        }
    }
}

/// Decodes an X.501 attribute value according to its ASN.1 string `tag`,
/// transcoding the wide string types to `String` rather than reinterpreting
/// their raw bytes as UTF-8 (which would silently mis-render and enable
/// display spoofing). Unrecognized / non-string tags are rejected.
fn decode_directory_string(tag: u8, value: &[u8]) -> Result<String, NoString> {
    let mut s = String::new();
    for_each_directory_char(tag, value, |c| s.push(c))?;
    Ok(s)
}

/// Checks a `DirectoryString` that nobody reads: one of its five types, with at
/// least one character. As in a [`Name`] there is no control character, and a
/// PrintableString can have the characters that issuers put there regardless.
pub(crate) fn check_directory_string(tag: u8, value: &[u8]) -> Result<(), PartyNameRule> {
    let mut broken = if tag == tag::IA5_STRING {
        Some(PartyNameRule::Type)
    } else {
        value.is_empty().then_some(PartyNameRule::Empty)
    };
    for_each_directory_char(tag, value, |c| {
        let rule = if c.is_control() {
            Some(PartyNameRule::Control)
        } else {
            // A BMPString has no surrogate pairs.
            (tag == tag::BMP_STRING && c > '\u{ffff}').then_some(PartyNameRule::Supplementary)
        };
        broken = broken.or(rule);
    })
    .map_err(|fault| match fault {
        NoString::Type => PartyNameRule::Type,
        NoString::Encoding => PartyNameRule::Encoding,
    })?;
    broken.map_or(Ok(()), Err)
}

/// The decoding behind [`decode_directory_string`]: feeds each character of
/// the attribute value to `f`, or fails on a malformed value or an
/// unaccepted tag. Shared with [`check_text`], which builds no string.
fn for_each_directory_char(tag: u8, value: &[u8], mut f: impl FnMut(char)) -> Result<(), NoString> {
    match tag {
        // Both are repertoires within ASCII. A byte above it has no meaning
        // there, and one reader takes it for UTF-8 and another for Latin-1.
        // PrintableString has fewer characters still, but issuers put `*`,
        // `@`, `&` and `_` into it, which everybody reads the same way.
        tag::PRINTABLE_STRING | tag::IA5_STRING => {
            if !value.is_ascii() {
                return Err(NoString::Encoding);
            }
            value.iter().for_each(|&b| f(b as char));
        }
        tag::UTF8_STRING => {
            core::str::from_utf8(value)
                .map_err(|_| NoString::Encoding)?
                .chars()
                .for_each(f);
        }
        // BMPString: UTF-16BE code units. Reject odd-length bodies and any
        // ill-formed (lone-surrogate) sequence.
        tag::BMP_STRING => {
            if !value.len().is_multiple_of(2) {
                return Err(NoString::Encoding);
            }
            let units = value
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes);
            for c in char::decode_utf16(units) {
                f(c.map_err(|_| NoString::Encoding)?);
            }
        }
        // UniversalString: UTF-32BE scalar values. Reject lengths that aren't a
        // multiple of four and any value that isn't a valid Unicode scalar.
        tag::UNIVERSAL_STRING => {
            if !value.len().is_multiple_of(4) {
                return Err(NoString::Encoding);
            }
            for &c in value.as_chunks::<4>().0 {
                let cp = u32::from_be_bytes(c);
                f(char::from_u32(cp).ok_or(NoString::Encoding)?);
            }
        }
        // TeletexString (T.61) has no single portable mapping; in practice CAs
        // emit Latin-1 in this slot. Decode each byte as a Latin-1 code point
        // (a lossless, unambiguous byte→scalar mapping) rather than guessing a
        // multi-byte charset or treating it as UTF-8.
        tag::TELETEX_STRING => value.iter().for_each(|&b| f(b as char)),
        // Any other tag is not a directory string we accept.
        _ => return Err(NoString::Type),
    }
    Ok(())
}

/// Encodes a single-attribute RDN: `SET { SEQUENCE { type OID, value } }`.
fn rdn(attr_oid: Oid<'_>, value_tag: u8, value: &str) -> Vec<u8> {
    let atv = encode_sequence(&[encode_oid(attr_oid), encode_string(value_tag, value)].concat());
    encode_tlv(tag::SET, &atv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::Fault;

    fn decode(reader: &mut Reader<'_>) -> Result<Name, Error> {
        Name::decode(NameField::Subject, reader)
    }

    /// The text of the last attribute of this type.
    fn last(name: &Name, id: Oid<'_>) -> Option<String> {
        let of_type = |a: &NameAttribute<'_>| a.oid() == id;
        match name.attributes().filter(of_type).last()?.value() {
            NameValue::Text(text) => Some(text),
            NameValue::Bits(_) => None,
        }
    }

    /// Every reader accepts the same names and consumes the same bytes, and all
    /// of a name that was read can be listed: checked on hand-built names in
    /// every string type, then on every single-byte corruption of them and a
    /// random multi-byte sweep.
    #[test]
    fn the_readers_agree() {
        fn atv(tag_byte: u8, value: &[u8]) -> Vec<u8> {
            let a = encode_sequence(
                &[encode_oid(oid::COMMON_NAME), encode_tlv(tag_byte, value)].concat(),
            );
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
            atv(tag::BMP_STRING, &[0x00, 0x41, 0xd8, 0x00]),
            atv(tag::BMP_STRING, &[0x00, 0x41, 0x00]),
            atv(tag::BMP_STRING, &[0x00, 0x41, 0x00, 0x42]),
            atv(tag::UNIVERSAL_STRING, &[0, 0, 0, 0x41, 0, 0x11, 0, 0]),
            atv(tag::UNIVERSAL_STRING, &[0, 0, 0, 0x41]),
            atv(tag::TELETEX_STRING, &[0x41, 0xe9, 0x85]),
            atv(tag::TELETEX_STRING, &[0x41, 0xe9]),
            atv(0x04, b"octets"),
            name_with(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[4, 0xa0]),
            name_with(oid::X500_UNIQUE_IDENTIFIER, 0x04, b"octets"),
            encode_sequence(&encode_tlv(tag::SET, &[])),
        ];
        names.push([names[0].clone(), alloc::vec![0x00]].concat());
        let agree = |der: &[u8]| {
            let mut a = Reader::new(der);
            let mut b = Reader::new(der);
            let mut c = Reader::new(der);
            let d = decode(&mut a);
            let s = Name::skip(NameField::Subject, &mut b);
            let subject = read_subject(&mut c);
            assert_eq!(d.is_ok(), s.is_ok(), "name {der:02x?}");
            assert_eq!(subject.as_ref().err(), s.as_ref().err());
            if let (Ok(d), Ok((common_name, emails))) = (d, subject) {
                assert_eq!(common_name, last(&d, oid::COMMON_NAME));
                assert_eq!(emails.last(), last(&d, oid::EMAIL_ADDRESS).as_ref());
                assert_eq!(Name::from_der(d.to_der()).as_ref(), Ok(&d));
                assert_eq!(d.is_empty(), d.attributes().next().is_none());
                assert_eq!(a.is_empty(), b.is_empty());
                assert_eq!(a.is_empty(), c.is_empty());
                assert_eq!(a.read_element().ok(), b.read_element().ok());
            }
        };
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || straumr_test_support::random::xorshift(&mut x);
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
    fn name_with(id: Oid<'_>, tag_byte: u8, value: &[u8]) -> Vec<u8> {
        let atv = encode_sequence(&[encode_oid(id), encode_tlv(tag_byte, value)].concat());
        encode_sequence(&encode_tlv(tag::SET, &atv))
    }

    /// Which values are read, and whose fault it is if one is not.
    #[test]
    fn values_that_are_no_strings() {
        const UID: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 45);
        const PRIVATE: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
        for (id, tag_byte, value, expected) in [
            (UID, tag::BIT_STRING, &[0, 0x80][..], Ok(())),
            (UID, tag::BIT_STRING, &[7, 0x80], Ok(())),
            (UID, tag::BIT_STRING, &[0], Ok(())),
            (
                UID,
                tag::BIT_STRING,
                &[7, 0x81],
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::BitString,
                ))),
            ),
            (
                UID,
                tag::BIT_STRING,
                &[8, 0],
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::BitString,
                ))),
            ),
            (
                UID,
                tag::BIT_STRING,
                &[1],
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::BitString,
                ))),
            ),
            (
                UID,
                tag::BIT_STRING,
                &[],
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::BitString,
                ))),
            ),
            (UID, tag::UTF8_STRING, b"as text", Ok(())),
            (
                UID,
                tag::UTF8_STRING,
                b"\n",
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::Control,
                ))),
            ),
            (UID, tag::INTEGER, &[1], Err(Error::UnsupportedName)),
            (PRIVATE, tag::UTF8_STRING, b"text", Ok(())),
            (
                PRIVATE,
                tag::UTF8_STRING,
                b"\xff",
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::Encoding,
                ))),
            ),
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
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::NotText,
                ))),
            ),
            (
                oid::EMAIL_ADDRESS,
                tag::OCTET_STRING,
                b"a@b",
                Err(Error::Malformed(Fault::Name(
                    NameField::Name,
                    NameRule::NotText,
                ))),
            ),
        ] {
            let der = name_with(id, tag_byte, value);
            let case = alloc::format!("{id:?} {tag_byte:#x} {value:02x?}");
            let name = match Name::from_der(&der) {
                Ok(name) => name,
                Err(e) => {
                    assert_eq!(Err(e), expected, "{case}");
                    continue;
                }
            };
            assert_eq!(expected, Ok(()), "{case}");
            let attribute = name.attributes().next().unwrap();
            assert_eq!((attribute.oid(), attribute.tag()), (id, tag_byte));
            assert_eq!(attribute.value_der(), encode_tlv(tag_byte, value));
            let shown = match tag_byte {
                tag::BIT_STRING => NameValue::Bits(value),
                _ => NameValue::Text(core::str::from_utf8(value).unwrap().into()),
            };
            assert_eq!(attribute.value(), shown, "{case}");
        }
    }

    #[test]
    fn types_can_be_of_any_size() {
        for id in oid::of_any_size() {
            let name = Name::from_der(&name_with(id.as_oid(), tag::UTF8_STRING, b"x")).unwrap();
            assert_eq!(name.attributes().next().unwrap().oid(), id);
            let other = Name::from_der(&name_with(id.as_oid(), tag::INTEGER, &[1]));
            assert_eq!(other, Err(Error::UnsupportedName));
        }
    }

    /// What cannot be read hides nothing that is wrong, on either side of it.
    #[test]
    fn a_malformed_name_is_never_just_unsupported() {
        const POSTAL_ADDRESS: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 16);
        let one = |id: Oid<'_>, tag_byte, value: &[u8]| {
            let atv = encode_sequence(&[encode_oid(id), encode_tlv(tag_byte, value)].concat());
            encode_tlv(tag::SET, &atv)
        };
        let line = encode_string(tag::UTF8_STRING, "1 Street");
        let foreign = one(POSTAL_ADDRESS, tag::SEQUENCE, &line);
        let read = |rdns: &[&[u8]]| Name::from_der(&encode_sequence(&rdns.concat())).err();
        let good = one(oid::COMMON_NAME, tag::UTF8_STRING, b"x");
        assert_eq!(read(&[&foreign]), Some(Error::UnsupportedName));
        assert_eq!(read(&[&foreign, &good]), Some(Error::UnsupportedName));
        // A tag number of 31 and more is another type too, but a common name is a string.
        let high = |id: Oid<'_>, value: &[u8]| {
            let atv = encode_sequence(&[&encode_oid(id)[..], value].concat());
            encode_tlv(tag::SET, &atv)
        };
        let far = high(POSTAL_ADDRESS, &[0x9f, 0x1f, 1, 0]);
        assert_eq!(read(&[&far, &good]), Some(Error::UnsupportedName));
        for (bad, rule) in [
            (
                high(oid::COMMON_NAME, &[0x9f, 0x1f, 1, 0]),
                NameRule::NotText,
            ),
            (encode_tlv(tag::SET, &[]), NameRule::EmptyRdn),
            (
                one(oid::COMMON_NAME, tag::UTF8_STRING, b"\n"),
                NameRule::Control,
            ),
            (
                one(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[8, 0]),
                NameRule::BitString,
            ),
        ] {
            assert_eq!(
                read(&[&foreign, &bad]),
                Some(Error::Malformed(Fault::Name(NameField::Name, rule)))
            );
            assert_eq!(
                read(&[&bad, &foreign]),
                Some(Error::Malformed(Fault::Name(NameField::Name, rule)))
            );
        }
    }

    /// All that a name holds is listed, in its order: a type that comes twice,
    /// one that nobody knows, what shares a relative distinguished name, and
    /// the encoding of each value.
    #[test]
    fn a_name_lists_all_of_it() {
        const LOCALITY: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 7);
        const PRIVATE: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
        let atv = |id: Oid<'_>, tag, value: &[u8]| {
            encode_sequence(&[encode_oid(id), encode_tlv(tag, value)].concat())
        };
        let ou = |tag, value| atv(oid::ORGANIZATIONAL_UNIT, tag, value);
        let der = encode_sequence(
            &[
                encode_tlv(tag::SET, &ou(tag::PRINTABLE_STRING, b"North")),
                encode_tlv(
                    tag::SET,
                    &[
                        atv(LOCALITY, tag::BMP_STRING, &[0, b'O']),
                        atv(PRIVATE, tag::UTF8_STRING, b"n"),
                    ]
                    .concat(),
                ),
                encode_tlv(tag::SET, &ou(tag::UTF8_STRING, b"North")),
                encode_tlv(
                    tag::SET,
                    &atv(oid::X500_UNIQUE_IDENTIFIER, tag::BIT_STRING, &[4, 0xa0]),
                ),
            ]
            .concat(),
        );
        let name = Name::from_der(&der).unwrap();
        assert_eq!(name.to_der(), der);
        let text = |s: &str| NameValue::Text(s.into());
        let listed: Vec<Vec<_>> = name
            .rdns()
            .map(|rdn| rdn.iter().map(|a| (a.oid(), a.tag(), a.value())).collect())
            .collect();
        let expected = [
            alloc::vec![(
                oid::ORGANIZATIONAL_UNIT,
                tag::PRINTABLE_STRING,
                text("North")
            )],
            alloc::vec![
                (LOCALITY, tag::BMP_STRING, text("O")),
                (PRIVATE, tag::UTF8_STRING, text("n")),
            ],
            alloc::vec![(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, text("North"))],
            alloc::vec![(
                oid::X500_UNIQUE_IDENTIFIER,
                tag::BIT_STRING,
                NameValue::Bits(&[4, 0xa0]),
            )],
        ];
        assert_eq!(listed, expected);
        assert!(name.attributes().eq(name.rdns().flatten()));
        assert_eq!(
            alloc::format!("{name:?}"),
            "[[2.5.4.11], [2.5.4.7, 1.3.6.1.4.1.99999.1], [2.5.4.11], [2.5.4.45]]"
        );
        // One name and nothing else.
        assert!(Name::from_der(&[&der[..], &[0]].concat()).is_err());
        assert!(Name::from_der(&[]).is_err());
    }

    /// The parts are written in one order, however they were set, and a part
    /// that no reader takes makes no name.
    #[test]
    fn a_name_is_written_from_its_parts() {
        let dn = DistinguishedName::common_name("x")
            .with_email_address("alice@example.com")
            .with_organization("Corp")
            .with_country("NO")
            .with_organizational_unit("Unit");
        let name = dn.to_name().unwrap();
        let types: Vec<Oid<'_>> = name.attributes().map(|a| a.oid()).collect();
        assert_eq!(
            types,
            [
                oid::COUNTRY,
                oid::ORGANIZATION,
                oid::ORGANIZATIONAL_UNIT,
                oid::COMMON_NAME,
                oid::EMAIL_ADDRESS
            ]
        );
        assert!(
            name.to_der()
                .ends_with(&encode_string(tag::IA5_STRING, "alice@example.com"))
        );
        assert!(DistinguishedName::new().to_name().unwrap().is_empty());
        use NameRule::{BlankPart, Control, Encoding};
        let cn = DistinguishedName::common_name;
        for (bad, rule) in [
            (cn("two\nlines"), Control),
            (DistinguishedName::new().with_country("\u{d8}"), Encoding),
            (
                DistinguishedName::new().with_email_address("a@b\u{fc}cher.example"),
                Encoding,
            ),
            (cn(""), BlankPart),
            (cn(" \u{a0}"), BlankPart),
            (dn.clone().with_country(""), BlankPart),
            (dn.clone().with_organization(""), BlankPart),
            (dn.clone().with_organizational_unit(" "), BlankPart),
            (dn.with_email_address(""), BlankPart),
        ] {
            // Whoever writes it for a field hears of the field.
            let named = |field| Err(Error::Malformed(Fault::Name(field, rule)));
            assert_eq!(bad.to_name(), named(NameField::Name));
            for written in [&bad as &dyn ToName, &&bad] {
                assert_eq!(ToName::to_name(written), named(NameField::Name));
                let subject = written.to_field(NameField::Subject);
                assert_eq!(subject, named(NameField::Subject));
            }
        }
    }

    /// A blank name can be read and not signed. Beside something that names
    /// somebody a blank attribute is let through as it was read.
    #[test]
    fn a_blank_name_is_not_signed() {
        const UID: Oid<'_> = oid::X500_UNIQUE_IDENTIFIER;
        let one = |id: Oid<'_>, tag_byte, value: &[u8]| {
            let atv = encode_sequence(&[encode_oid(id), encode_tlv(tag_byte, value)].concat());
            encode_tlv(tag::SET, &atv)
        };
        let cn = |tag_byte, value: &[u8]| one(oid::COMMON_NAME, tag_byte, value);
        let empty = cn(tag::UTF8_STRING, b"");
        let read = |rdns: &[&[u8]]| Name::from_der(&encode_sequence(&rdns.concat())).unwrap();
        for blank in [
            read(&[&empty]),
            read(&[
                &empty,
                &one(oid::ORGANIZATION, tag::PRINTABLE_STRING, b"  "),
            ]),
            read(&[&cn(tag::BMP_STRING, &[0, b' '])]),
            read(&[&cn(tag::UNIVERSAL_STRING, &[0, 0, 0, b' '])]),
        ] {
            assert!(!blank.is_empty());
            assert_eq!(
                blank.check_for_signing(NameField::Issuer),
                Err(Error::Malformed(Fault::Name(
                    NameField::Issuer,
                    NameRule::Blank
                )))
            );
        }
        for named in [
            read(&[]),
            read(&[&one(oid::ORGANIZATION, tag::UTF8_STRING, b"Corp"), &empty]),
            read(&[&one(UID, tag::BIT_STRING, &[0])]),
        ] {
            assert_eq!(
                named.check_for_signing(NameField::Issuer),
                Ok(()),
                "{named:?}"
            );
        }
    }

    /// Every address of a subject counts, and of the common names the last.
    #[test]
    fn a_subject_is_read_with_every_address() {
        let der = encode_sequence(
            &[
                rdn(oid::COMMON_NAME, tag::UTF8_STRING, "x"),
                rdn(oid::EMAIL_ADDRESS, tag::IA5_STRING, "a@example.com"),
                rdn(oid::COMMON_NAME, tag::UTF8_STRING, "y"),
                rdn(oid::EMAIL_ADDRESS, tag::IA5_STRING, "b@example.org"),
            ]
            .concat(),
        );
        let (common_name, emails) = read_subject(&mut Reader::new(&der)).unwrap();
        assert_eq!(common_name.as_deref(), Some("y"));
        assert_eq!(emails, ["a@example.com", "b@example.org"]);
        // Malformed names are refused, not read as "no addresses".
        assert!(read_subject(&mut Reader::new(&[0x30, 0x02, 0x31, 0x00])).is_err());
        assert!(read_subject(&mut Reader::new(&[0x04, 0x00])).is_err());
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
        let dn = decode(&mut r).unwrap();
        assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("example.com"));
    }

    /// Encodes one AttributeTypeAndValue SEQUENCE with `id` as the type and
    /// a UTF8String `value`.
    fn atv(id: Oid<'_>, value: &str) -> Vec<u8> {
        encode_sequence(&[encode_oid(id), encode_string(tag::UTF8_STRING, value)].concat())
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
        assert!(decode(&mut Reader::new(&unsorted)).is_err());
        let set = encode_tlv(
            tag::SET,
            &[atv(oid::ORGANIZATION, "org"), atv(oid::COMMON_NAME, "leaf")].concat(),
        );
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        let dn = decode(&mut r).unwrap();
        assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("leaf"));
        assert_eq!(last(&dn, oid::ORGANIZATION).as_deref(), Some("org"));
    }

    #[test]
    fn decode_rejects_empty_rdn_set() {
        // RelativeDistinguishedName ::= SET SIZE (1..MAX): an empty SET is
        // malformed.
        let set = encode_tlv(tag::SET, &[]);
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        assert!(decode(&mut r).is_err());
    }

    #[test]
    fn decode_rejects_trailing_bytes_inside_atv() {
        // An AttributeTypeAndValue with trailing garbage after the value must
        // be rejected, not silently accepted.
        let mut inner = [encode_oid(oid::COMMON_NAME), encode_string(0x0c, "x")].concat();
        inner.push(0x00); // trailing junk inside the ATV SEQUENCE
        let set = encode_tlv(tag::SET, &encode_sequence(&inner));
        let der = encode_sequence(&set);
        let mut r = Reader::new(&der);
        assert!(decode(&mut r).is_err());
    }

    /// Builds a one-attribute commonName `Name` whose value carries the raw
    /// `body` under the given ASN.1 string `tag`.
    fn name_with_cn_tag(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut atv = alloc::vec![0x06u8, 0x03, 0x55, 0x04, 0x03];
        atv.push(tag);
        atv.push(u8::try_from(body.len()).unwrap());
        atv.extend_from_slice(body);
        let atv = encode_sequence(&atv);
        let set = encode_tlv(straumr_crypto::der::tag::SET, &atv);
        encode_sequence(&set)
    }

    #[test]
    fn decode_transcodes_bmp_string() {
        // BMPString (0x1e) = UTF-16BE. "Aé" = 0x0041 0x00E9.
        let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00, 0xE9]);
        let mut r = Reader::new(&der);
        let dn = decode(&mut r).unwrap();
        assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("Aé"));
    }

    #[test]
    fn decode_transcodes_universal_string() {
        // UniversalString (0x1c) = UTF-32BE. "A" = 0x00000041.
        let der = name_with_cn_tag(0x1c, &[0x00, 0x00, 0x00, 0x41]);
        let mut r = Reader::new(&der);
        let dn = decode(&mut r).unwrap();
        assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("A"));
    }

    #[test]
    fn decode_teletex_as_latin1() {
        // TeletexString (0x14): byte 0xE9 is Latin-1 'é'.
        let der = name_with_cn_tag(0x14, &[0x41, 0xE9]);
        let mut r = Reader::new(&der);
        let dn = decode(&mut r).unwrap();
        assert_eq!(last(&dn, oid::COMMON_NAME).as_deref(), Some("Aé"));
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
            let dn = decode(&mut Reader::new(&der));
            assert_eq!(
                dn.ok()
                    .and_then(|dn| last(&dn, oid::COMMON_NAME))
                    .as_deref(),
                name
            );
        }
    }

    #[test]
    fn decode_rejects_bmp_string_odd_length() {
        // An odd-length BMPString body is not valid UTF-16BE.
        let der = name_with_cn_tag(0x1e, &[0x00, 0x41, 0x00]);
        let mut r = Reader::new(&der);
        assert!(decode(&mut r).is_err());
    }

    #[test]
    fn decode_rejects_non_string_value_tag() {
        // An INTEGER (0x02) is not a directory string and must be rejected,
        // not byte-cast as UTF-8.
        let der = name_with_cn_tag(0x02, &[0x01]);
        let mut r = Reader::new(&der);
        assert!(decode(&mut r).is_err());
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
            assert!(decode(&mut r).is_err(), "should reject {bad:?}");
        }
    }
}
