//! X.509 names (`Name`, an RDNSequence).

use alloc::string::String;
use alloc::sync::Arc;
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
    der: Arc<[u8]>,
    attributes: Arc<[AttributeIndex]>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct AttributeIndex {
    rdn: usize,
    oid: straumr_crypto::der::OidBuf,
    kind: ValueKind,
    start: usize,
    body: usize,
    end: usize,
}

impl AttributeIndex {
    fn get<'a>(&'a self, der: &'a [u8]) -> NameAttribute<'a> {
        NameAttribute {
            oid: self.oid.as_oid(),
            kind: self.kind,
            tag: der[self.start],
            contents: &der[self.body..self.end],
            value_der: &der[self.start..self.end],
        }
    }
}

impl Name {
    /// Reads one DER `Name` with nothing after it.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_field(NameField::Name, der)
    }

    /// [`from_der`](Self::from_der) for whoever knows where the name stands.
    pub(crate) fn from_field(field: NameField, der: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let mut attributes = Vec::new();
        walk(field, &mut reader, |rdn, end, a| {
            attributes.push(AttributeIndex {
                rdn,
                end,
                oid: a.oid.into(),
                kind: a.kind,
                start: end - a.value_der.len(),
                body: end - a.contents.len(),
            });
            Ok(())
        })?;
        reader.finish()?;
        Ok(Self {
            der: der.into(),
            attributes: attributes.into(),
        })
    }

    /// Reads the `Name` that comes next in `reader`.
    pub(crate) fn decode(field: NameField, reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_field(field, reader.read_element()?.encoded())
    }

    /// Reads past one `Name` with the checks of [`Self::from_der`], for whoever
    /// only has to refuse a malformed one.
    pub(crate) fn skip(field: NameField, reader: &mut Reader<'_>) -> Result<(), Error> {
        walk(field, reader, |_, _, _| Ok(()))
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Whether it has no attributes at all.
    pub fn is_empty(&self) -> bool {
        self.der.as_ref() == EMPTY_NAME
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
        self.attributes
            .chunk_by(|a, b| a.rdn == b.rdn)
            .map(|rdn| rdn.iter().map(|a| a.get(&self.der)).collect())
    }

    /// Every attribute in order, whichever relative distinguished name it is
    /// in; [`rdns`](Self::rdns) keeps them apart. A type can come more than
    /// once, and whoever authorizes the name authorizes all of them.
    pub fn attributes(&self) -> impl Iterator<Item = NameAttribute<'_>> {
        self.attributes.iter().map(|a| a.get(&self.der))
    }
}

/// The attributes by relative distinguished name, with their types as numbers.
impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.der.len() > 128 {
            return f
                .debug_struct("Name")
                .field("der_bytes", &self.der.len())
                .finish_non_exhaustive();
        }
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

impl Name {
    /// All common names and email addresses participate in constraints.
    pub(crate) fn identities(&self) -> (Vec<String>, Vec<String>) {
        let mut names = Vec::new();
        let mut emails = Vec::new();
        for attribute in self.attributes() {
            let destination = match attribute.oid {
                oid::COMMON_NAME => &mut names,
                oid::EMAIL_ADDRESS => &mut emails,
                _ => continue,
            };
            if let NameValue::Text(value) = attribute.value() {
                destination.push(value);
            }
        }
        (names, emails)
    }
}

#[cfg(test)]
fn read_subject(reader: &mut Reader<'_>) -> Result<(Vec<String>, Vec<String>), Error> {
    let field = NameField::Subject;
    let mut common_names = Vec::new();
    let mut emails = Vec::new();
    walk(field, reader, |_, _, attribute| {
        let text = || {
            decode_directory_string(attribute.tag, attribute.contents)
                .map_err(|fault| field.breaks(fault.in_name()))
        };
        match attribute.oid {
            oid::COMMON_NAME => common_names.push(text()?),
            oid::EMAIL_ADDRESS => emails.push(text()?),
            _ => {}
        }
        Ok(())
    })?;
    Ok((common_names, emails))
}

/// Visit each framed attribute, retaining the original value TLV.
/// Strict readers require DER ordering within each SET. Comparison
/// accepts arbitrary order because an RDN is an unordered multiset.
pub(crate) fn walk_attributes<'a>(
    field: NameField,
    reader: &mut Reader<'a>,
    read_set: impl Fn(&mut Reader<'a>) -> Result<Reader<'a>, straumr_crypto::der::Error>,
    mut visit: impl FnMut(usize, usize, Oid<'a>, &'a [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = reader.read_sequence()?;
    let mut rdn = 0;
    while !seq.is_empty() {
        // RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
        // AttributeTypeAndValue. Every one of them counts: dropping some would
        // make two differently named certificates look the same.
        let mut set = read_set(&mut seq)?;
        if set.is_empty() {
            return Err(field.breaks(NameRule::EmptyRdn));
        }
        while !set.is_empty() {
            let mut atv = set.read_sequence()?;
            let oid = atv.read_oid()?;
            // The value has whatever type the attribute gives it, so any tag will do. The first
            // octet of one with a number of 31 or more is that of no type known here.
            let value_der = atv.read_unknown()?.encoded();
            // Strict DER: exactly `SEQUENCE { type, value }`.
            atv.finish()?;
            visit(rdn, set.position(), oid, value_der)?;
        }
        rdn += 1;
    }
    Ok(())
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
    mut f: impl FnMut(usize, usize, NameAttribute<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut unsupported = false;
    walk_attributes(
        field,
        reader,
        Reader::read_set_of,
        |rdn, end, oid, value_der| {
            let kind = match ValueKind::of(oid, value_der[0]) {
                Err(NoValue::Unsupported) => {
                    unsupported = true;
                    return Ok(());
                }
                Err(NoValue::NotText) => return Err(field.breaks(NameRule::NotText)),
                Ok(kind) => kind,
            };
            let (tag, contents) = Reader::new(value_der).read_element()?.parts();
            match kind {
                ValueKind::Text => check_text(tag, contents).map_err(|rule| field.breaks(rule))?,
                ValueKind::Bits if is_canonical_bit_string(contents) => {}
                ValueKind::Bits => return Err(field.breaks(NameRule::BitString)),
            }
            f(
                rdn,
                end,
                NameAttribute {
                    oid,
                    kind,
                    tag,
                    contents,
                    value_der,
                },
            )?;
            Ok(())
        },
    )?;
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
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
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
    #[cfg(test)]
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
mod tests;

pub(crate) mod canonical;
