//! A `GeneralName` (RFC 5280 §4.2.1.6): its forms, how it is written and how it is read.
//!
//! The same names stand in a `subjectAltName`, a `nameConstraints` subtree and a distribution
//! point, and not every form is allowed or understood in each. What an entry of a
//! `subjectAltName` has to be is here. What a subtree has to be is with the constraints.
use super::fault::{NameField, NameRule, PartyNameField, TextName};
use super::{DnsPattern, EncodedName, Error, Fault, Mailbox, Name, Uri, check_directory_string};
use crate::x509::presented::PresentedDns;
use GeneralNameForm as Form;
use alloc::vec::Vec;
use core::net::IpAddr;
use straumr_crypto::der::{Oid, Reader, encode_tlv, tag};

/// One entry in `subjectAltName` / `issuerAltName` / a `nameConstraints`
/// permitted / excluded subtree. Mirrors RFC 5280 §4.2.1.6 `GeneralName`.
#[derive(Clone, PartialEq, Eq)]
pub enum GeneralName {
    /// `dNSName` (`[2] IA5String`). Encoded as ASCII.
    Dns(DnsPattern),
    /// An IPv4 or IPv6 address.
    Ip(IpAddr),
    /// `rfc822Name` (`[1] IA5String`).
    Email(Mailbox),
    /// `uniformResourceIdentifier` (`[6] IA5String`).
    Uri(Uri),
    /// `directoryName` (`[4] Name`): an X.500 distinguished name. In a
    /// `nameConstraints` subtree it matches every name it is an RDN-prefix
    /// of (RFC 5280 §4.2.1.10), an empty one all of them. In a
    /// `subjectAltName` it cannot be empty.
    DirectoryName(Name),
}

impl core::fmt::Debug for GeneralName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Dns(_) => "Dns(..)",
            Self::Ip(_) => "Ip(..)",
            Self::Email(_) => "Email(..)",
            Self::Uri(_) => "Uri(..)",
            Self::DirectoryName(_) => "DirectoryName(..)",
        })
    }
}

impl GeneralName {
    /// DER-encodes this entry as one `GeneralName` element, using the
    /// IMPLICIT context tag matching the variant.
    pub(crate) fn to_der(&self) -> Vec<u8> {
        match self {
            // [1] IMPLICIT IA5String → primitive context tag 0x81.
            GeneralName::Email(s) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Email as u8 }>(),
                s.as_str().as_bytes(),
            ),
            // [2] IMPLICIT IA5String → primitive context tag 0x82.
            GeneralName::Dns(s) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Dns as u8 }>(),
                s.as_str().as_bytes(),
            ),
            // [4] EXPLICIT Name → constructed context tag 0xA4 wrapping the
            // Name SEQUENCE (EXPLICIT because Name is a CHOICE).
            GeneralName::DirectoryName(name) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Directory as u8 }>(),
                name.to_der(),
            ),
            // [6] IMPLICIT IA5String → primitive context tag 0x86.
            GeneralName::Uri(s) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Uri as u8 }>(),
                s.as_str().as_bytes(),
            ),
            // [7] IMPLICIT OCTET STRING → primitive context tag 0x87.
            GeneralName::Ip(IpAddr::V4(ip)) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Ip as u8 }>(),
                &ip.octets(),
            ),
            GeneralName::Ip(IpAddr::V6(ip)) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Ip as u8 }>(),
                &ip.octets(),
            ),
        }
    }
}

byte_enum! {
    /// GeneralName alternatives, including their required DER constructed bit.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum GeneralNameForm {
        Other = tag::context::<0>(),
        Email = tag::context_primitive::<1>(),
        Dns = tag::context_primitive::<2>(),
        X400 = tag::context::<3>(),
        Directory = tag::context::<4>(),
        EdiParty = tag::context::<5>(),
        Uri = tag::context_primitive::<6>(),
        Ip = tag::context_primitive::<7>(),
        RegisteredId = tag::context_primitive::<8>(),
    }

    pub(super) fn decode
}

impl GeneralNameForm {
    fn bit(self) -> u16 {
        1 << (self as u8 & 0x1f)
    }
}

/// Set of GeneralName alternatives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GeneralNameForms(u16);

impl GeneralNameForms {
    pub(super) fn insert(&mut self, form: GeneralNameForm) {
        self.0 |= form.bit();
    }
    pub fn contains(self, form: GeneralNameForm) -> bool {
        self.0 & form.bit() != 0
    }
    /// The forms that are in either.
    pub(super) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

impl FromIterator<GeneralNameForm> for GeneralNameForms {
    fn from_iter<T: IntoIterator<Item = GeneralNameForm>>(forms: T) -> Self {
        let mut set = Self::default();
        for form in forms {
            set.insert(form);
        }
        set
    }
}

/// The address in 4 or 16 octets.
pub(super) fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(v4.into());
    }
    <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from)
}

/// An IA5String body carrying a name (a dNSName, rfc822Name or
/// uniformResourceIdentifier), if every byte is printable ASCII
/// (`0x20..=0x7E`). Control characters (NUL, newline, ...) and DEL have no
/// place in a name and can confuse a downstream matcher or log sink; a byte
/// above `0x7E` is not IA5 at all.
pub(super) fn ia5_name(value: &[u8]) -> Option<&str> {
    let printable = value.iter().all(|b| (0x20..=0x7E).contains(b));
    if printable {
        core::str::from_utf8(value).ok()
    } else {
        None
    }
}

/// Reads a dNSName (`[2] IA5String`, tag 0x82) entry of a `subjectAltName`.
///
/// Whether an entry has the preferred name syntax that RFC 5280 §4.2.1.6 asks of
/// the CA is not looked at. The entry must:
///
/// * be non-empty and not of spaces alone (zero-length dNSName entries are nonsense and exist only
///   to confuse downstream matchers);
/// * contain only printable ASCII (`0x20..=0x7E`) - control characters
///   (including NUL) are rejected to defeat embedded-NUL host confusion in
///   any consumer that forwards the parsed `String` across an FFI boundary
///   or into a log line that splits on `\n`;
/// * NOT be an IP literal in disguise, which a name matcher could take for the
///   address. The cheapest way to prevent that is at parse time: dNSName entries shaped like an IPv4
///   address `inet_aton` accepts (`looks_like_ip_literal`) or containing
///   a colon (any IPv6 form) are rejected here so they can never reach the
///   hostname matcher. IPs belong in the iPAddress (`[7]`) slot - see
///   [`Certificate::subject_alt_ips`](super::Certificate::subject_alt_ips);
/// * have no empty label (`has_empty_dns_label`): `a..b`, `.a`, `a..`.
pub(crate) fn dns_san_name(value: &[u8]) -> Result<PresentedDns<&'_ str>, Error> {
    PresentedDns::parse(ia5_san_name(TextName::Dns, value)?)
}

/// An entry of a list as it is framed.
pub(super) struct FramedName<'a> {
    pub(super) form: Form,
    pub(super) value: &'a [u8],
}

pub(super) enum DecodedName<'a> {
    Dns(PresentedDns<&'a str>),
    Ip(IpAddr),
    Email(&'a str),
    Uri(&'a str),
    Directory(Name),
    Unsupported,
}

impl<'a> FramedName<'a> {
    pub(super) fn decode(self) -> Result<DecodedName<'a>, Error> {
        let Self { form, value } = self;
        // Unsupported alternatives still have to be well formed. The five
        // readers below have their own errors for empty contents.
        let nonempty = || {
            (!value.is_empty())
                .then_some(value)
                .ok_or(Error::Malformed(Fault::EmptyAltName(form)))
        };
        Ok(match form {
            Form::Dns => DecodedName::Dns(dns_san_name(value)?),
            Form::Ip => DecodedName::Ip(ip_san_name(value)?),
            Form::Email => DecodedName::Email(ia5_san_name(TextName::Email, value)?),
            Form::Uri => DecodedName::Uri(ia5_san_name(TextName::Uri, value)?),
            Form::Directory => DecodedName::Directory(directory_san_name(value)?),
            Form::RegisteredId => {
                let value = nonempty()?;
                Oid::from_body(value)?;
                DecodedName::Unsupported
            }
            // SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
            Form::Other => {
                let value = nonempty()?;
                let mut r = Reader::new(value);
                r.read_oid()?;
                let mut value = Reader::new(r.read_tlv(tag::context::<0>())?);
                value.read_unknown()?.encoded();
                value.finish()?;
                r.finish()?;
                DecodedName::Unsupported
            }
            // SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL,
            //            partyName    [1] DirectoryString }
            Form::EdiParty => {
                let value = nonempty()?;
                let mut r = Reader::new(value);
                let string = |field, der| {
                    let mut string = Reader::new(der);
                    let (tag, text) = string.read_element()?.parts();
                    string.finish()?;
                    check_directory_string(tag, text)
                        .map_err(|rule| Error::Malformed(Fault::PartyName(field, rule)))
                };
                if r.peek_tag() == Some(tag::context::<0>()) {
                    string(
                        PartyNameField::NameAssigner,
                        r.read_tlv(tag::context::<0>())?,
                    )?;
                }
                string(PartyNameField::PartyName, r.read_tlv(tag::context::<1>())?)?;
                r.finish()?;
                DecodedName::Unsupported
            }
            // SEQUENCE { SEQUENCE, SEQUENCE SIZE (1..) OF OPTIONAL,
            //            SET SIZE (1..) OF OPTIONAL }
            Form::X400 => {
                let value = nonempty()?;
                let mut r = Reader::new(value);
                r.read_sequence()?;
                if r.peek_tag() == Some(tag::SEQUENCE) && r.read_sequence()?.is_empty() {
                    return Err(Error::Malformed(Fault::X400Attributes));
                }
                if r.peek_tag() == Some(tag::SET) {
                    let mut extended = r.read_set_of()?;
                    if extended.is_empty() {
                        return Err(Error::Malformed(Fault::X400Extensions));
                    }
                    // ExtensionAttribute ::= SEQUENCE { .. }
                    while !extended.is_empty() {
                        extended.read_sequence()?;
                    }
                }
                r.finish()?;
                DecodedName::Unsupported
            }
        })
    }
}

/// Every entry of a `SubjectAltName` value in its order, each exactly as it is
/// encoded: written again they give the same bytes. An entry that
/// [`GeneralName`] cannot express is [`Error::UnsupportedName`], so that nobody
/// takes the list for all of them.
pub(super) fn parse_general_names(der: &[u8]) -> Result<Vec<GeneralName>, Error> {
    let mut out = Vec::new();
    walk_general_names(der, |entry| {
        out.push(match entry.decode()? {
            DecodedName::Dns(name) => GeneralName::Dns(DnsPattern::encoded(name.encoded())?),
            DecodedName::Ip(ip) => GeneralName::Ip(ip),
            DecodedName::Email(name) => GeneralName::email(name)?,
            DecodedName::Uri(name) => GeneralName::uri(name)?,
            DecodedName::Directory(name) => GeneralName::DirectoryName(name),
            DecodedName::Unsupported => return Err(Error::UnsupportedName),
        });
        Ok(())
    })?;
    Ok(out)
}

/// Walks a `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName` body
/// (the value of a `subjectAltName` extension), handing each entry's
/// form and content octets to `f`. An empty list is `Malformed`, and trailing
/// bytes after the SEQUENCE are an error of the DER.
///
/// If `f` gives [`Error::UnsupportedName`] for an entry, that comes only once the
/// framing is found in order and `f` has seen all entries, so it hides nothing
/// that `f` finds wrong with another.
pub(super) fn walk_general_names<'a>(
    der: &'a [u8],
    mut f: impl FnMut(FramedName<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seq = Reader::only_sequence(der)?;
    // RFC 5280 §4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralName` - an empty subjectAltName is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyAltNames));
    }
    let mut unsupported = false;
    while !seq.is_empty() {
        let (t, value) = seq.read_element()?.parts();
        let form = Form::decode(t).ok_or(Error::Malformed(Fault::AltNameForm))?;
        match f(FramedName { form, value }) {
            Err(Error::UnsupportedName) => unsupported = true,
            read => read?,
        }
    }
    if unsupported {
        return Err(Error::UnsupportedName);
    }
    Ok(())
}

/// Validates a SAN entry carried as an IA5String (dNSName, rfc822Name,
/// uniformResourceIdentifier): printable ASCII only, see [`ia5_name`], and not
/// blank. RFC 5280 §4.2.1.6 allows no empty entry and names `" "` too. A
/// constraint may legitimately be empty (a dNSName `""` covers every host); a
/// presented name may not.
pub(super) fn ia5_san_name(form: TextName, value: &[u8]) -> Result<&str, Error> {
    if value.iter().all(|&b| b == b' ') {
        return Err(Error::Malformed(Fault::AltNameBlank(form)));
    }
    ia5_name(value).ok_or(Error::Malformed(Fault::AltNameText(form)))
}

/// The `Name` TLV in a directoryName entry, `[4]` EXPLICIT. As a constraint an
/// empty name stands for every name. As an entry it names nobody, and RFC 5280
/// §4.2.1.6 allows none.
pub(super) fn directory_san_name(value: &[u8]) -> Result<Name, Error> {
    // The framing first: a name that is not supported must not hide what comes
    // after it.
    let mut reader = Reader::new(value);
    let name = reader.read_element()?.encoded();
    reader.finish()?;
    if EncodedName(name).is_empty() {
        return Err(NameField::AltName.breaks(NameRule::Empty));
    }
    Name::from_field(NameField::AltName, name)
}

/// A mapped IPv6 SAN can match an IPv4 endpoint while escaping an
/// IPv4 constraint. Refuse it in every SAN reader, including issuance.
pub(super) fn ip_san_name(value: &[u8]) -> Result<IpAddr, Error> {
    let ip = ip_address(value).ok_or(Error::Malformed(Fault::AltAddressLength))?;
    if matches!(ip,IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(Error::Malformed(Fault::MappedAltAddress));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests;
