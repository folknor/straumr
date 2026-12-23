//! Name-constraint subtrees and DER decoding.

use alloc::string::String;
use alloc::vec::Vec;

use super::{DistinguishedName, Error};
use crate::der::{Reader, tag};

/// GeneralName alternatives, including their required DER constructed bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GeneralNameForm {
    Other = 0xa0,
    Email = 0x81,
    Dns = 0x82,
    X400 = 0xa3,
    Directory = 0xa4,
    EdiParty = 0xa5,
    Uri = 0x86,
    Ip = 0x87,
    RegisteredId = 0x88,
}

impl GeneralNameForm {
    pub(super) fn decode(tag: u8) -> Result<Self, Error> {
        match tag {
            0xa0 => Ok(Self::Other),
            0x81 => Ok(Self::Email),
            0x82 => Ok(Self::Dns),
            0xa3 => Ok(Self::X400),
            0xa4 => Ok(Self::Directory),
            0xa5 => Ok(Self::EdiParty),
            0x86 => Ok(Self::Uri),
            0x87 => Ok(Self::Ip),
            0x88 => Ok(Self::RegisteredId),
            _ => Err(Error::Malformed),
        }
    }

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

/// A dNSName constraint includes the apex unless it starts with a dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsSubtree {
    /// The empty constraint, which every DNS name is within.
    Any,
    Domain(String),
    /// The suffix includes its leading label separator.
    Subdomains(String),
    /// It is no domain, such as `*.example.com`, so what the CA meant is not
    /// known. As a permitted subtree it admits no DNS name, as an excluded one
    /// it refuses them all.
    Invalid,
}

/// Whether a constraint, its trailing dot stripped, is a host or a domain.
fn is_domain(value: &str) -> bool {
    crate::ident::is_plain_host(value.strip_prefix('.').unwrap_or(value))
}

impl From<&str> for DnsSubtree {
    fn from(value: &str) -> Self {
        let value = crate::ident::strip_trailing_dot(value);
        if value.is_empty() {
            Self::Any
        } else if !is_domain(value) {
            Self::Invalid
        } else if value.starts_with('.') {
            Self::Subdomains(value.into())
        } else {
            Self::Domain(value.into())
        }
    }
}

/// URI and mailbox host constraints without a leading dot are exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostSubtree {
    Exact(String),
    /// The suffix includes its leading label separator.
    Subdomains(String),
    /// It is neither a host nor a domain, such as a whole URL or nothing at all,
    /// so what the CA meant is not known. As a permitted subtree it admits no
    /// name of its form, as an excluded one it refuses them all.
    Invalid,
}

impl From<&str> for HostSubtree {
    fn from(value: &str) -> Self {
        let value = crate::ident::strip_trailing_dot(value);
        if !is_domain(value) {
            Self::Invalid
        } else if value.starts_with('.') {
            Self::Subdomains(value.into())
        } else {
            Self::Exact(value.into())
        }
    }
}

/// What is neither a mailbox nor a host or domain, such as `@example.com`, is
/// `Host(HostSubtree::Invalid)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailSubtree {
    Mailbox { local: String, domain: String },
    Host(HostSubtree),
}

impl From<&str> for EmailSubtree {
    fn from(value: &str) -> Self {
        let Some((local, domain)) = value.rsplit_once('@') else {
            return Self::Host(value.into());
        };
        let domain = crate::ident::strip_trailing_dot(domain);
        if local.is_empty() || local.contains('@') || !crate::ident::is_plain_host(domain) {
            return Self::Host(HostSubtree::Invalid);
        }
        Self::Mailbox {
            local: local.into(),
            domain: domain.into(),
        }
    }
}

/// A decoded address and its contiguous mask have the same IP version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpSubtree {
    V4 { address: [u8; 4], mask: [u8; 4] },
    V6 { address: [u8; 16], mask: [u8; 16] },
}

/// Parsed `nameConstraints` extension (RFC 5280 §4.2.1.10).
///
/// Every subtree form the chain validator evaluates - dNSName, iPAddress,
/// rfc822Name, uniformResourceIdentifier and directoryName - is surfaced in
/// its own list of [`NameSubtrees`]. The remaining `GeneralName` forms
/// (otherName, x400Address, ediPartyName, registeredID) cannot be matched
/// by this crate; a subtree of such a form is recorded in
/// [`NameSubtrees::unsupported_forms`] so the validator can fail closed
/// exactly when a subordinate certificate presents a name of that form,
/// and stay silent otherwise (a name form with no name in the certificate
/// has nothing to constrain).
///
/// Per RFC 5280 §6.1.4, the constraints apply regardless of whether the
/// extension was marked critical.
#[derive(Clone, Debug, Default)]
pub struct NameConstraints {
    /// `permittedSubtrees`: for every name form with at least one entry
    /// here, each name of that form in a subordinate certificate must fall
    /// within one of the entries. A form with no entry is unrestricted.
    pub permitted: NameSubtrees,
    /// `excludedSubtrees`: a name matching any entry is refused.
    pub excluded: NameSubtrees,
}

impl NameConstraints {
    /// Unsupported forms appearing in either list.
    pub fn unsupported_forms(&self) -> GeneralNameForms {
        GeneralNameForms(self.permitted.unsupported_forms.0 | self.excluded.unsupported_forms.0)
    }
}

/// One `GeneralSubtrees` list of a [`NameConstraints`] extension, split by
/// `GeneralName` form.
#[derive(Clone, Debug, Default)]
pub struct NameSubtrees {
    pub dns: Vec<DnsSubtree>,
    pub ip: Vec<IpSubtree>,
    pub email: Vec<EmailSubtree>,
    pub uri: Vec<HostSubtree>,
    /// directoryName subtrees as the raw DER `Name` TLV. A subtree matches
    /// a distinguished name when its RDN sequence is a prefix of the name's.
    /// Strings are compared without regard to string type, case and runs of
    /// whitespace (RFC 5280 §7.1), and an `x500UniqueIdentifier` that is a BIT
    /// STRING by its bits, unlike issuer and subject in chaining,
    /// which have to be the same bytes. An empty `Name` is a prefix of every
    /// name.
    pub directory: Vec<Vec<u8>>,
    /// Forms whose presence in a subordinate certificate causes refusal.
    pub unsupported_forms: GeneralNameForms,
}

/// Parses a `nameConstraints` extension body (the inner SEQUENCE of
/// `permittedSubtrees [0] OPTIONAL` and `excludedSubtrees [1] OPTIONAL`).
pub(super) fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, Error> {
    let mut out = NameConstraints::default();
    let mut r = Reader::new(value);
    let mut seq = r.read_sequence()?;
    let mut any_subtrees = false;
    // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed tag 0xA0.
    if seq.peek_tag() == Some(tag::context(0)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(0))?;
        parse_subtrees(body, &mut out.permitted)?;
    }
    if seq.peek_tag() == Some(tag::context(1)) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context(1))?;
        parse_subtrees(body, &mut out.excluded)?;
    }
    seq.finish()?;
    r.finish()?;
    // RFC 5280 §4.2.1.10: "Conforming CAs MUST NOT issue certificates where
    // name constraints is an empty sequence. That is, either the
    // permittedSubtrees field or the excludedSubtrees MUST be present."
    if !any_subtrees {
        return Err(Error::Malformed);
    }
    Ok(out)
}

/// True if `mask` is a valid CIDR (contiguous) subnet mask: zero or more
/// high-order 1-bits followed by zero or more low-order 0-bits, big-endian.
/// `0.0.0.0`, `255.255.255.255`, and every `/n` in between (0..=len*8) pass;
/// `0xff00ff00`, `0x80800000`, or any inverted / interleaved pattern fails.
pub(super) fn is_contiguous_cidr_mask(mask: &[u8]) -> bool {
    // Treat the mask as a big-endian unsigned integer m. Then m is contiguous
    // iff `m & (m + 1) == 0` after byte-wise NOT-folding into a u128, which we
    // do per-octet to stay length-agnostic.
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero && b != 0 {
            return false;
        }
        match b {
            0x00 => seen_zero = true,
            0xff => {}
            // Within a single byte the bits must be a high-run of 1s, so
            // !b + 1 must be a power of two (or zero).
            other => {
                seen_zero = true;
                let inv = !other;
                if inv & (inv.wrapping_add(1)) != 0 {
                    return false;
                }
            }
        }
    }
    true
}

/// Validates an IA5String body carrying a name (a dNSName, rfc822Name or
/// uniformResourceIdentifier): every byte must be printable ASCII
/// (`0x20..=0x7E`). Control characters (NUL, newline, ...) and DEL have no
/// place in a name and can confuse a downstream matcher or log sink; a byte
/// above `0x7E` is not IA5 at all.
pub(super) fn ia5_name(value: &[u8]) -> Result<&str, Error> {
    if value.iter().any(|b| !(0x20..=0x7E).contains(b)) {
        return Err(Error::Malformed);
    }
    // Every byte is 0x20..=0x7E, so this is valid UTF-8.
    core::str::from_utf8(value).map_err(|_| Error::Malformed)
}

/// Validates the body of an EXPLICIT `[4] directoryName` - it must be exactly
/// one well-formed `Name` TLV - and returns that TLV.
pub(super) fn directory_name_tlv(value: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(value);
    let name = r.read_element()?;
    r.finish()?;
    let mut nr = Reader::new(name);
    DistinguishedName::decode(&mut nr)?;
    nr.finish()?;
    Ok(name)
}

/// Parses a `GeneralSubtrees` (`SEQUENCE OF GeneralSubtree`) body into `out`.
/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] DEFAULT 0,
/// maximum [1] OPTIONAL }`. RFC 5280 §4.2.1.10 forbids both `minimum` (when
/// not zero) and `maximum` - we refuse anything non-default.
pub(super) fn parse_subtrees(body: &[u8], out: &mut NameSubtrees) -> Result<(), Error> {
    let mut r = Reader::new(body);
    // RFC 5280 §4.2.1.10: `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralSubtree`. A present-but-empty permittedSubtrees would otherwise
    // parse as "no permitted subtree declared" - i.e. unconstrained - when
    // the only sane reading of an empty permitted set is that nothing is
    // permitted. Refuse the malformed encoding outright.
    if r.is_empty() {
        return Err(Error::Malformed);
    }
    while !r.is_empty() {
        let mut subtree = r.read_sequence()?;
        let (t, value) = subtree.read_any()?;
        use GeneralNameForm as Form;
        match Form::decode(t)? {
            Form::Email => out.email.push(ia5_name(value)?.into()),
            // dNSName [2] IMPLICIT IA5String → primitive context 0x82.
            Form::Dns => {
                // Mirror the SAN dNSName validation in `parse_dns_names` for
                // the byte repertoire: any byte outside printable ASCII
                // (control chars, NUL, DEL) is rejected - an embedded NUL or
                // newline in a constraint string can confuse a downstream name
                // matcher or log sink just as it can in a SAN.
                //
                // Unlike a SAN entry, an EMPTY dNSName is legal here and
                // meaningful: RFC 5280 §4.2.1.10 matches a dNSName constraint
                // against any name obtained by adding labels to its left, and
                // the empty string is a suffix of every name. CA/Browser Forum
                // technically-constrained sub-CAs use `excluded: dNSName ""`
                // to forbid DNS names entirely (and a permitted `""` allows
                // them all). It is accepted with exactly those semantics
                // rather than making the certificate Malformed.
                out.dns.push(ia5_name(value)?.into());
            }
            // directoryName [4] EXPLICIT Name → constructed context 0xA4
            // wrapping the `Name` SEQUENCE. The Name must decode as an
            // RDNSequence so the RDN-prefix matcher never meets bytes it
            // cannot split; an empty Name is legal (it is a prefix of every
            // name, so it permits / excludes all distinguished names).
            Form::Directory => out.directory.push(directory_name_tlv(value)?.to_vec()),
            // uniformResourceIdentifier [6] IMPLICIT IA5String → primitive
            // context 0x86. Constrains the host part of a URI (RFC 5280
            // §4.2.1.10).
            Form::Uri => out.uri.push(ia5_name(value)?.into()),
            // iPAddress [7] IMPLICIT OCTET STRING → primitive context 0x87.
            // RFC 5280 §4.2.1.10: constraint is `address || mask`,
            // 8 bytes for IPv4 (4+4) or 32 bytes for IPv6 (16+16). The mask
            // MUST be in CIDR form - contiguous high-order 1-bits followed
            // by contiguous low-order 0-bits (RFC 5280 §4.2.1.10 cites
            // RFC 4632 for the CIDR notation). A non-contiguous mask such
            // as 0xff00ff00 is rejected; otherwise an issuing CA could
            // smuggle a constraint that matches in mask-space but rules
            // out hosts the operator never intended to forbid (or vice
            // versa).
            Form::Ip => {
                let (address, mask) = value.split_at(value.len() / 2);
                if !is_contiguous_cidr_mask(mask) {
                    return Err(Error::Malformed);
                }
                out.ip.push(match value.len() {
                    8 => IpSubtree::V4 {
                        address: address.try_into().map_err(|_| Error::Malformed)?,
                        mask: mask.try_into().map_err(|_| Error::Malformed)?,
                    },
                    32 => IpSubtree::V6 {
                        address: address.try_into().map_err(|_| Error::Malformed)?,
                        mask: mask.try_into().map_err(|_| Error::Malformed)?,
                    },
                    _ => return Err(Error::Malformed),
                });
            }
            // otherName [0], x400Address [3], ediPartyName [5] (all
            // constructed) and registeredID [8] (primitive OID): forms this
            // crate cannot match. Record the form; the validator rejects a
            // subordinate certificate that presents a name of that form
            // (which it could neither admit nor refuse correctly) and
            // ignores the subtree otherwise.
            form @ (Form::Other | Form::X400 | Form::EdiParty | Form::RegisteredId) => {
                out.unsupported_forms.insert(form);
            }
        }
        // RFC 5280 §4.2.1.10: minimum MUST be 0 (the DEFAULT, which DER
        // never encodes explicitly); maximum MUST be absent. Anything else is
        // non-conformant.
        if !subtree.is_empty() {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}
