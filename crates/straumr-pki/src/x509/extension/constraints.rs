//! `nameConstraints` (RFC 5280 §4.2.1.10): the subtrees that an issuer writes, and those that are
//! read. What it means for a name to be within one is for the validation of paths.
use super::{Extension, Kind};
use crate::x509::fault::{ConstraintList, ConstraintRule, NameField, TextName};
use crate::x509::general_name::{
    GeneralName, GeneralNameForm, GeneralNameForms, ia5_name, ip_address,
};
use crate::x509::names::host_base;
use crate::x509::presented::{ComparableHost, UriAuthority};
use crate::x509::{DnsBase, EmailBase, Error, Fault, Mailbox, Name, UriBase};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use straumr_crypto::der::{OidBuf, Reader, encode_sequence, encode_tlv, tag};

/// A dNSName constraint includes the apex unless it starts with a dot.
#[derive(Clone, PartialEq, Eq)]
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

impl core::fmt::Debug for DnsSubtree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DnsSubtree(..)")
    }
}

impl From<&str> for DnsSubtree {
    fn from(value: &str) -> Self {
        if value.is_empty() {
            return Self::Any;
        }
        let Some(value) = ComparableHost::constraint(value) else {
            return Self::Invalid;
        };
        if value.starts_with('.') {
            Self::Subdomains(value.into())
        } else {
            Self::Domain(value.into())
        }
    }
}

/// URI and mailbox host constraints without a leading dot are exact.
#[derive(Clone, PartialEq, Eq)]
pub enum HostSubtree {
    Exact(String),
    /// The suffix includes its leading label separator.
    Subdomains(String),
    /// It is neither a host nor a domain, such as a whole URL or nothing at all,
    /// so what the CA meant is not known. As a permitted subtree it admits no
    /// name of its form, as an excluded one it refuses them all.
    Invalid,
}

impl core::fmt::Debug for HostSubtree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HostSubtree(..)")
    }
}

impl From<&str> for HostSubtree {
    fn from(value: &str) -> Self {
        let Some(value) = ComparableHost::constraint(value) else {
            return Self::Invalid;
        };
        if value.starts_with('.') {
            Self::Subdomains(value.into())
        } else {
            Self::Exact(value.into())
        }
    }
}

/// What is neither a mailbox nor a host or domain, such as `@example.com`, is
/// `Host(HostSubtree::Invalid)`.
#[derive(Clone, PartialEq, Eq)]
pub enum EmailSubtree {
    Mailbox { local: String, domain: String },
    Host(HostSubtree),
}

impl core::fmt::Debug for EmailSubtree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EmailSubtree(..)")
    }
}

impl From<&str> for EmailSubtree {
    fn from(value: &str) -> Self {
        let Some((local, domain)) = value.rsplit_once('@') else {
            return Self::Host(value.into());
        };
        let Some(domain) = ComparableHost::parse(domain) else {
            return Self::Host(HostSubtree::Invalid);
        };
        if local.is_empty() || local.contains('@') {
            return Self::Host(HostSubtree::Invalid);
        }
        Self::Mailbox {
            local: local.into(),
            domain: domain.text().into(),
        }
    }
}

/// A network with a contiguous mask. The address retains any host bits
/// present in the encoding. Only the prefix participates in matching.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IpSubtree {
    address: IpAddr,
    prefix: u8,
}

impl core::fmt::Debug for IpSubtree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IpSubtree(..)")
    }
}

impl IpSubtree {
    /// Refuses prefixes longer than the address.
    pub fn new(address: IpAddr, prefix: u8) -> Result<Self, Error> {
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err(Error::Malformed(Fault::SubtreePrefix));
        }
        Ok(Self { address, prefix })
    }

    /// Reads `address || mask` (RFC 5280 §4.2.1.10): 8 bytes for IPv4 (4+4) or 32 bytes for
    /// IPv6 (16+16). The mask MUST be in CIDR form - contiguous high-order 1-bits followed by
    /// contiguous low-order 0-bits (RFC 5280 §4.2.1.10 cites RFC 4632 for the CIDR notation).
    /// A non-contiguous mask such as 0xff00ff00 is rejected; otherwise an issuing CA could
    /// smuggle a constraint that matches in mask-space but rules out hosts the operator never
    /// intended to forbid (or vice versa).
    fn read(value: &[u8]) -> Result<Self, ConstraintRule> {
        let (address, mask) = value.split_at(value.len() / 2);
        if address.len() != mask.len() {
            return Err(ConstraintRule::AddressLength);
        }
        if !is_contiguous_cidr_mask(mask) {
            return Err(ConstraintRule::Mask);
        }
        let address = ip_address(address).ok_or(ConstraintRule::AddressLength)?;
        // The address has 16 octets at most, and so has the mask.
        let prefix = mask.iter().map(|byte| ones(*byte)).sum();
        let network = Self { address, prefix };
        network.check_base()?;
        Ok(network)
    }

    // SANs cannot carry mapped addresses and matching never crosses families.
    // An excluded mapped base could silently leave its IPv4 hosts unconstrained.
    fn check_base(self) -> Result<(), ConstraintRule> {
        if matches!(self.address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
            return Err(ConstraintRule::MappedAddress);
        }
        Ok(())
    }

    /// The original address.
    pub fn address(self) -> IpAddr {
        self.address
    }

    /// The number of high bits covered by the mask.
    pub fn prefix_len(self) -> u8 {
        self.prefix
    }

    /// Matches only addresses of the same family.
    pub fn contains(self, host: IpAddr) -> bool {
        let common = match (self.address, host) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        common >= u32::from(self.prefix)
    }
}

fn ones(octet: u8) -> u8 {
    octet.count_ones().to_le_bytes()[0]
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameConstraints {
    /// `permittedSubtrees`: for every name form with at least one entry
    /// here, each name of that form in a subordinate certificate must fall
    /// within one of the entries. A form with no entry is unrestricted.
    pub permitted: NameSubtrees,
    /// `excludedSubtrees`: a name matching any entry is refused.
    pub excluded: NameSubtrees,
}

impl NameConstraints {
    /// From the value of the extension.
    #[cfg(all(test, feature = "webpki-roots"))]
    pub(crate) fn from_der(value: &[u8]) -> Result<Self, Error> {
        parse_name_constraints(value)
    }

    /// Unsupported forms appearing in either list.
    pub fn unsupported_forms(&self) -> GeneralNameForms {
        self.permitted
            .unsupported_forms
            .union(self.excluded.unsupported_forms)
    }
}

/// One `GeneralSubtrees` list of a [`NameConstraints`] extension, split by
/// `GeneralName` form.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NameSubtrees {
    pub dns: Vec<DnsSubtree>,
    pub ip: Vec<IpSubtree>,
    pub email: Vec<EmailSubtree>,
    pub uri: Vec<HostSubtree>,
    /// directoryName subtrees. A subtree matches
    /// a distinguished name when its RDN sequence is a prefix of the name's.
    /// Strings are compared without regard to string type, case and runs of
    /// whitespace (RFC 5280 §7.1), and an `x500UniqueIdentifier` that is a BIT
    /// STRING by its bits, unlike issuer and subject in chaining,
    /// which have to be the same bytes. An empty `Name` is a prefix of every
    /// name.
    pub directory: Vec<Name>,
    /// Forms whose presence in a subordinate certificate causes refusal.
    pub unsupported_forms: GeneralNameForms,
}

impl NameSubtrees {
    /// Unsupported forms use one set intersection outside the comparison budget.
    pub(crate) fn comparison_cost(&self) -> usize {
        let Self {
            dns,
            ip,
            email,
            uri,
            directory,
            unsupported_forms: _,
        } = self;
        dns.len() + ip.len() + email.len() + uri.len() + directory.len()
    }
}

impl core::fmt::Debug for NameSubtrees {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NameSubtrees")
            .field("dns", &self.dns.len())
            .field("ip", &self.ip.len())
            .field("email", &self.email.len())
            .field("uri", &self.uri.len())
            .field("directory", &self.directory.len())
            .field("unsupported_forms", &self.unsupported_forms)
            .finish()
    }
}

/// Parses a `nameConstraints` extension body (the inner SEQUENCE of
/// `permittedSubtrees [0] OPTIONAL` and `excludedSubtrees [1] OPTIONAL`).
pub(super) fn parse_name_constraints(value: &[u8]) -> Result<NameConstraints, Error> {
    let mut out = NameConstraints::default();
    let mut seq = Reader::only_sequence(value)?;
    let mut any_subtrees = false;
    // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed tag 0xA0.
    if seq.peek_tag() == Some(tag::context::<0>()) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context::<0>())?;
        parse_subtrees(ConstraintList::Permitted, body, &mut out.permitted)?;
    }
    if seq.peek_tag() == Some(tag::context::<1>()) {
        any_subtrees = true;
        let body = seq.read_tlv(tag::context::<1>())?;
        parse_subtrees(ConstraintList::Excluded, body, &mut out.excluded)?;
    }
    seq.finish()?;
    // RFC 5280 §4.2.1.10: "Conforming CAs MUST NOT issue certificates where
    // name constraints is an empty sequence. That is, either the
    // permittedSubtrees field or the excludedSubtrees MUST be present."
    if !any_subtrees {
        return Err(Error::Malformed(Fault::EmptyNameConstraints));
    }
    Ok(out)
}

/// True if `mask` is a valid CIDR (contiguous) subnet mask: zero or more
/// high-order 1-bits followed by zero or more low-order 0-bits, big-endian.
/// `0.0.0.0`, `255.255.255.255`, and every `/n` in between (0..=len*8) pass;
/// `0xff00ff00`, `0x80800000`, or any inverted / interleaved pattern fails.
fn is_contiguous_cidr_mask(mask: &[u8]) -> bool {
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

/// Parses a `GeneralSubtrees` (`SEQUENCE OF GeneralSubtree`) body into `out`.
/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] DEFAULT 0,
/// maximum [1] OPTIONAL }`. RFC 5280 §4.2.1.10 forbids both `minimum` (when
/// not zero) and `maximum` - we refuse anything non-default.
fn parse_subtrees(list: ConstraintList, body: &[u8], out: &mut NameSubtrees) -> Result<(), Error> {
    let text = |form, value| ia5_name(value).ok_or_else(|| list.breaks(ConstraintRule::Text(form)));
    let mut r = Reader::new(body);
    // RFC 5280 §4.2.1.10: `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF
    // GeneralSubtree`. A present-but-empty permittedSubtrees would otherwise
    // parse as "no permitted subtree declared" - i.e. unconstrained - when
    // the only sane reading of an empty permitted set is that nothing is
    // permitted. Refuse the malformed encoding outright.
    if r.is_empty() {
        return Err(list.breaks(ConstraintRule::Empty));
    }
    while !r.is_empty() {
        let mut subtree = r.read_sequence()?;
        let (t, value) = subtree.read_element()?.parts();
        use GeneralNameForm as Form;
        match Form::decode(t).ok_or_else(|| list.breaks(ConstraintRule::Form))? {
            Form::Email => out.email.push(text(TextName::Email, value)?.into()),
            // dNSName [2] IMPLICIT IA5String → primitive context 0x82.
            Form::Dns => {
                // Mirror the SAN dNSName validation in `dns_san_name` for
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
                out.dns.push(text(TextName::Dns, value)?.into());
            }
            // directoryName [4] EXPLICIT Name → constructed context 0xA4
            // wrapping the `Name` SEQUENCE. The Name must decode as an
            // RDNSequence so the RDN-prefix matcher never meets bytes it
            // cannot split; an empty Name is legal (it is a prefix of every
            // name, so it permits / excludes all distinguished names).
            Form::Directory => {
                let name = Name::from_field(list.name_field(), value)?;
                out.directory.push(name);
            }
            // uniformResourceIdentifier [6] IMPLICIT IA5String → primitive
            // context 0x86. Constrains the host part of a URI (RFC 5280
            // §4.2.1.10).
            Form::Uri => out.uri.push(text(TextName::Uri, value)?.into()),
            // iPAddress [7] IMPLICIT OCTET STRING → primitive context 0x87.
            Form::Ip => out
                .ip
                .push(IpSubtree::read(value).map_err(|rule| list.breaks(rule))?),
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
            return Err(list.breaks(ConstraintRule::Trailing));
        }
    }
    Ok(())
}

impl NameConstraints {
    /// The reader retains invalid bases to enforce fail-closed matching on
    /// a peer path. A grant must never introduce one, even through raw DER.
    pub(crate) fn valid_bases(&self) -> bool {
        let valid_host = |base: &HostSubtree| match base {
            HostSubtree::Exact(s) | HostSubtree::Subdomains(s) => host_base(s),
            HostSubtree::Invalid => false,
        };
        [&self.permitted, &self.excluded].into_iter().all(|set| {
            set.dns.iter().all(|base| match base {
                DnsSubtree::Any => true,
                DnsSubtree::Domain(s) | DnsSubtree::Subdomains(s) => host_base(s),
                DnsSubtree::Invalid => false,
            }) && set.uri.iter().all(valid_host)
                && set.email.iter().all(|base| match base {
                    EmailSubtree::Mailbox { local, domain } => {
                        Mailbox::parse(&alloc::format!("{local}@{domain}")).is_ok()
                    }
                    EmailSubtree::Host(host) => valid_host(host),
                })
                && set.ip.iter().all(|network| network.check_base().is_ok())
                && set
                    .directory
                    .iter()
                    .all(|name| name.check_for_signing(NameField::Subject).is_ok())
        })
    }
}

/// Subtrees to issue. A URI constraint is a host or a suffix, never a URL.
pub enum Subtree {
    Dns(DnsBase),
    Email(EmailBase),
    UriHost(UriBase),
    Ip(IpSubtree),
    Directory(Name),
}

impl TryFrom<&GeneralName> for Subtree {
    type Error = Error;
    /// Convert one name into a constraint. A URI must have an unambiguous
    /// DNS host and an address becomes a single-host prefix.
    fn try_from(name: &GeneralName) -> Result<Self, Error> {
        Ok(match name {
            GeneralName::Dns(text) => Self::Dns(DnsBase::parse(text.as_str())?),
            GeneralName::Email(text) => Self::Email(EmailBase::parse(text.as_str())?),
            GeneralName::Uri(text) => Self::UriHost(UriBase::parse(
                uri_dns_host(text.as_str()).ok_or(Error::Malformed(Fault::HostName))?,
            )?),
            GeneralName::DirectoryName(name) => Self::Directory(name.clone()),
            GeneralName::Ip(ip) => {
                Self::Ip(IpSubtree::new(*ip, if ip.is_ipv4() { 32 } else { 128 })?)
            }
        })
    }
}

/// The host to constrain for `uri`, by the reading that verification has of it. An issuer has to
/// mean one host, so this refuses what verification reads around: text outside of printable
/// ASCII, a backslash or a second `@` in the authority, by which readers find different hosts, and a
/// port that is no number. A leading dot would make a suffix of the host. The URI then goes
/// through the ordinary check of a base as it is, and its colon fails there.
pub(crate) fn uri_dns_host(uri: &str) -> Option<&str> {
    if !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let UriAuthority {
        userinfo,
        host,
        port,
    } = UriAuthority::parse(uri, false)?;
    let ambiguous = userinfo.is_some_and(|text| text.contains(['\\', '@']));
    let numeric = port.is_none_or(|port| port.bytes().all(|b| b.is_ascii_digit()));
    let host = ComparableHost::parse(host)?;
    (!ambiguous && numeric).then_some(host.text())
}

#[derive(Default)]
pub struct ConstraintSet<'a> {
    pub permitted: &'a [Subtree],
    pub excluded: &'a [Subtree],
}

/// Critical nameConstraints. Empty DNS covers every DNS name. Refuse
/// unmappable bases and IPv4-mapped IPv6 addresses before signing.
pub fn name_constraints(
    ConstraintSet {
        permitted,
        excluded,
    }: ConstraintSet<'_>,
) -> Result<Extension, Error> {
    if permitted.is_empty() && excluded.is_empty() {
        return Err(Error::Malformed(Fault::EmptyNameConstraints));
    }
    let mut body = Vec::new();
    if !permitted.is_empty() {
        let subtrees = encode_subtrees(ConstraintList::Permitted, permitted)?;
        // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed context 0xA0.
        body.extend_from_slice(&encode_tlv(tag::Tag::context::<0>(), &subtrees));
    }
    if !excluded.is_empty() {
        let subtrees = encode_subtrees(ConstraintList::Excluded, excluded)?;
        // excludedSubtrees [1] IMPLICIT GeneralSubtrees → constructed context 0xA1.
        body.extend_from_slice(&encode_tlv(tag::Tag::context::<1>(), &subtrees));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Names.oid()),
        critical: Kind::Names.write_critical(),
        value: encode_sequence(&body),
    })
}

fn encode_subtrees(list: ConstraintList, names: &[Subtree]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let text = |value: &str, form, tag: GeneralNameForm, valid: bool| {
        if ia5_name(value.as_bytes()).is_none() {
            return Err(list.breaks(ConstraintRule::Text(form)));
        }
        if !valid {
            return Err(list.breaks(ConstraintRule::InvalidBase));
        }
        Ok(encode_tlv(
            straumr_crypto::der::tag::Tag::new(tag as u8)
                .ok_or_else(|| list.breaks(ConstraintRule::InvalidBase))?,
            value.as_bytes(),
        ))
    };
    for n in names {
        let base = match n {
            Subtree::Dns(s) => text(
                s.as_str(),
                TextName::Dns,
                GeneralNameForm::Dns,
                !matches!(DnsSubtree::from(s.as_str()), DnsSubtree::Invalid),
            )?,
            Subtree::Email(s) => text(
                s.as_str(),
                TextName::Email,
                GeneralNameForm::Email,
                !matches!(
                    EmailSubtree::from(s.as_str()),
                    EmailSubtree::Host(HostSubtree::Invalid)
                ),
            )?,
            Subtree::UriHost(s) => text(
                s.as_str(),
                TextName::Uri,
                GeneralNameForm::Uri,
                !matches!(HostSubtree::from(s.as_str()), HostSubtree::Invalid),
            )?,
            Subtree::Directory(name) => encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Directory as u8 }>(),
                name.to_der(),
            ),
            Subtree::Ip(network) => {
                network.check_base().map_err(|rule| list.breaks(rule))?;
                let mut bytes = match network.address() {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                let prefix = usize::from(network.prefix_len());
                for i in 0..bytes.len() {
                    let ones = prefix.saturating_sub(i * 8).min(8);
                    bytes.push((0xff00_u16 >> ones).to_le_bytes()[0]);
                }
                encode_tlv(
                    straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Ip as u8 }>(),
                    &bytes,
                )
            }
        };
        out.extend_from_slice(&encode_sequence(&base));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
