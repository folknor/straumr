//! X.509 v3 extension types and encoders (RFC 5280 §4.2).
//!
//! Each builder returns a fully-formed [`Extension`] (oid + critical bit +
//! DER-encoded inner value). Pass a slice of these to
//! [`Certificate::issue_with_extensions`](super::Certificate::issue_with_extensions)
//! or
//! [`CertificationRequest::create_with_extensions`](super::CertificationRequest::create_with_extensions).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use super::fault::{ConstraintList, ConstraintRule, ExtensionsField, ExtensionsRule, TextName};
use super::name_constraints::ia5_name;
use super::{CaStatus, Error, Fault, GeneralNameForm, Name, ParseLimit, oid};
use straumr_crypto::der::{
    Oid, OidBuf, Reader, encode_boolean, encode_context, encode_integer, encode_octet_string,
    encode_oid, encode_sequence, encode_tlv, tag,
};
use straumr_crypto::hash::{Digest, Sha1};
use straumr_crypto::keys::{AnyPublicKey, SubjectPublicKeyInfo};

// The certificate vocabulary is separate from those of OCSP and CRLs.
// Keep even opaque known kinds here so adding one requires a role decision.
macro_rules! certificate_kinds {
    ($($kind:ident => $id:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Kind<'a> {
            $($kind,)+
            Unknown(Oid<'a>),
        }

        impl<'a> Kind<'a> {
            #[deny(unreachable_patterns)]
            pub(crate) fn of(id: Oid<'a>) -> Self {
                match id {
                    $(oid::$id => Self::$kind,)+
                    other => Self::Unknown(other),
                }
            }

            pub(crate) const fn oid(self) -> Oid<'a> {
                match self {
                    $(Self::$kind => oid::$id,)+
                    Self::Unknown(id) => id,
                }
            }
        }

        #[test]
        fn certificate_identifiers_round_trip() {
            $(assert_eq!(Kind::of(Kind::$kind.oid()), Kind::$kind);)+
            let unknown = oid::CRL_NUMBER;
            assert_eq!(Kind::of(unknown), Kind::Unknown(unknown));
            assert_eq!(Kind::of(unknown).oid(), unknown);
        }
    };
}

certificate_kinds! {
    Basic => BASIC_CONSTRAINTS,
    Usage => KEY_USAGE,
    Extended => EXT_KEY_USAGE,
    San => SUBJECT_ALT_NAME,
    SubjectKey => SUBJECT_KEY_IDENTIFIER,
    AuthorityKey => AUTHORITY_KEY_IDENTIFIER,
    Names => NAME_CONSTRAINTS,
    Policies => CERTIFICATE_POLICIES,
    Mappings => POLICY_MAPPINGS,
    Constraints => POLICY_CONSTRAINTS,
    InhibitAny => INHIBIT_ANY_POLICY,
    DistributionPoints => CRL_DISTRIBUTION_POINTS,
    Sct => SCT_LIST,
    Poison => CT_POISON,
    NoCheck => ID_PKIX_OCSP_NOCHECK,
}

/// One X.509 v3 extension: oid + critical bit + DER-encoded inner value.
///
/// `value` is the **inner** DER (the body of the `extnValue OCTET STRING`),
/// not including the outer `SEQUENCE { OID, critical?, OCTET STRING }`
/// framing produced when the extension is serialised into a `TBSCertificate`.
#[derive(Clone, PartialEq, Eq)]
pub struct Extension {
    /// The extension's identifier (e.g. `2.5.29.19` for `basicConstraints`).
    pub oid: OidBuf,
    /// Whether the extension is marked critical (RFC 5280 §4.2).
    pub critical: bool,
    /// The inner DER bytes of the extension value (no `OCTET STRING` wrapper).
    pub value: Vec<u8>,
}

// The value can contain names, and even the identifier may be peer-defined.
impl core::fmt::Debug for Extension {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Extension")
            .field("critical", &self.critical)
            .field("value_len", &self.value.len())
            .finish_non_exhaustive()
    }
}

impl Extension {
    /// Serialises this extension as one `Extension ::= SEQUENCE { OID,
    /// critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }` element.
    pub(crate) fn to_der(&self) -> Vec<u8> {
        let mut body = encode_oid(self.oid.as_oid());
        if self.critical {
            body.extend_from_slice(&encode_boolean(true));
        }
        body.extend_from_slice(&encode_octet_string(&self.value));
        encode_sequence(&body)
    }
}

/// One entry in `subjectAltName` / `issuerAltName` / a `nameConstraints`
/// permitted / excluded subtree. Mirrors RFC 5280 §4.2.1.6 `GeneralName`.
#[derive(Clone, PartialEq, Eq)]
pub enum GeneralName {
    /// `dNSName` (`[2] IA5String`). Encoded as ASCII.
    Dns(String),
    /// An IPv4 or IPv6 address.
    Ip(IpAddr),
    /// `rfc822Name` (`[1] IA5String`).
    Email(String),
    /// `uniformResourceIdentifier` (`[6] IA5String`).
    Uri(String),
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
            GeneralName::Email(s) => encode_tlv(GeneralNameForm::Email as u8, s.as_bytes()),
            // [2] IMPLICIT IA5String → primitive context tag 0x82.
            GeneralName::Dns(s) => encode_tlv(GeneralNameForm::Dns as u8, s.as_bytes()),
            // [4] EXPLICIT Name → constructed context tag 0xA4 wrapping the
            // Name SEQUENCE (EXPLICIT because Name is a CHOICE).
            GeneralName::DirectoryName(name) => {
                encode_tlv(GeneralNameForm::Directory as u8, name.to_der())
            }
            // [6] IMPLICIT IA5String → primitive context tag 0x86.
            GeneralName::Uri(s) => encode_tlv(GeneralNameForm::Uri as u8, s.as_bytes()),
            // [7] IMPLICIT OCTET STRING → primitive context tag 0x87.
            GeneralName::Ip(IpAddr::V4(ip)) => encode_tlv(GeneralNameForm::Ip as u8, &ip.octets()),
            GeneralName::Ip(IpAddr::V6(ip)) => encode_tlv(GeneralNameForm::Ip as u8, &ip.octets()),
        }
    }
}

macro_rules! key_usage_bits {
    ($($name:ident = $index:literal),+ $(,)?) => {
        /// A named X.509 key usage, in BIT STRING order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum KeyUsageBit {
            $(#[doc = concat!("BIT STRING bit ", stringify!($index), ".")]
            $name = $index,)+
        }

        impl KeyUsageBits {
            const DEFINED: u16 = 0 $(| Self::from_bit(KeyUsageBit::$name).0)+;
            const fn width() -> usize { (u16::BITS - Self::DEFINED.leading_zeros()).div_ceil(8) as usize }
        }
    };
}

key_usage_bits! {
    DigitalSignature = 0,
    NonRepudiation = 1,
    KeyEncipherment = 2,
    DataEncipherment = 3,
    KeyAgreement = 4,
    KeyCertSign = 5,
    CrlSign = 6,
    EncipherOnly = 7,
    DecipherOnly = 8,
}

/// The presence and contents of an X.509 keyUsage extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum KeyUsage {
    /// The certificate carries no keyUsage restriction.
    #[default]
    Absent,
    /// The certificate declares these usages.
    Present(KeyUsageBits),
}

impl KeyUsage {
    /// Whether the extension allows this usage.
    pub fn permits(self, bit: KeyUsageBit) -> bool {
        matches!(self, Self::Absent) || self.is_set(bit)
    }

    /// Whether the certificate explicitly asserts this usage.
    pub fn is_set(self, bit: KeyUsageBit) -> bool {
        matches!(self, Self::Present(bits) if bits.contains(KeyUsageBits::from_bit(bit)))
    }

    /// A usage that is asserted here and that a key of this kind must not have.
    /// RFC 9881 §5 has such a rule for ML-DSA. A present KeyUsage already has at
    /// least one known bit by construction in the DER reader. Role checks still
    /// apply separately.
    pub(crate) fn forbidden_for(self, key: &AnyPublicKey) -> Option<KeyUsageBit> {
        usage_rules(key)
            .iter()
            .copied()
            .find(|&bit| self.is_set(bit))
    }
}

/// Keys with forbidden bits require readable usage to enforce the restriction.
pub(crate) fn usage_rules(key: &AnyPublicKey) -> &'static [KeyUsageBit] {
    use KeyUsageBit::*;
    match key {
        AnyPublicKey::MlDsa(_) => &[
            KeyEncipherment,
            DataEncipherment,
            KeyAgreement,
            EncipherOnly,
            DecipherOnly,
        ],
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_) => &[],
    }
}

/// A purpose in the extendedKeyUsage extension. Standard purposes borrow
/// their constant, so checking a purpose never allocates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPurpose(OidBuf);

impl KeyPurpose {
    pub const SERVER_AUTH: Self = Self::from_static(oid::ID_KP_SERVER_AUTH);
    pub const CLIENT_AUTH: Self = Self::from_static(oid::ID_KP_CLIENT_AUTH);
    pub const OCSP_SIGNING: Self = Self::from_static(oid::ID_KP_OCSP_SIGNING);
    pub const ANY: Self = Self::from_static(oid::ANY_EXTENDED_KEY_USAGE);

    /// The purpose that a constant names.
    pub const fn from_static(oid: Oid<'static>) -> Self {
        Self(OidBuf::from_static(oid))
    }

    /// Its object identifier.
    pub fn oid(&self) -> Oid<'_> {
        self.0.as_oid()
    }
}

impl From<OidBuf> for KeyPurpose {
    fn from(oid: OidBuf) -> Self {
        Self(oid)
    }
}

/// A policy identifier in certificatePolicies or policyMappings. The order is that of
/// [`Oid`], which is not one of numbers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PolicyOid(OidBuf);

impl PolicyOid {
    pub const ANY: Self = Self::from_static(oid::ANY_POLICY);

    /// The policy that a constant names. One from a configuration is made from
    /// [`OidBuf::from_arcs`].
    pub const fn from_static(oid: Oid<'static>) -> Self {
        Self(OidBuf::from_static(oid))
    }

    /// Its object identifier.
    pub fn oid(&self) -> Oid<'_> {
        self.0.as_oid()
    }
}

impl From<OidBuf> for PolicyOid {
    fn from(oid: OidBuf) -> Self {
        Self(oid)
    }
}

/// The presence and purpose OIDs of an X.509 extended key usage extension.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum ExtendedKeyUsage {
    #[default]
    Absent,
    Present(Vec<KeyPurpose>),
}

impl ExtendedKeyUsage {
    /// True only for an explicitly asserted purpose.
    pub fn contains(&self, purpose: &KeyPurpose) -> bool {
        matches!(self, Self::Present(purposes) if purposes.contains(purpose))
    }
}

/// A set of X.509 key usages. The first BIT STRING octet occupies the
/// low byte of the mask, and the second octet occupies the high byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyUsageBits(pub(super) u16);

impl KeyUsageBits {
    /// `digitalSignature` (BIT STRING bit 0).
    pub const DIGITAL_SIGNATURE: Self = Self::from_bit(KeyUsageBit::DigitalSignature);
    /// `nonRepudiation` (BIT STRING bit 1) - sometimes called
    /// `contentCommitment` in newer profiles.
    pub const NON_REPUDIATION: Self = Self::from_bit(KeyUsageBit::NonRepudiation);
    /// `keyEncipherment` (BIT STRING bit 2).
    pub const KEY_ENCIPHERMENT: Self = Self::from_bit(KeyUsageBit::KeyEncipherment);
    /// `dataEncipherment` (BIT STRING bit 3).
    pub const DATA_ENCIPHERMENT: Self = Self::from_bit(KeyUsageBit::DataEncipherment);
    /// `keyAgreement` (BIT STRING bit 4).
    pub const KEY_AGREEMENT: Self = Self::from_bit(KeyUsageBit::KeyAgreement);
    /// `keyCertSign` (BIT STRING bit 5).
    pub const KEY_CERT_SIGN: Self = Self::from_bit(KeyUsageBit::KeyCertSign);
    /// `cRLSign` (BIT STRING bit 6).
    pub const CRL_SIGN: Self = Self::from_bit(KeyUsageBit::CrlSign);
    /// `encipherOnly` (BIT STRING bit 7).
    pub const ENCIPHER_ONLY: Self = Self::from_bit(KeyUsageBit::EncipherOnly);
    /// `decipherOnly` (BIT STRING bit 8, second byte).
    pub const DECIPHER_ONLY: Self = Self::from_bit(KeyUsageBit::DecipherOnly);

    const fn from_bit(bit: KeyUsageBit) -> Self {
        let index = bit as u16;
        Self(0x80 >> (index % 8) << (8 * (index / 8)))
    }

    /// An empty bit-mask.
    pub fn empty() -> Self {
        Self(0)
    }

    /// `true` if every bit in `other` is set in `self`.
    pub fn contains(&self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Set every bit from `other` in `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// `true` if no bits are set.
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// The BIT STRING that ends with the last bit that is set.
    fn to_der(self) -> Vec<u8> {
        let [first, second] = self.0.to_le_bytes();
        let last = if second == 0 { first } else { second };
        let unused = u8::try_from(last.trailing_zeros()).expect("an octet has eight bits");
        let value = [unused, first, second];
        let len = if second == 0 { 2 } else { 3 };
        encode_tlv(tag::BIT_STRING, &value[..len])
    }
}

pub(crate) fn parse_key_usage(value: &[u8]) -> Result<KeyUsage, Error> {
    // Parse the BIT STRING manually so we accept non-zero unused-
    // bits prefixes (the `Reader::read_bit_string` helper only
    // handles `unused_bits == 0`, which is fine for SPKI keys but
    // not for `keyUsage`).
    let mut r = Reader::new(value);
    let raw = r.read_tlv(tag::BIT_STRING)?;
    let refuse = |fault| Err(Error::Malformed(fault));
    if !straumr_crypto::der::is_canonical_bit_string(raw) {
        return refuse(Fault::KeyUsageBits);
    }
    let unused = raw[0];
    let bytes = &raw[1..];
    // DER §11.2.2 (named bit list): trailing zero bits are
    // removed, so the final content octet is never 0x00 and
    // `KeyUsage` (nine named bits) never needs more than two
    // octets. Anything longer either carries bits RFC 5280 does
    // not define or pads with zero octets a strict decoder
    // would not emit - reject both rather than silently ignore
    // the extra octets.
    if bytes.len() > KeyUsageBits::width() {
        return refuse(Fault::KeyUsageLength);
    }
    let Some(last) = bytes.last() else {
        return refuse(Fault::KeyUsageEmpty);
    };
    // Equality with the trailing-zero count also checks that all unused bits are zero.
    if last.trailing_zeros() != u32::from(unused) {
        return refuse(Fault::KeyUsagePadding);
    }
    let mask = u16::from_le_bytes([bytes[0], bytes.get(1).copied().unwrap_or_default()]);
    if mask & !KeyUsageBits::DEFINED != 0 {
        return refuse(Fault::KeyUsageUndefined);
    }
    // No trailing bytes after the BIT STRING inside extnValue.
    r.finish()?;

    Ok(KeyUsage::Present(KeyUsageBits(mask)))
}

impl core::ops::BitOr for KeyUsageBits {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for KeyUsageBits {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

// --- builders ---------------------------------------------------------------

/// The role granted by an issuer. An end entity has no path length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredRole {
    EndEntity,
    Ca { path_len: Option<u32> },
}

/// A critical basicConstraints extension.
pub fn basic_constraints(role: DeclaredRole) -> Extension {
    let mut body = Vec::new();
    if let DeclaredRole::Ca { path_len } = role {
        body.extend_from_slice(&encode_boolean(true));
        if let Some(n) = path_len {
            // pathLenConstraint is INTEGER. Encode as the minimal big-endian
            // unsigned magnitude; encode_integer adds a leading 0x00 if the
            // high bit would otherwise be set.
            let be = n.to_be_bytes();
            body.extend_from_slice(&encode_integer(&be));
        }
    }
    Extension {
        oid: OidBuf::from_static(Kind::Basic.oid()),
        critical: true,
        value: encode_sequence(&body),
    }
}

/// `keyUsage` (RFC 5280 §4.2.1.3). Always critical per the RFC's SHOULD.
///
/// The BIT STRING value carries the minimal trailing-zero-trimmed wire form
/// described in DER §11.2.2: bits beyond the last 1 are dropped, the
/// unused-bits prefix is updated accordingly.
///
/// # Errors
///
/// At least one usage must be set.
pub fn key_usage(bits: KeyUsageBits) -> Result<Extension, Error> {
    if bits.is_empty() {
        return Err(Error::Malformed(Fault::KeyUsageEmpty));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Usage.oid()),
        critical: true,
        value: bits.to_der(),
    })
}

/// `extendedKeyUsage` (RFC 5280 §4.2.1.12). Non-critical by default per
/// the RFC's recommendation. Each entry is one purpose OID.
///
/// # Errors
///
/// At least one purpose is required.
pub fn extended_key_usage(oids: &[Oid<'_>]) -> Result<Extension, Error> {
    if oids.is_empty() {
        return Err(Error::Malformed(Fault::EmptyExtendedKeyUsage));
    }
    let mut body = Vec::new();
    for &o in oids {
        body.extend_from_slice(&encode_oid(o));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Extended.oid()),
        critical: false,
        value: encode_sequence(&body),
    })
}

/// `subjectAltName` (RFC 5280 §4.2.1.6). Non-critical when subject is
/// non-empty; the caller is expected to mark it critical (by post-mutating
/// the returned struct) when the subject DN is empty.
///
/// # Errors
///
/// Refuses an empty list or a name that fails the signing checks.
pub fn subject_alt_name(names: &[GeneralName]) -> Result<Extension, Error> {
    let mut body = Vec::new();
    for n in names {
        body.extend_from_slice(&n.to_der());
    }
    let value = encode_sequence(&body);
    super::cert::SubjectAltNames::check_for_signing(&value)?;
    Ok(Extension {
        oid: OidBuf::from_static(Kind::San.oid()),
        critical: false,
        value,
    })
}

/// `subjectKeyIdentifier` (RFC 5280 §4.2.1.2). Non-critical.
///
/// The identifier of `key` is computed by method 1 of the RFC: SHA-1 over the
/// public key bits alone, without the rest of the `SubjectPublicKeyInfo`.
///
/// # Errors
///
/// The error of reading those bits back out of the key's own encoding.
pub fn subject_key_identifier(key: &AnyPublicKey) -> Result<Extension, Error> {
    let spki = key.to_spki_der();
    Ok(identifier_from_bits(
        SubjectPublicKeyInfo::from_der(&spki)?.key(),
    ))
}

fn identifier_from_bits(bits: &[u8]) -> Extension {
    let hash = Sha1::digest(bits);
    subject_key_identifier_raw(&hash)
}

/// Wraps an existing identifier such as one read by [`super::Certificate::subject_key_identifier`].
pub fn subject_key_identifier_raw(ski: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::SubjectKey.oid()),
        critical: false,
        value: encode_octet_string(ski),
    }
}

/// `authorityKeyIdentifier` (RFC 5280 §4.2.1.1) carrying just the issuer's
/// keyIdentifier. Non-critical.
pub fn authority_key_identifier(issuer_ski: &[u8]) -> Extension {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
    // [0] IMPLICIT OCTET STRING is a primitive context-specific tag 0x80.
    let ki = encode_tlv(tag::context_primitive::<0>(), issuer_ski);
    Extension {
        oid: OidBuf::from_static(Kind::AuthorityKey.oid()),
        critical: false,
        value: encode_sequence(&ki),
    }
}

/// Subtrees to issue. A URI constraint is a host or a suffix, never a URL.
pub enum Subtree {
    Dns(String),
    Email(String),
    UriHost(String),
    Ip(super::IpSubtree),
    Directory(Name),
}

impl Subtree {
    /// Interpret text as constraint bases and single addresses as host prefixes.
    /// For a hierarchical URI, constrain its exact DNS host. Bare hosts and
    /// leading-dot suffixes are already bases. [`name_constraints`] rejects a
    /// URI without an unambiguous DNS host when it knows which list to report.
    pub fn from_names(names: &[GeneralName]) -> Vec<Self> {
        names
            .iter()
            .map(|name| match name {
                GeneralName::Dns(text) => Self::Dns(text.clone()),
                GeneralName::Email(text) => Self::Email(text.clone()),
                GeneralName::Uri(text) => Self::UriHost(uri_dns_host(text).unwrap_or(text).into()),
                GeneralName::DirectoryName(name) => Self::Directory(name.clone()),
                GeneralName::Ip(ip) => Self::Ip(
                    super::IpSubtree::new(*ip, if ip.is_ipv4() { 32 } else { 128 })
                        .expect("address width"),
                ),
            })
            .collect()
    }
}

/// The host to constrain for `uri`, by the reading that verification has of it. An issuer has to
/// mean one host, so this refuses what verification reads around: text outside of printable
/// ASCII, a backslash or a second `@` in the authority, by which readers find different hosts, and a
/// port that is no number. A leading dot would make a suffix of the host. The URI then goes
/// through the ordinary check of a base as it is, and its colon fails there.
fn uri_dns_host(uri: &str) -> Option<&str> {
    use crate::ident::{UriAuthority, is_plain_host, strip_trailing_dot};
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
    let host = strip_trailing_dot(host);
    (!ambiguous && numeric && is_plain_host(host)).then_some(host)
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
        body.extend_from_slice(&encode_tlv(tag::context::<0>(), &subtrees));
    }
    if !excluded.is_empty() {
        let subtrees = encode_subtrees(ConstraintList::Excluded, excluded)?;
        // excludedSubtrees [1] IMPLICIT GeneralSubtrees → constructed context 0xA1.
        body.extend_from_slice(&encode_tlv(tag::context::<1>(), &subtrees));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Names.oid()),
        critical: true,
        value: encode_sequence(&body),
    })
}

fn encode_subtrees(list: ConstraintList, names: &[Subtree]) -> Result<Vec<u8>, Error> {
    use super::{DnsSubtree, EmailSubtree, HostSubtree};
    let mut out = Vec::new();
    let text = |value: &str, form, tag: GeneralNameForm, valid: bool| {
        if ia5_name(value.as_bytes()).is_none() {
            return Err(list.breaks(ConstraintRule::Text(form)));
        }
        if !valid {
            return Err(list.breaks(ConstraintRule::InvalidBase));
        }
        Ok(encode_tlv(tag as u8, value.as_bytes()))
    };
    for n in names {
        let base = match n {
            Subtree::Dns(s) => text(
                s,
                TextName::Dns,
                GeneralNameForm::Dns,
                !matches!(DnsSubtree::from(s.as_str()), DnsSubtree::Invalid),
            )?,
            Subtree::Email(s) => text(
                s,
                TextName::Email,
                GeneralNameForm::Email,
                !matches!(
                    EmailSubtree::from(s.as_str()),
                    EmailSubtree::Host(HostSubtree::Invalid)
                ),
            )?,
            Subtree::UriHost(s) => text(
                s,
                TextName::Uri,
                GeneralNameForm::Uri,
                !matches!(HostSubtree::from(s.as_str()), HostSubtree::Invalid),
            )?,
            Subtree::Directory(name) => encode_tlv(GeneralNameForm::Directory as u8, name.to_der()),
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
                encode_tlv(GeneralNameForm::Ip as u8, &bytes)
            }
        };
        out.extend_from_slice(&encode_sequence(&base));
    }
    Ok(out)
}

/// `certificatePolicies` (RFC 5280 §4.2.1.4). Non-critical.
///
/// Each entry encodes only its `policyIdentifier` OID; policy qualifiers are
/// not emitted.
///
/// # Errors
///
/// Refuses an empty list, duplicate identifiers or more entries than the reader accepts.
pub fn certificate_policies(policy_oids: &[&PolicyOid]) -> Result<Extension, Error> {
    if policy_oids.is_empty() {
        return Err(Error::Malformed(Fault::EmptyPolicies));
    }
    let mut body = Vec::new();
    for (i, o) in policy_oids.iter().enumerate() {
        admit_policy(&policy_oids[..i], o)?;
        // PolicyInformation ::= SEQUENCE { policyIdentifier OID, policyQualifiers? ... }
        body.extend_from_slice(&encode_sequence(&encode_oid(o.oid())));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Policies.oid()),
        critical: false,
        value: encode_sequence(&body),
    })
}

/// The direction of a mapping to encode.
#[derive(Clone, Copy, Debug)]
pub struct Mapping<'a> {
    pub issuer: &'a PolicyOid,
    pub subject: &'a PolicyOid,
}

/// A checked mapping. Neither endpoint can be anyPolicy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyMapping {
    issuer: PolicyOid,
    subject: PolicyOid,
}
impl TryFrom<Mapping<'_>> for PolicyMapping {
    type Error = Error;
    fn try_from(pair: Mapping<'_>) -> Result<Self, Error> {
        Self::decode(0, pair.issuer.oid(), pair.subject.oid())
    }
}
impl PolicyMapping {
    pub fn issuer(&self) -> &PolicyOid {
        &self.issuer
    }
    pub fn subject(&self) -> &PolicyOid {
        &self.subject
    }
    pub(super) fn decode(
        previous: usize,
        issuer: Oid<'_>,
        subject: Oid<'_>,
    ) -> Result<Self, Error> {
        check_mapping(previous, issuer, subject)?;
        Ok(Self {
            issuer: OidBuf::from(issuer).into(),
            subject: OidBuf::from(subject).into(),
        })
    }
}

/// `policyMappings` (RFC 5280 §4.2.1.5). Each pair is
/// `(issuerDomainPolicy, subjectDomainPolicy)`. The RFC marks this
/// SHOULD-critical; emitted critical here.
///
/// # Errors
///
/// Refuses an empty list, anyPolicy on either side or more pairs than the reader accepts.
pub fn policy_mappings(pairs: &[Mapping<'_>]) -> Result<Extension, Error> {
    if pairs.is_empty() {
        return Err(Error::Malformed(Fault::EmptyPolicyMappings));
    }
    let mut body = Vec::new();
    for (i, &Mapping { issuer, subject }) in pairs.iter().enumerate() {
        check_mapping(i, issuer.oid(), subject.oid())?;
        // PolicyMapping ::= SEQUENCE { issuerDomainPolicy OID,
        //                              subjectDomainPolicy OID }
        let pair = [encode_oid(issuer.oid()), encode_oid(subject.oid())].concat();
        body.extend_from_slice(&encode_sequence(&pair));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Mappings.oid()),
        critical: true,
        value: encode_sequence(&body),
    })
}

pub(super) fn admit_policy<T: Eq>(seen: &[T], next: &T) -> Result<(), Error> {
    if seen.contains(next) {
        return Err(Error::Malformed(Fault::DuplicatePolicy));
    }
    ParseLimit::CertificatePolicies.check(seen.len() + 1)
}

/// RFC 5280 §4.2.1.5: neither domain policy may be anyPolicy.
pub(super) fn check_mapping(
    previous: usize,
    issuer: Oid<'_>,
    subject: Oid<'_>,
) -> Result<(), Error> {
    if issuer == oid::ANY_POLICY {
        return Err(Error::Malformed(Fault::MappedFromAnyPolicy));
    }
    if subject == oid::ANY_POLICY {
        return Err(Error::Malformed(Fault::MappedToAnyPolicy));
    }
    ParseLimit::PolicyMappings.check(previous + 1)
}

/// Skip counts for policyConstraints. Omit a counter to leave it unconstrained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyCounters {
    pub require_explicit: Option<u32>,
    pub inhibit_mapping: Option<u32>,
}

/// At least one counter is present. Counts above u32::MAX saturate on
/// inspection. Use the original extension bytes to preserve larger integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConstraints(PolicyCounters);
impl PolicyConstraints {
    pub fn counters(self) -> PolicyCounters {
        self.0
    }
}
impl TryFrom<PolicyCounters> for PolicyConstraints {
    type Error = Error;
    fn try_from(counters: PolicyCounters) -> Result<Self, Error> {
        if counters.require_explicit.is_none() && counters.inhibit_mapping.is_none() {
            return Err(Error::Malformed(Fault::EmptyPolicyConstraints));
        }
        Ok(Self(counters))
    }
}

/// `policyConstraints` (RFC 5280 §4.2.1.11). `require_explicit` and
/// `inhibit_mapping` are the two OPTIONAL `SkipCerts` (INTEGER) fields. Always
/// critical (the RFC mandates it).
///
/// # Errors
///
/// At least one of the two fields must be present.
pub fn policy_constraints(counters: PolicyCounters) -> Result<Extension, Error> {
    let PolicyConstraints(PolicyCounters {
        require_explicit,
        inhibit_mapping,
    }) = counters.try_into()?;
    let mut body = Vec::new();
    // requireExplicitPolicy [0] IMPLICIT SkipCerts - IMPLICIT INTEGER, so the
    // INTEGER body is carried under the primitive context tag 0x80.
    if let Some(n) = require_explicit {
        body.extend_from_slice(&straumr_crypto::der::encode_unsigned(
            tag::context_primitive::<0>(),
            &n.to_be_bytes(),
        ));
    }
    if let Some(n) = inhibit_mapping {
        body.extend_from_slice(&straumr_crypto::der::encode_unsigned(
            tag::context_primitive::<1>(),
            &n.to_be_bytes(),
        ));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Constraints.oid()),
        critical: true,
        value: encode_sequence(&body),
    })
}

/// `inhibitAnyPolicy` (RFC 5280 §4.2.1.14). The value is a bare `SkipCerts`
/// INTEGER. Always critical (the RFC mandates it).
pub fn inhibit_any_policy(skip_certs: u32) -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::InhibitAny.oid()),
        critical: true,
        value: encode_integer(&skip_certs.to_be_bytes()),
    }
}

/// `cRLDistributionPoints` (RFC 5280 §4.2.1.13). Non-critical.
///
/// Each URL becomes a `DistributionPoint` with the URI carried as a
/// `fullName [0]` `GeneralName::uniformResourceIdentifier`.
///
/// # Errors
///
/// Requires at least one URL. Each must be nonblank printable ASCII.
/// URL syntax is up to the caller.
pub fn crl_distribution_points(urls: &[&str]) -> Result<Extension, Error> {
    if urls.is_empty() {
        return Err(Error::Malformed(Fault::EmptyDistributionPoints));
    }
    let mut body = Vec::new();
    for url in urls {
        let text =
            ia5_name(url.as_bytes()).ok_or(Error::Malformed(Fault::DistributionPointText))?;
        if text.trim().is_empty() {
            return Err(Error::Malformed(Fault::DistributionPointBlank));
        }
        // GeneralName::uniformResourceIdentifier [6] IA5String → tag 0x86.
        let gn = encode_tlv(GeneralNameForm::Uri as u8, url.as_bytes());
        // DistributionPointName ::= CHOICE { fullName [0] GeneralNames, ... }
        // [0] IMPLICIT GeneralNames → constructed context tag 0xA0.
        let dpn = encode_tlv(tag::context::<0>(), &gn);
        // DistributionPoint ::= SEQUENCE {
        //   distributionPoint [0] DistributionPointName OPTIONAL,
        //   reasons [1] ReasonFlags OPTIONAL,
        //   cRLIssuer [2] GeneralNames OPTIONAL }
        // We emit only distributionPoint, wrapped in [0] EXPLICIT.
        let dp_inner = encode_context::<0>(&dpn);
        body.extend_from_slice(&encode_sequence(&dp_inner));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::DistributionPoints.oid()),
        critical: false,
        value: encode_sequence(&body),
    })
}

/// `SignedCertificateTimestampList` embedded-SCT extension
/// (1.3.6.1.4.1.11129.2.4.2, RFC 6962 §3.3). `tls_sct_list` is the
/// TLS-serialized `SignedCertificateTimestampList` (its own 2-byte total
/// length prefix included); this wraps it in the DER `OCTET STRING` the
/// extension's `extnValue` carries. Non-critical (RFC 6962 §3.3). Primarily a
/// test / tooling helper - CAs normally obtain this list from the logs.
pub fn sct_list(tls_sct_list: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::Sct.oid()),
        critical: false,
        value: encode_octet_string(tls_sct_list),
    }
}

/// `CT Precertificate Poison` extension (1.3.6.1.4.1.11129.2.4.3, RFC 6962
/// §3.1). Critical, value is `DER NULL`. Marks a precertificate.
pub fn ct_poison() -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::Poison.oid()),
        critical: true,
        value: straumr_crypto::der::encode_null(),
    }
}

/// The most entries read in one list of extensions, wherever it stands: a certificate, a
/// request, a CRL or one of its entries, an OCSP response or one of its rows.
///
/// Each identifier is compared with all before it, so a list costs the square of its
/// length, and most are read before any signature is checked. A 128 KiB list of small
/// distinct extensions would cost tens of millions of comparisons. Real certificates have
/// well under twenty (the CA/Browser Forum profile lists about a dozen) and the others
/// fewer, so this leaves room for extensions of the issuer's own.
pub(super) use super::limits::EXTENSIONS as MAX_EXTENSIONS;

/// One extension where it stands in an encoding.
#[derive(Clone, Copy)]
pub(crate) struct ExtensionRef<'a> {
    /// All of it, for whoever puts it into another structure as it is.
    pub der: &'a [u8],
    pub id: Oid<'a>,
    pub critical: bool,
    /// The contents of `extnValue`, which nobody has looked into.
    pub value: &'a [u8],
}

impl<'a> ExtensionRef<'a> {
    fn read(field: ExtensionsField, list: &mut Reader<'a>) -> Result<Self, Error> {
        let before = list.remaining();
        let mut fields = list.read_sequence()?;
        let der = &before[..before.len() - list.remaining().len()];
        let id = fields.read_oid()?;
        let critical = read_default_false_boolean(
            &mut fields,
            Fault::Extensions(field, ExtensionsRule::CriticalFalse),
        )?;
        let value = fields.read_octet_string()?;
        fields.finish()?;
        Ok(Self {
            der,
            id,
            critical,
            value,
        })
    }
}

impl From<ExtensionRef<'_>> for Extension {
    fn from(extension: ExtensionRef<'_>) -> Self {
        Self {
            oid: extension.id.into(),
            critical: extension.critical,
            value: extension.value.to_vec(),
        }
    }
}

/// A list of extensions whose structure is in order: at least one, none of them twice, at
/// most [`MAX_EXTENSIONS`], each framed as DER and with nothing left over. A default one
/// stands for a list that is absent.
///
/// Nobody else reads a list of extensions. What an identifier or a value means, and
/// whether a critical one is known, is for the caller.
///
/// Each is framed once and kept, since nearly everybody who has the list goes through it again.
/// The first has a place of its own: an entry of a CRL that has any nearly always has one,
/// there are many entries, and none of them allocates for that.
#[derive(Default)]
pub(crate) struct Extensions<'a> {
    first: Option<ExtensionRef<'a>>,
    others: Vec<ExtensionRef<'a>>,
}

impl<'a> Extensions<'a> {
    /// Reads the `Extensions` that come next in `reader`.
    pub(crate) fn read(field: ExtensionsField, reader: &mut Reader<'a>) -> Result<Self, Error> {
        let mut rest = reader.read_sequence()?;
        // `SEQUENCE SIZE (1..MAX)` (RFC 5280 §4.1): whoever has none leaves the field out.
        if rest.is_empty() {
            return Err(field.breaks(ExtensionsRule::Empty));
        }
        let first = ExtensionRef::read(field, &mut rest)?;
        let others = if rest.is_empty() {
            Vec::new()
        } else {
            Self::read_others(field, first.id, rest)?
        };
        Ok(Self {
            first: Some(first),
            others,
        })
    }

    /// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance of a
    /// particular extension." Of two readers one can go by the first and the other by the
    /// last, and so read a different policy from the same signed bytes.
    fn read_others(
        field: ExtensionsField,
        first: Oid<'a>,
        mut rest: Reader<'a>,
    ) -> Result<Vec<ExtensionRef<'a>>, Error> {
        let reserve = super::limits::EXTENSION_RESERVE.min(MAX_EXTENSIONS - 1);
        let mut others: Vec<ExtensionRef<'a>> = Vec::with_capacity(reserve);
        while !rest.is_empty() {
            let next = ExtensionRef::read(field, &mut rest)?;
            let seen = core::iter::once(first).chain(others.iter().map(|other| other.id));
            admit_extension(field, seen, next.id)?;
            others.push(next);
        }
        Ok(others)
    }

    /// Reads `[number] EXPLICIT Extensions OPTIONAL`, which is the last field of every
    /// structure that has one: `rest` is what comes after the other fields.
    ///
    /// Any other element is refused. To take it for the end of the structure would hide
    /// every extension that comes after it, critical ones included.
    pub(crate) fn read_last_field(
        field: ExtensionsField,
        mut rest: Reader<'a>,
        number: u8,
    ) -> Result<Self, Error> {
        let Some(found) = rest.peek_tag() else {
            return Ok(Self::default());
        };
        if found
            != tag::ShortTag::new(number)
                .expect("fixed field number")
                .constructed()
        {
            return Err(field.breaks(ExtensionsRule::Unexpected));
        }
        let mut wrapper = Reader::new(rest.read_tlv(found)?);
        rest.finish()?;
        let extensions = Self::read(field, &mut wrapper)?;
        wrapper.finish()?;
        Ok(extensions)
    }

    /// Whether the field is absent: one that is there has an entry.
    pub(crate) fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// All of them in their order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = ExtensionRef<'a>> {
        self.first.iter().chain(&self.others).copied()
    }

    /// The one with this identifier.
    pub(crate) fn get(&self, id: Oid<'_>) -> Option<ExtensionRef<'a>> {
        self.iter().find(|extension| extension.id == id)
    }
}

// Check the current entry for a duplicate before charging it. Never
// inspect later entries once this one exceeds the limit.
pub(super) fn admit_extension<'a>(
    field: ExtensionsField,
    seen: impl Iterator<Item = Oid<'a>>,
    next: Oid<'_>,
) -> Result<(), Error> {
    let mut count = 1;
    for id in seen {
        if is_same(id, next) {
            return Err(field.breaks(ExtensionsRule::Duplicate));
        }
        count += 1;
    }
    if count > ParseLimit::Extensions.max() {
        return Err(Error::ExtensionLimit(field, count - 1));
    }
    Ok(())
}

/// Whether two identifiers are equal. Most in a list are of one length and differ in the last
/// octet, and to look at that first saves nearly every call to compare the rest.
fn is_same(a: Oid<'_>, b: Oid<'_>) -> bool {
    a.body().last() == b.body().last() && a == b
}

/// Reads a `BOOLEAN DEFAULT FALSE` field at the reader's current position: an
/// `Extension`'s `critical` and `BasicConstraints`' `cA`.
///
/// Absent yields `false`, `TRUE` yields `true`. An explicit `FALSE` is
/// `spelled_out`: DER (X.690 §11.5) forbids encoding a value equal
/// to its DEFAULT, and a decoder that tolerates it accepts an encoding a
/// strict peer rejects - the kind of disagreement that lets two parsers
/// read different policy from the same bytes. The embedded root bundle
/// and the fixtures all omit the default, so there is nothing to grandfather.
fn read_default_false_boolean(r: &mut Reader<'_>, spelled_out: Fault) -> Result<bool, Error> {
    if r.peek_tag() != Some(tag::BOOLEAN) {
        return Ok(false);
    }
    if r.read_boolean()? {
        Ok(true)
    } else {
        Err(Error::Malformed(spelled_out))
    }
}

/// Reads the value of `basicConstraints` (RFC 5280 §4.2.1.9).
pub(super) fn parse_ca_status(value: &[u8]) -> Result<CaStatus, Error> {
    let mut seq = Reader::only_sequence(value)?;
    // `cA BOOLEAN DEFAULT FALSE`: an explicit FALSE is not DER.
    let is_ca = read_default_false_boolean(&mut seq, Fault::CaFalse)?;
    let path_len = if !seq.is_empty() {
        Some(certificate_count(seq.read_tlv(tag::INTEGER)?)?)
    } else {
        None
    };
    let status = declared_status(is_ca, path_len)?;
    seq.finish()?;
    Ok(status)
}

fn declared_status(is_ca: bool, path_len: Option<u32>) -> Result<CaStatus, Error> {
    if !is_ca && path_len.is_some() {
        return Err(Error::Malformed(Fault::PathLengthWithoutCa));
    }
    Ok(if is_ca {
        CaStatus::Ca { path_len }
    } else {
        CaStatus::EndEntity
    })
}

/// RFC 5280 pathLenConstraint and SkipCerts count certificates without an
/// upper bound. No supported path can exhaust a count larger than [`u32::MAX`].
pub(super) fn certificate_count(body: &[u8]) -> Result<u32, Error> {
    Ok(straumr_crypto::der::unsigned_u32(body)?.unwrap_or(u32::MAX))
}

/// Encodes a slice of [`Extension`]s as the `[3] EXPLICIT Extensions` field
/// of a `TBSCertificate`.
pub(crate) fn encode_extensions_field(exts: &[Extension]) -> Vec<u8> {
    encode_context::<3>(&encode_extensions(exts))
}

/// Encodes Extensions before any enclosing explicit tag.
pub(crate) fn encode_extensions(exts: &[Extension]) -> Vec<u8> {
    let mut body = Vec::new();
    for e in exts {
        body.extend_from_slice(&e.to_der());
    }
    encode_sequence(&body)
}

#[cfg(test)]
mod tests;
