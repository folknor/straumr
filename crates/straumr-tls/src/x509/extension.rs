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

/// One X.509 v3 extension: oid + critical bit + DER-encoded inner value.
///
/// `value` is the **inner** DER (the body of the `extnValue OCTET STRING`),
/// not including the outer `SEQUENCE { OID, critical?, OCTET STRING }`
/// framing produced when the extension is serialised into a `TBSCertificate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The extension's identifier (e.g. `2.5.29.19` for `basicConstraints`).
    pub oid: OidBuf,
    /// Whether the extension is marked critical (RFC 5280 §4.2).
    pub critical: bool,
    /// The inner DER bytes of the extension value (no `OCTET STRING` wrapper).
    pub value: Vec<u8>,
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

/// A named X.509 key usage, in BIT STRING order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsageBit {
    /// BIT STRING bit 0.
    DigitalSignature = 0,
    /// BIT STRING bit 1.
    NonRepudiation = 1,
    /// BIT STRING bit 2.
    KeyEncipherment = 2,
    /// BIT STRING bit 3.
    DataEncipherment = 3,
    /// BIT STRING bit 4.
    KeyAgreement = 4,
    /// BIT STRING bit 5.
    KeyCertSign = 5,
    /// BIT STRING bit 6.
    CrlSign = 6,
    /// BIT STRING bit 7.
    EncipherOnly = 7,
    /// BIT STRING bit 8.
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
        use KeyUsageBit::*;
        match key {
            AnyPublicKey::MlDsa(_) => [
                KeyEncipherment,
                DataEncipherment,
                KeyAgreement,
                EncipherOnly,
                DecipherOnly,
            ]
            .into_iter()
            .find(|&bit| self.is_set(bit)),
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::Ecdsa(_)
            | AnyPublicKey::X25519(_) => None,
        }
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

/// `basicConstraints` (RFC 5280 §4.2.1.9). Always marked critical, as
/// recommended for CA certificates and required by RFC 5280 when `cA=TRUE`.
///
/// # Errors
///
/// A path length requires a CA.
pub fn basic_constraints(is_ca: bool, path_len: Option<u32>) -> Result<Extension, Error> {
    if !is_ca && path_len.is_some() {
        return Err(Error::Malformed(Fault::PathLengthWithoutCa));
    }
    let mut body = Vec::new();
    if is_ca {
        body.extend_from_slice(&encode_boolean(true));
        if let Some(n) = path_len {
            // pathLenConstraint is INTEGER. Encode as the minimal big-endian
            // unsigned magnitude; encode_integer adds a leading 0x00 if the
            // high bit would otherwise be set.
            let be = n.to_be_bytes();
            body.extend_from_slice(&encode_integer(&be));
        }
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::BASIC_CONSTRAINTS),
        critical: true,
        value: encode_sequence(&body),
    })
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
        oid: OidBuf::from_static(oid::KEY_USAGE),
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
        oid: OidBuf::from_static(oid::EXT_KEY_USAGE),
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
        oid: OidBuf::from_static(oid::SUBJECT_ALT_NAME),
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
        SubjectPublicKeyInfo::from_der(&spki)?.key,
    ))
}

fn identifier_from_bits(bits: &[u8]) -> Extension {
    let hash = Sha1::digest(bits);
    subject_key_identifier_raw(&hash)
}

/// Wraps an existing identifier such as one read by [`super::Certificate::subject_key_identifier`].
pub fn subject_key_identifier_raw(ski: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::SUBJECT_KEY_IDENTIFIER),
        critical: false,
        value: encode_octet_string(ski),
    }
}

/// `authorityKeyIdentifier` (RFC 5280 §4.2.1.1) carrying just the issuer's
/// keyIdentifier. Non-critical.
pub fn authority_key_identifier(issuer_ski: &[u8]) -> Extension {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
    // [0] IMPLICIT OCTET STRING is a primitive context-specific tag 0x80.
    let ki = encode_tlv(tag::context_primitive(0), issuer_ski);
    Extension {
        oid: OidBuf::from_static(oid::AUTHORITY_KEY_IDENTIFIER),
        critical: false,
        value: encode_sequence(&ki),
    }
}

/// `nameConstraints` (RFC 5280 §4.2.1.10). Critical when present in a CA.
/// IP addresses constrain a single host (/32 or /128).
///
/// # Errors
///
/// At least one subtree is required. DNS, email and URI constraints must be
/// printable ASCII. An empty DNS constraint matches all DNS names. An IPv4-mapped
/// IPv6 address is refused, as in [`subject_alt_name`]: no certificate can have it, so
/// it would constrain nobody. Give the IPv4 address.
pub fn name_constraints(
    permitted: &[GeneralName],
    excluded: &[GeneralName],
) -> Result<Extension, Error> {
    if permitted.is_empty() && excluded.is_empty() {
        return Err(Error::Malformed(Fault::EmptyNameConstraints));
    }
    let mut body = Vec::new();
    if !permitted.is_empty() {
        let subtrees = encode_subtrees(ConstraintList::Permitted, permitted)?;
        // permittedSubtrees [0] IMPLICIT GeneralSubtrees → constructed context 0xA0.
        body.extend_from_slice(&encode_tlv(tag::context(0), &subtrees));
    }
    if !excluded.is_empty() {
        let subtrees = encode_subtrees(ConstraintList::Excluded, excluded)?;
        // excludedSubtrees [1] IMPLICIT GeneralSubtrees → constructed context 0xA1.
        body.extend_from_slice(&encode_tlv(tag::context(1), &subtrees));
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::NAME_CONSTRAINTS),
        critical: true,
        value: encode_sequence(&body),
    })
}

fn encode_subtrees(list: ConstraintList, names: &[GeneralName]) -> Result<Vec<u8>, Error> {
    // GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree
    // GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] DEFAULT 0, maximum [1] OPTIONAL }
    // We only emit `base`; minimum defaults to 0 (and per RFC 5280 §4.2.1.10
    // MUST NOT be set to anything else).
    let mut out = Vec::new();
    for n in names {
        let text = match n {
            GeneralName::Dns(s) => Some((TextName::Dns, s)),
            GeneralName::Email(s) => Some((TextName::Email, s)),
            GeneralName::Uri(s) => Some((TextName::Uri, s)),
            GeneralName::Ip(_) | GeneralName::DirectoryName(_) => None,
        };
        if let Some((form, s)) = text
            && ia5_name(s.as_bytes()).is_none()
        {
            return Err(list.breaks(ConstraintRule::Text(form)));
        }
        // A constraint carries address || mask, whereas a SAN carries just the address.
        let base = match n {
            GeneralName::Ip(IpAddr::V4(ip)) => host_subtree(&ip.octets()),
            GeneralName::Ip(IpAddr::V6(ip)) if ip.to_ipv4_mapped().is_some() => {
                return Err(list.breaks(ConstraintRule::MappedAddress));
            }
            GeneralName::Ip(IpAddr::V6(ip)) => host_subtree(&ip.octets()),
            GeneralName::Dns(_)
            | GeneralName::Email(_)
            | GeneralName::Uri(_)
            | GeneralName::DirectoryName(_) => n.to_der(),
        };
        out.extend_from_slice(&encode_sequence(&base));
    }
    Ok(out)
}

fn host_subtree(ip: &[u8]) -> Vec<u8> {
    let mut bytes = ip.to_vec();
    bytes.resize(2 * ip.len(), 0xff);
    encode_tlv(GeneralNameForm::Ip as u8, &bytes)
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
    if policy_oids.len() > super::limits::VERIFY_LIMITS.policy_entries {
        return Err(Error::LimitExceeded(ParseLimit::CertificatePolicies));
    }
    let mut body = Vec::new();
    for (i, o) in policy_oids.iter().enumerate() {
        if policy_oids[..i].contains(o) {
            return Err(Error::Malformed(Fault::DuplicatePolicy));
        }
        // PolicyInformation ::= SEQUENCE { policyIdentifier OID, policyQualifiers? ... }
        body.extend_from_slice(&encode_sequence(&encode_oid(o.oid())));
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::CERTIFICATE_POLICIES),
        critical: false,
        value: encode_sequence(&body),
    })
}

/// `policyMappings` (RFC 5280 §4.2.1.5). Each pair is
/// `(issuerDomainPolicy, subjectDomainPolicy)`. The RFC marks this
/// SHOULD-critical; emitted critical here.
///
/// # Errors
///
/// Refuses an empty list, anyPolicy on either side or more pairs than the reader accepts.
pub fn policy_mappings(pairs: &[(&PolicyOid, &PolicyOid)]) -> Result<Extension, Error> {
    if pairs.is_empty() {
        return Err(Error::Malformed(Fault::EmptyPolicyMappings));
    }
    if pairs.len() > super::limits::VERIFY_LIMITS.policy_entries {
        return Err(Error::LimitExceeded(ParseLimit::PolicyMappings));
    }
    let mut body = Vec::new();
    for &(issuer, subject) in pairs {
        check_mapping(issuer.oid(), subject.oid())?;
        // PolicyMapping ::= SEQUENCE { issuerDomainPolicy OID,
        //                              subjectDomainPolicy OID }
        let pair = [encode_oid(issuer.oid()), encode_oid(subject.oid())].concat();
        body.extend_from_slice(&encode_sequence(&pair));
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::POLICY_MAPPINGS),
        critical: true,
        value: encode_sequence(&body),
    })
}

/// RFC 5280 §4.2.1.5: neither domain policy may be anyPolicy.
pub(super) fn check_mapping(issuer: Oid<'_>, subject: Oid<'_>) -> Result<(), Error> {
    if issuer == oid::ANY_POLICY {
        return Err(Error::Malformed(Fault::MappedFromAnyPolicy));
    }
    if subject == oid::ANY_POLICY {
        return Err(Error::Malformed(Fault::MappedToAnyPolicy));
    }
    Ok(())
}

/// `policyConstraints` (RFC 5280 §4.2.1.11). `require_explicit` and
/// `inhibit_mapping` are the two OPTIONAL `SkipCerts` (INTEGER) fields. Always
/// critical (the RFC mandates it).
///
/// # Errors
///
/// At least one of the two fields must be present.
pub fn policy_constraints(
    require_explicit: Option<u32>,
    inhibit_mapping: Option<u32>,
) -> Result<Extension, Error> {
    if require_explicit.is_none() && inhibit_mapping.is_none() {
        return Err(Error::Malformed(Fault::EmptyPolicyConstraints));
    }
    let mut body = Vec::new();
    // requireExplicitPolicy [0] IMPLICIT SkipCerts - IMPLICIT INTEGER, so the
    // INTEGER body is carried under the primitive context tag 0x80.
    if let Some(n) = require_explicit {
        body.extend_from_slice(&straumr_crypto::der::encode_unsigned(
            tag::context_primitive(0),
            &n.to_be_bytes(),
        ));
    }
    if let Some(n) = inhibit_mapping {
        body.extend_from_slice(&straumr_crypto::der::encode_unsigned(
            tag::context_primitive(1),
            &n.to_be_bytes(),
        ));
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::POLICY_CONSTRAINTS),
        critical: true,
        value: encode_sequence(&body),
    })
}

/// `inhibitAnyPolicy` (RFC 5280 §4.2.1.14). The value is a bare `SkipCerts`
/// INTEGER. Always critical (the RFC mandates it).
pub fn inhibit_any_policy(skip_certs: u32) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::INHIBIT_ANY_POLICY),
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
        let dpn = encode_tlv(tag::context(0), &gn);
        // DistributionPoint ::= SEQUENCE {
        //   distributionPoint [0] DistributionPointName OPTIONAL,
        //   reasons [1] ReasonFlags OPTIONAL,
        //   cRLIssuer [2] GeneralNames OPTIONAL }
        // We emit only distributionPoint, wrapped in [0] EXPLICIT.
        let dp_inner = encode_context(0, &dpn);
        body.extend_from_slice(&encode_sequence(&dp_inner));
    }
    Ok(Extension {
        oid: OidBuf::from_static(oid::CRL_DISTRIBUTION_POINTS),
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
        oid: OidBuf::from_static(oid::SCT_LIST),
        critical: false,
        value: encode_octet_string(tls_sct_list),
    }
}

/// `CT Precertificate Poison` extension (1.3.6.1.4.1.11129.2.4.3, RFC 6962
/// §3.1). Critical, value is `DER NULL`. Marks a precertificate.
pub fn ct_poison() -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::CT_POISON),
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
pub(crate) const MAX_EXTENSIONS: usize = super::limits::VERIFY_LIMITS.extensions;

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
#[derive(Clone, Copy, Default)]
pub(crate) struct Extensions<'a>(&'a [u8]);

impl<'a> Extensions<'a> {
    /// Reads the `Extensions` that come next in `reader`.
    pub(crate) fn read(field: ExtensionsField, reader: &mut Reader<'a>) -> Result<Self, Error> {
        let mut rest = reader.read_sequence()?;
        let list = rest.remaining();
        // `SEQUENCE SIZE (1..MAX)` (RFC 5280 §4.1): whoever has none leaves the field out.
        if rest.is_empty() {
            return Err(field.breaks(ExtensionsRule::Empty));
        }
        let first = ExtensionRef::read(field, &mut rest)?;
        if !rest.is_empty() {
            Self::check_others(field, first.id, rest)?;
        }
        Ok(Self(list))
    }

    /// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance of a
    /// particular extension." Of two readers one can go by the first and the other by the
    /// last, and so read a different policy from the same signed bytes.
    ///
    /// A function of its own, because an entry of a CRL nearly always has one extension and
    /// there are many entries.
    fn check_others(
        field: ExtensionsField,
        first: Oid<'a>,
        mut rest: Reader<'a>,
    ) -> Result<(), Error> {
        let mut seen = [first; MAX_EXTENSIONS];
        let mut count = 1;
        while !rest.is_empty() {
            let id = ExtensionRef::read(field, &mut rest)?.id;
            // A duplicate is a defect and the limit is ours, so the defect is reported.
            if seen[..count].contains(&id) {
                return Err(field.breaks(ExtensionsRule::Duplicate));
            }
            *seen
                .get_mut(count)
                .ok_or(Error::LimitExceeded(ParseLimit::Extensions))? = id;
            count += 1;
        }
        Ok(())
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
        if found != tag::context(number) {
            return Err(field.breaks(ExtensionsRule::Unexpected));
        }
        let mut wrapper = Reader::new(rest.read_tlv(found)?);
        rest.finish()?;
        let extensions = Self::read(field, &mut wrapper)?;
        wrapper.finish()?;
        Ok(extensions)
    }

    /// Whether the field is absent: one that is there has an entry.
    pub(crate) fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// All of them in their order.
    pub(crate) fn iter(self) -> impl Iterator<Item = ExtensionRef<'a>> {
        let mut rest = Reader::new(self.0);
        core::iter::from_fn(move || (!rest.is_empty()).then(|| read_again(&mut rest)))
    }

    /// The one with this identifier.
    pub(crate) fn get(self, id: Oid<'_>) -> Option<ExtensionRef<'a>> {
        self.iter().find(|extension| extension.id == id)
    }
}

fn read_again<'a>(list: &mut Reader<'a>) -> ExtensionRef<'a> {
    // Whose list it is only matters to an error, and there is none.
    ExtensionRef::read(ExtensionsField::Certificate, list)
        .expect("every extension is read when the list is made")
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
    // RFC 5280 §4.2.1.9: pathLenConstraint is only meaningful
    // when cA=TRUE (and keyCertSign is asserted). A cA=FALSE
    // cert carrying one is malformed - reject it rather than
    // let two parsers disagree on what it means.
    if !is_ca && path_len.is_some() {
        return Err(Error::Malformed(Fault::PathLengthWithoutCa));
    }
    // No trailing bytes inside the BasicConstraints SEQUENCE,
    // and nothing after it inside the extnValue.
    seq.finish()?;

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
    encode_context(3, &encode_extensions(exts))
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
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn certificate_counts_saturate_only_after_der_validation() {
        assert_eq!(certificate_count(&[1, 0, 0, 0, 0]), Ok(u32::MAX));
        assert!(certificate_count(&[0, 1, 0, 0, 0, 0]).is_err());
        assert!(certificate_count(&[0xff, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn absent_empty_and_asserted_key_usage() {
        let empty = KeyUsage::Present(KeyUsageBits::empty());
        let asserted = KeyUsage::Present(KeyUsageBits::DECIPHER_ONLY);
        assert!(KeyUsage::Absent.permits(KeyUsageBit::DecipherOnly));
        assert!(!KeyUsage::Absent.is_set(KeyUsageBit::DecipherOnly));
        assert!(!empty.permits(KeyUsageBit::DecipherOnly));
        assert!(asserted.permits(KeyUsageBit::DecipherOnly));
        assert!(!asserted.permits(KeyUsageBit::DigitalSignature));
    }

    #[test]
    fn builders_refuse_missing_or_conflicting_fields() {
        let policy = PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3));
        let any = &PolicyOid::ANY;
        for (result, fault) in [
            (
                basic_constraints(false, Some(0)),
                Fault::PathLengthWithoutCa,
            ),
            (key_usage(KeyUsageBits::empty()), Fault::KeyUsageEmpty),
            (extended_key_usage(&[]), Fault::EmptyExtendedKeyUsage),
            (subject_alt_name(&[]), Fault::EmptyAltNames),
            (name_constraints(&[], &[]), Fault::EmptyNameConstraints),
            (certificate_policies(&[]), Fault::EmptyPolicies),
            (
                certificate_policies(&[&policy, &policy]),
                Fault::DuplicatePolicy,
            ),
            (policy_mappings(&[]), Fault::EmptyPolicyMappings),
            (policy_mappings(&[(&policy, any)]), Fault::MappedToAnyPolicy),
            (
                policy_mappings(&[(any, &policy)]),
                Fault::MappedFromAnyPolicy,
            ),
            (policy_mappings(&[(any, any)]), Fault::MappedFromAnyPolicy),
            (
                policy_constraints(None, None),
                Fault::EmptyPolicyConstraints,
            ),
            (crl_distribution_points(&[]), Fault::EmptyDistributionPoints),
            (
                crl_distribution_points(&[""]),
                Fault::DistributionPointBlank,
            ),
            (
                crl_distribution_points(&[" "]),
                Fault::DistributionPointBlank,
            ),
        ] {
            assert_eq!(result, Err(Error::Malformed(fault)));
        }
    }

    /// No certificate can have such an address, so a constraint on it would leave the IPv4
    /// host free that it looks like.
    #[test]
    fn a_mapped_address_is_no_constraint() {
        let v4 = core::net::Ipv4Addr::new(192, 0, 2, 1);
        let mapped = [GeneralName::Ip(v4.to_ipv6_mapped().into())];
        assert_eq!(
            name_constraints(&mapped, &[]),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Permitted,
                ConstraintRule::MappedAddress
            )))
        );
        assert_eq!(
            name_constraints(&[], &mapped),
            Err(Error::Malformed(Fault::Constraint(
                ConstraintList::Excluded,
                ConstraintRule::MappedAddress
            )))
        );
        let plain = [
            GeneralName::Ip(v4.into()),
            GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
        ];
        assert!(name_constraints(&plain, &plain).is_ok());
    }

    #[test]
    fn ia5_fields_require_printable_ascii() {
        for bad in ["é", "a\0b", "a\nb", "\x7f"] {
            for (name, form) in [
                (GeneralName::Dns as fn(String) -> GeneralName, TextName::Dns),
                (GeneralName::Email, TextName::Email),
                (GeneralName::Uri, TextName::Uri),
            ] {
                assert_eq!(
                    name_constraints(&[name(bad.into())], &[]),
                    Err(Error::Malformed(Fault::Constraint(
                        ConstraintList::Permitted,
                        ConstraintRule::Text(form)
                    )))
                );
                assert_eq!(
                    name_constraints(&[], &[name(bad.into())]),
                    Err(Error::Malformed(Fault::Constraint(
                        ConstraintList::Excluded,
                        ConstraintRule::Text(form)
                    )))
                );
                assert_eq!(
                    subject_alt_name(&[name(bad.into())]),
                    Err(Error::Malformed(Fault::AltNameText(form)))
                );
            }
            assert_eq!(
                crl_distribution_points(&["http://a.test", bad]),
                Err(Error::Malformed(Fault::DistributionPointText))
            );
        }
    }

    #[test]
    fn basic_constraints_ca_false() {
        let ext = basic_constraints(false, None).unwrap();
        assert!(ext.critical);
        assert_eq!(ext.oid, oid::BASIC_CONSTRAINTS);
        // The value is just an empty SEQUENCE.
        assert_eq!(ext.value, &[0x30, 0x00]);
    }

    #[test]
    fn basic_constraints_ca_with_path_len() {
        let ext = basic_constraints(true, Some(2)).unwrap();
        assert!(ext.critical);
        // Parse: SEQUENCE { BOOLEAN TRUE, INTEGER 2 }
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let b = seq.read_boolean().unwrap();
        assert!(b);
        let i = seq.read_integer_bytes().unwrap();
        assert_eq!(i, &[2]);
    }

    #[test]
    fn basic_constraints_ca_path_len_high_bit() {
        // 0xff requires the encode_integer leading-zero padding.
        let ext = basic_constraints(true, Some(0xff)).unwrap();
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let _ = seq.read_boolean().unwrap();
        let i = seq.read_unsigned_integer_bytes().unwrap();
        // Strict-DER unsigned-integer body keeps the leading 0x00 when the
        // top bit is set, so the canonical encoding of 255 is `00 FF`.
        assert_eq!(i, &[0x00, 0xff]);
    }

    #[test]
    fn key_usage_digital_signature_plus_key_encipherment() {
        let bits = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT;
        let ext = key_usage(bits).unwrap();
        assert!(ext.critical);
        // Wire: 03 02 05 A0  - one content byte 0xA0 (= 0x80|0x20), 5 unused bits.
        assert_eq!(ext.value, &[0x03, 0x02, 0x05, 0xA0]);
    }

    #[test]
    fn key_usage_key_cert_sign_plus_crl_sign() {
        let bits = KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN;
        let ext = key_usage(bits).unwrap();
        // 0x04 | 0x02 = 0x06; trailing-zero count = 1 → unused = 1.
        assert_eq!(ext.value, &[0x03, 0x02, 0x01, 0x06]);
    }

    #[test]
    fn key_usage_decipher_only_uses_second_byte() {
        let bits = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::DECIPHER_ONLY;
        let ext = key_usage(bits).unwrap();
        // Two-byte BIT STRING; second byte 0x80, unused = 7.
        assert_eq!(ext.value, &[0x03, 0x03, 0x07, 0x80, 0x80]);
    }

    #[test]
    fn extended_key_usage_policy_by_role() {
        use super::super::cert::CaRole::*;
        let wildcard = ExtendedKeyUsage::Present(vec![KeyPurpose::ANY]);
        let server = ExtendedKeyUsage::Present(vec![KeyPurpose::SERVER_AUTH]);
        let responder = ExtendedKeyUsage::Present(vec![KeyPurpose::OCSP_SIGNING]);
        for (role, purpose, absent, any, server_ok) in [
            (Anchor, KeyPurpose::SERVER_AUTH, true, true, true),
            (Intermediate, KeyPurpose::SERVER_AUTH, true, true, true),
            (Leaf, KeyPurpose::SERVER_AUTH, true, false, true),
            (Leaf, KeyPurpose::CLIENT_AUTH, true, false, false),
            (OcspResponder, KeyPurpose::OCSP_SIGNING, false, false, false),
        ] {
            let permits = |eku| role.permits_eku(eku, &purpose);
            assert_eq!(permits(&ExtendedKeyUsage::Absent), absent);
            assert_eq!(permits(&wildcard), any);
            assert_eq!(permits(&server), server_ok);
            assert_eq!(permits(&responder), role == OcspResponder);
        }
    }

    #[test]
    fn extended_key_usage_server_and_client() {
        let ext = extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]).unwrap();
        assert!(!ext.critical);
        // Parse two OIDs from inside the SEQUENCE.
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let a = seq.read_oid().unwrap();
        let b = seq.read_oid().unwrap();
        assert_eq!(a, oid::ID_KP_SERVER_AUTH);
        assert_eq!(b, oid::ID_KP_CLIENT_AUTH);
    }

    #[test]
    fn subject_alt_name_round_trip() {
        let names = [
            GeneralName::Dns("example.com".into()),
            GeneralName::Ip([10, 0, 0, 1].into()),
            GeneralName::Email("admin@example.com".into()),
            GeneralName::Uri("https://example.com/x".into()),
        ];
        let ext = subject_alt_name(&names).unwrap();
        assert!(!ext.critical);

        // Re-parse and confirm each entry.
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let (t1, v1) = seq.read_any().unwrap();
        assert_eq!(t1, 0x82);
        assert_eq!(v1, b"example.com");
        let (t2, v2) = seq.read_any().unwrap();
        assert_eq!(t2, 0x87);
        assert_eq!(v2, &[10, 0, 0, 1]);
        let (t3, v3) = seq.read_any().unwrap();
        assert_eq!(t3, 0x81);
        assert_eq!(v3, b"admin@example.com");
        let (t4, v4) = seq.read_any().unwrap();
        assert_eq!(t4, 0x86);
        assert_eq!(v4, b"https://example.com/x");
    }

    #[test]
    fn ski_matches_rfc5280_method1() {
        // Method 1: SHA-1 over the BIT STRING contents (the SPKI key bits).
        // Sanity: known-answer for the empty input.
        let ext = identifier_from_bits(b"");
        // Value is an OCTET STRING wrapping the 20-byte SHA-1 digest.
        assert_eq!(ext.value[0], 0x04);
        assert_eq!(ext.value[1], 20);
        assert_eq!(
            &ext.value[2..],
            // SHA-1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709
            &[
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
            ]
        );
    }

    #[test]
    fn aki_round_trip() {
        let ski = [0xAAu8; 20];
        let ext = authority_key_identifier(&ski);
        assert!(!ext.critical);
        // SEQUENCE { [0] IMPLICIT OCTET STRING 20 bytes }
        // 30 16 80 14 AA*20
        assert_eq!(ext.value[0], 0x30);
        assert_eq!(ext.value[1], 0x16);
        assert_eq!(ext.value[2], 0x80);
        assert_eq!(ext.value[3], 0x14);
        assert_eq!(&ext.value[4..], &ski);
    }

    #[test]
    fn general_name_directory_name_is_explicit_context_4() {
        let dn = crate::x509::DistinguishedName::common_name("x")
            .with_organization("Corp")
            .to_name()
            .unwrap();
        let der = GeneralName::DirectoryName(dn.clone()).to_der();
        assert_eq!(der[0], 0xA4);
        assert_eq!(&der[2..], dn.to_der());
        // In a SAN it sits alongside the other forms unchanged.
        let ext = subject_alt_name(&[
            GeneralName::Dns("h.example".into()),
            GeneralName::DirectoryName(dn),
        ])
        .unwrap();
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        assert_eq!(seq.read_any().unwrap().0, 0x82);
        assert_eq!(seq.read_any().unwrap().0, 0xA4);
        assert!(seq.is_empty());
    }

    #[test]
    fn name_constraints_permitted_only() {
        let permitted = [GeneralName::Dns(".internal".into())];
        let ext = name_constraints(&permitted, &[]).unwrap();
        assert!(ext.critical);
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let (t, _) = seq.read_any().unwrap();
        assert_eq!(t, tag::context(0)); // permittedSubtrees [0]
    }

    #[test]
    fn name_constraints_excluded_only() {
        let excluded = [GeneralName::Dns(".bad".into())];
        let ext = name_constraints(&[], &excluded).unwrap();
        let mut r = Reader::new(&ext.value);
        let mut seq = r.read_sequence().unwrap();
        let (t, _) = seq.read_any().unwrap();
        assert_eq!(t, tag::context(1)); // excludedSubtrees [1]
    }

    #[test]
    fn certificate_policies_emits_one_per_oid() {
        let p = certificate_policies(&[
            &PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 1)),
            &PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 2)),
        ])
        .unwrap();
        assert!(!p.critical);
        let mut r = Reader::new(&p.value);
        let mut seq = r.read_sequence().unwrap();
        let mut p1 = seq.read_sequence().unwrap();
        assert_eq!(
            p1.read_oid().unwrap(),
            straumr_crypto::oid!(2, 23, 140, 1, 2, 1)
        );
        let mut p2 = seq.read_sequence().unwrap();
        assert_eq!(
            p2.read_oid().unwrap(),
            straumr_crypto::oid!(2, 23, 140, 1, 2, 2)
        );
        assert!(seq.is_empty());
    }

    #[test]
    fn crldp_single_url() {
        let ext = crl_distribution_points(&["http://crl.example/r.crl"]).unwrap();
        assert!(!ext.critical);
        // Wrapping layers: SEQUENCE { SEQUENCE { [0] EXPLICIT { [0] IMPLICIT SEQUENCE { [6] URI } } } }
        let mut r = Reader::new(&ext.value);
        let mut outer = r.read_sequence().unwrap();
        let mut dp = outer.read_sequence().unwrap();
        let dpn_explicit = dp.read_tlv(tag::context(0)).unwrap();
        let mut dpn = Reader::new(dpn_explicit);
        let names = dpn.read_tlv(tag::context(0)).unwrap();
        let mut gns = Reader::new(names);
        let (t, v) = gns.read_any().unwrap();
        assert_eq!(t, 0x86);
        assert_eq!(v, b"http://crl.example/r.crl");
        gns.finish().unwrap();
        dpn.finish().unwrap();
        dp.finish().unwrap();
        outer.finish().unwrap();
        r.finish().unwrap();
    }

    #[test]
    fn encode_extensions_field_wraps_explicit() {
        let exts = vec![basic_constraints(false, None).unwrap()];
        let der = encode_extensions_field(&exts);
        // [3] EXPLICIT SEQUENCE { Extension }
        assert_eq!(der[0], tag::context(3));
    }
}
