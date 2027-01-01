//! The four extensions about certificate policies: `certificatePolicies`, `policyMappings`,
//! `policyConstraints` and `inhibitAnyPolicy` (RFC 5280 §§4.2.1.4, 4.2.1.5, 4.2.1.11, 4.2.1.14).
use super::{CertificateCount, Extension, Kind, Processing};
use crate::x509::{Error, Fault, ParseLimit, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{Oid, OidBuf, Reader, encode_integer, encode_oid, encode_sequence, tag};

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

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PolicyLimits {
    pub explicit: Option<CertificateCount>,
    pub mapping: Option<CertificateCount>,
    pub any: Option<CertificateCount>,
}

#[derive(Debug, Default)]
pub(crate) struct Policies {
    pub oids: Vec<PolicyOid>,
    pub mappings: Vec<PolicyMapping>,
    pub limits: PolicyLimits,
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
        critical: Kind::Policies.write_critical(),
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
    fn decode(previous: usize, issuer: Oid<'_>, subject: Oid<'_>) -> Result<Self, Error> {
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
        critical: Kind::Mappings.write_critical(),
        value: encode_sequence(&body),
    })
}

fn admit_policy<T: Eq>(seen: &[T], next: &T) -> Result<(), Error> {
    if seen.contains(next) {
        return Err(Error::Malformed(Fault::DuplicatePolicy));
    }
    ParseLimit::CertificatePolicies.check(seen.len() + 1)
}

/// RFC 5280 §4.2.1.5: neither domain policy may be anyPolicy.
fn check_mapping(previous: usize, issuer: Oid<'_>, subject: Oid<'_>) -> Result<(), Error> {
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
    pub require_explicit: Option<CertificateCount>,
    pub inhibit_mapping: Option<CertificateCount>,
}

/// At least one counter is present. The separate inhibitAnyPolicy extension
/// joins these counts only in the policy limits of a whole document.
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
            tag::IntegerTag::implicit::<0>(),
            &n.0.to_be_bytes(),
        ));
    }
    if let Some(n) = inhibit_mapping {
        body.extend_from_slice(&straumr_crypto::der::encode_unsigned(
            tag::IntegerTag::implicit::<1>(),
            &n.0.to_be_bytes(),
        ));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Constraints.oid()),
        critical: Kind::Constraints.write_critical(),
        value: encode_sequence(&body),
    })
}

/// `inhibitAnyPolicy` (RFC 5280 §4.2.1.14). The value is a bare `SkipCerts`
/// INTEGER. Always critical (the RFC mandates it).
pub fn inhibit_any_policy(skip_certs: CertificateCount) -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::InhibitAny.oid()),
        critical: Kind::InhibitAny.write_critical(),
        value: encode_integer(&skip_certs.0.to_be_bytes()),
    }
}

/// The policies of `certificatePolicies`, and whether all that is with them is known here.
///
/// The RFC defines two qualifiers, which ask nothing of path validation: a pointer to a
/// practice statement and a notice to display. Another one need not be a fault of the
/// certificate, so it is only framed and noted here. `CertRole::check_critical_extensions`
/// refuses it where the extension is critical.
pub(super) fn parse_certificate_policies(
    value: &[u8],
) -> Result<(Vec<PolicyOid>, Processing), Error> {
    // id-qt-cps and id-qt-unotice.
    const QUALIFIERS: [Oid<'static>; 2] = [oid::CPS_URI, oid::USER_NOTICE];
    let mut oids = Vec::new();
    let mut processing = Processing::Understood;
    let mut seq = Reader::only_sequence(value)?;
    // RFC 5280 §4.2.1.4: `certificatePolicies ::= SEQUENCE SIZE
    // (1..MAX) OF PolicyInformation` - an empty list is malformed.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyPolicies));
    }
    // PolicyInformation ::= SEQUENCE { policyIdentifier OID,
    //   policyQualifiers SEQUENCE OF .. OPTIONAL }
    while !seq.is_empty() {
        let mut pi = seq.read_sequence()?;
        let pid = PolicyOid::from(OidBuf::from(pi.read_oid()?));
        // RFC 5280 §4.2.1.4: at most one PolicyInformation per
        // policyIdentifier. A duplicate is a parser-confusion
        // vector (two validators disagreeing on which entry wins),
        // so reject it.
        admit_policy(&oids, &pid)?;
        oids.push(pid);
        // Validate each PolicyQualifierInfo envelope even when
        // the application does not consume the qualifier value.
        if !pi.is_empty() {
            let mut qualifiers = pi.read_sequence()?;
            if qualifiers.is_empty() {
                return Err(Error::Malformed(Fault::EmptyQualifiers));
            }
            while !qualifiers.is_empty() {
                let mut qualifier = qualifiers.read_sequence()?;
                let id = qualifier.read_oid()?;
                if QUALIFIERS.contains(&id) {
                    qualifier.read_element()?.encoded();
                } else {
                    processing = Processing::Unsupported;
                    // Its type is up to the identifier, so any tag will do.
                    qualifier.read_unknown()?.encoded();
                }
                qualifier.finish()?;
            }
        }
        pi.finish()?;
    }

    Ok((oids, processing))
}

pub(super) fn parse_policy_mappings(value: &[u8]) -> Result<Vec<PolicyMapping>, Error> {
    let mut pairs = Vec::new();
    let mut seq = Reader::only_sequence(value)?;
    if seq.is_empty() {
        // SEQUENCE SIZE (1..MAX): an empty mapping list is malformed.
        return Err(Error::Malformed(Fault::EmptyPolicyMappings));
    }
    while !seq.is_empty() {
        let mut m = seq.read_sequence()?;
        let issuer = m.read_oid()?;
        let subject = m.read_oid()?;
        m.finish()?;
        pairs.push(PolicyMapping::decode(pairs.len(), issuer, subject)?);
    }

    Ok(pairs)
}

pub(super) fn parse_policy_constraints(value: &[u8]) -> Result<PolicyConstraints, Error> {
    let mut seq = Reader::only_sequence(value)?;
    // PolicyConstraints ::= SEQUENCE {
    //   requireExplicitPolicy [0] SkipCerts OPTIONAL,
    //   inhibitPolicyMapping  [1] SkipCerts OPTIONAL }
    // SkipCerts ::= INTEGER (0..MAX). The fields are IMPLICIT-
    // tagged on a primitive INTEGER, so they carry the PRIMITIVE
    // context tags 0x80 ([0]) / 0x81 ([1]) - not the constructed
    // 0xA0 / 0xA1.
    const CTX0: u8 = tag::context_primitive::<0>();
    const CTX1: u8 = tag::context_primitive::<1>();
    let require = if seq.peek_tag() == Some(CTX0) {
        Some(CertificateCount::read(seq.read_tlv(CTX0)?)?)
    } else {
        None
    };
    let inhibit = if seq.peek_tag() == Some(CTX1) {
        Some(CertificateCount::read(seq.read_tlv(CTX1)?)?)
    } else {
        None
    };
    seq.finish()?;
    // RFC 5280 §4.2.1.11: the extension MUST carry at least one
    // of the two fields - an empty SEQUENCE is malformed.
    PolicyCounters {
        require_explicit: require,
        inhibit_mapping: inhibit,
    }
    .try_into()
}

pub(super) fn parse_inhibit_any_policy(value: &[u8]) -> Result<CertificateCount, Error> {
    // InhibitAnyPolicy ::= SkipCerts ::= INTEGER (0..MAX).
    let mut r = Reader::new(value);
    let n = CertificateCount::read(r.read_tlv(tag::INTEGER)?)?;
    r.finish()?;

    Ok(n)
}
