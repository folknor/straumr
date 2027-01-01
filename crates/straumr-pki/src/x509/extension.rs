//! X.509 v3 extension types and encoders (RFC 5280 §4.2).
//!
//! Each builder returns a fully-formed [`Extension`] (oid + critical bit +
//! DER-encoded inner value). Pass a slice of these to
//! [`crate::issue::Profile::from_extensions`]
//! or
//! [`CertificationRequest::create_with_extensions`](super::CertificationRequest::create_with_extensions).
//!
//! Here is the list that they stand in, which certificates, requests, CRLs and OCSP responses
//! have in common. Each extension of a certificate has its reader and its writer in a module of
//! its own.

use alloc::vec::Vec;

use super::fault::{ExtensionsField, ExtensionsRule};
use super::{Error, Fault, ParseLimit};
use straumr_crypto::der::{
    Oid, OidBuf, Reader, encode_boolean, encode_context, encode_octet_string, encode_oid,
    encode_sequence, tag,
};

mod alt_names;
mod basic;
mod constraints;
mod contents;
mod crl_points;
mod identifiers;
mod policies;
mod purposes;
mod transparency;
mod usage;

pub(crate) use alt_names::SubjectAltNames;
pub use alt_names::subject_alt_name;
pub(crate) use basic::parse_basic_constraints;
pub use basic::{DeclaredRole, basic_constraints};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use constraints::uri_dns_host;
pub use constraints::{
    ConstraintSet, DnsSubtree, EmailSubtree, HostSubtree, IpSubtree, NameConstraints, NameSubtrees,
    Subtree, name_constraints,
};
pub(super) use contents::{Contents, Criticality, Informative};
pub(crate) use contents::{CriticalExtension, Kind, Processing};
pub use crl_points::crl_distribution_points;
pub use identifiers::{KeyIdentifier, authority_key_identifier, subject_key_identifier};
pub use policies::{
    Mapping, PolicyConstraints, PolicyCounters, PolicyMapping, PolicyOid, certificate_policies,
    inhibit_any_policy, policy_constraints, policy_mappings,
};
pub(crate) use policies::{Policies, PolicyLimits};
pub use purposes::{ExtendedKeyUsage, KeyPurpose, extended_key_usage};
pub use transparency::{ct_poison, sct_list};
pub use usage::{KeyUsage, KeyUsageBit, KeyUsageBits, key_usage};
pub(crate) use usage::{parse_key_usage, usage_rules};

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
    pub(crate) fn read_last_field<const NUMBER: u8>(
        field: ExtensionsField,
        mut rest: Reader<'a>,
    ) -> Result<Self, Error> {
        let Some(found) = rest.peek_tag() else {
            return Ok(Self::default());
        };
        if found != tag::context::<NUMBER>() {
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
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = ExtensionRef<'a>> {
        self.first.iter().chain(&self.others).copied()
    }

    /// The one with this identifier.
    pub(crate) fn get(&self, id: Oid<'_>) -> Option<ExtensionRef<'a>> {
        self.iter().find(|extension| extension.id == id)
    }
}

// Check the current entry for a duplicate before charging it. Never
// inspect later entries once this one exceeds the limit.
fn admit_extension<'a>(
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

/// Refuses to sign, in a certificate or a request, an extension that comes twice
/// (RFC 5280 §4.2), more of them than are read here, and a `subjectAltName` with an
/// entry that is malformed or names nobody (§4.2.1.6).
pub(crate) fn check_extensions(
    field: ExtensionsField,
    extensions: &[Extension],
) -> Result<(), Error> {
    for (i, entry) in extensions.iter().enumerate() {
        let seen = extensions[..i].iter().map(|other| other.oid.as_oid());
        admit_extension(field, seen, entry.oid.as_oid())?;
    }
    match extensions.iter().find(|e| e.oid == Kind::San.oid()) {
        Some(names) => SubjectAltNames::check_for_signing(&names.value),
        None => Ok(()),
    }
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

/// A path length or policy skip count in RFC 5280. Larger DER integers saturate at
/// [`u32::MAX`], beyond the length of any supported path. Keep the original DER
/// to reproduce an integer above that limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CertificateCount(pub u32);

impl CertificateCount {
    fn read(body: &[u8]) -> Result<Self, Error> {
        Ok(Self(
            straumr_crypto::der::unsigned_u32(body)?.unwrap_or(u32::MAX),
        ))
    }

    pub(crate) fn predecessor(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }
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
