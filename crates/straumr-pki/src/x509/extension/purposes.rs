//! `extendedKeyUsage` (RFC 5280 §4.2.1.12).
use super::{Extension, Kind};
use crate::x509::{Error, Fault, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{Oid, OidBuf, Reader, encode_oid, encode_sequence};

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

pub(super) fn parse_extended_key_usages(value: &[u8]) -> Result<ExtendedKeyUsage, Error> {
    let mut out = Vec::new();
    let mut seq = Reader::only_sequence(value)?;
    // RFC 5280 §4.2.1.12: `ExtKeyUsageSyntax ::= SEQUENCE SIZE
    // (1..MAX) OF KeyPurposeId`. An empty list is malformed -
    // absence of the extension is represented separately.
    if seq.is_empty() {
        return Err(Error::Malformed(Fault::EmptyExtendedKeyUsage));
    }
    while !seq.is_empty() {
        out.push(KeyPurpose::from(OidBuf::from(seq.read_oid()?)));
    }
    Ok(ExtendedKeyUsage::Present(out))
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
        critical: Kind::Extended.write_critical(),
        value: encode_sequence(&body),
    })
}
