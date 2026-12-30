//! Key identities shared by trust stores, path validation and revocation.
use crate::signature_registry::SignaturePolicy;
use crate::x509::{AdmissionFailure, Admitted, CertificateRevocationList};
use straumr_crypto::keys::AnyPublicKey;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyId([u8; 32]);

/// An issuer's key with the digest that names it in the signature memos:
/// SHA-256 of the key's canonical SPKI encoding, so one key sent in two
/// encodings (an EC point compressed and not) is one memo entry and one
/// charge. Made together and only together, so a cached verdict can never
/// be looked up with another key's digest.
#[derive(Clone)]
pub(crate) struct IssuerKey {
    key: AnyPublicKey,
    digest: KeyId,
}

impl IssuerKey {
    pub(crate) fn new(key: AnyPublicKey) -> Self {
        let digest = KeyId(straumr_crypto::hash::sha256(&key.to_spki_der()));
        Self { key, digest }
    }
    pub(crate) fn key(&self) -> &AnyPublicKey {
        &self.key
    }
    pub(crate) fn into_key(self) -> AnyPublicKey {
        self.key
    }
    pub(super) fn matches_pin(
        &self,
        pins: &alloc::collections::BTreeSet<crate::SpkiSha256>,
    ) -> bool {
        pins.contains(&self.digest.0)
    }
    pub(super) fn digest(&self) -> KeyId {
        self.digest
    }
}

/// Admission binds the cache key to the actual verifier of this signature.
pub(super) struct AdmittedCrl<'a> {
    digest: KeyId,
    signature: Admitted<'a>,
}
impl AdmittedCrl<'_> {
    pub(super) fn digest(&self) -> KeyId {
        self.digest
    }
    pub(super) fn verify(self) -> bool {
        self.signature.verify().is_ok()
    }
}
impl IssuerKey {
    pub(super) fn admit_crl<'a>(
        &'a self,
        crl: &'a CertificateRevocationList,
        policy: &SignaturePolicy,
    ) -> Result<AdmittedCrl<'a>, AdmissionFailure> {
        Ok(AdmittedCrl {
            digest: self.digest,
            signature: crl.admit_signature(&self.key, policy)?,
        })
    }
}
