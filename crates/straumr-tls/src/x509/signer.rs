//! A signing key for issuing certificates and certification requests - RSA
//! (PKCS#1 v1.5 or PSS), ECDSA or Ed25519.

use crate::rsa::{Mgf1Scheme, PssSalt, PssSpec};
use alloc::vec::Vec;

use super::{AnyPublicKey, Error, PssHash, PssRestriction, algorithm_identifier, oid};
use crate::der::{encode_sequence, oid_tlv};
use crate::ec::{BoxedEcdsaPrivateKey, Ed25519PrivateKey};
use crate::hash::{Digest, HashId, Sha256, Sha384, Sha512};

use crate::rsa::BoxedRsaPrivateKey;

/// A certificate/CSR signing key.
///
/// RSA signs with PKCS#1 v1.5 over SHA-256 (`sha256WithRSAEncryption`) or,
/// as [`RsaPss`](Self::RsaPss), RSASSA-PSS over the named SHA-2 digest
/// (`id-RSASSA-PSS` with explicit `RSASSA-PSS-params`, RFC 4055); ECDSA
/// signs `ecdsa-with-SHAxxx` with the hash matched to the curve (P-256 →
/// SHA-256, P-384 → SHA-384, P-521 → SHA-512); Ed25519 signs `id-Ed25519`
/// (PureEdDSA over SHA-512, RFC 8410).
///
/// Every variant signs **deterministically** through the public issuance
/// APIs (`Certificate::self_signed_general`, `issue_general`, the CSR / CRL /
/// OCSP builders): RSA PKCS#1 v1.5 and Ed25519 are deterministic by
/// construction, ECDSA derives its nonce per RFC 6979, and RSA-PSS derives
/// its salt from the key's modulus and the message (the salt is public - a
/// verifier recovers it - so it needs no fresh randomness). No RNG is
/// threaded through certificate issuance; a caller that wants randomised
/// signatures signs the TBS out-of-band (see
/// [`SignatureAlgId`] and `Certificate::prepare`) and assembles the
/// certificate with `Certificate::from_der`.
#[non_exhaustive]
pub enum CertSigner<'a> {
    /// An RSA signing key, signing PKCS#1 v1.5 over SHA-256; the subject
    /// key it certifies for itself is `rsaEncryption`.
    Rsa(&'a BoxedRsaPrivateKey),
    /// An RSA signing key used as a PSS-restricted CA key (RFC 4055): signs
    /// RSASSA-PSS with the named digest, MGF1 over the same digest and a
    /// salt as long as the digest ([`PssParams::for_hash`]) under
    /// `id-RSASSA-PSS` with those `RSASSA-PSS-params` written into the
    /// signature `AlgorithmIdentifier`, and [`public_key`](Self::public_key)
    /// is an [`AnyPublicKey::RsaPss`] pinned to exactly that parameter set,
    /// so a self-signed CA built from it carries an `id-RSASSA-PSS` SPKI
    /// that refuses PKCS#1 v1.5.
    ///
    /// [`PssParams::for_hash`]: super::PssParams::for_hash
    RsaPss(&'a BoxedRsaPrivateKey, PssHash),
    /// An ECDSA signing key.
    Ecdsa(&'a BoxedEcdsaPrivateKey),

    /// An Ed25519 signing key.
    Ed25519(&'a Ed25519PrivateKey),
}

/// The signature algorithm of an externally held (TPM/HSM) CA key.
///
/// This is the descriptor a caller supplies to the two-phase `prepare` /
/// `finish` issuance API ([`crate::x509::CrlBuilder::prepare`],
/// [`crate::x509::OcspResponseBuilder::prepare`],
/// [`crate::x509::Certificate::prepare`]) when the private key never enters
/// the process and the signature is produced out-of-band. It carries no key
/// material - only enough to emit the correct DER `AlgorithmIdentifier` and to
/// tell the caller which hash/padding their signer must apply to the TBS bytes.
///
/// The variants name the exact `signatureAlgorithm` OID written to the wire,
/// so the caller's signer must produce a matching signature (e.g.
/// [`EcdsaSha256`](Self::EcdsaSha256) → an ECDSA-over-SHA-256 signature encoded
/// as the `Ecdsa-Sig-Value` DER `SEQUENCE { r, s }`; RSA variants → PKCS#1 v1.5
/// over the named hash). The TBS bytes handed back are unhashed - the signer
/// applies the algorithm's own hash and encoding.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureAlgId {
    /// `sha256WithRSAEncryption` - RSA PKCS#1 v1.5 over SHA-256.
    RsaPkcs1Sha256,
    /// `sha384WithRSAEncryption` - RSA PKCS#1 v1.5 over SHA-384.
    RsaPkcs1Sha384,
    /// `sha512WithRSAEncryption` - RSA PKCS#1 v1.5 over SHA-512.
    RsaPkcs1Sha512,
    /// `id-RSASSA-PSS` (RFC 4055) - RSASSA-PSS over SHA-256 with MGF1-SHA-256
    /// and a 32-octet salt; the `RSASSA-PSS-params` naming that set are
    /// written into the `AlgorithmIdentifier`. The signer's key may be
    /// certified as `rsaEncryption` or as an `id-RSASSA-PSS` key restricted
    /// to (or compatible with) this set.
    RsaPssSha256,
    /// `id-RSASSA-PSS` - RSASSA-PSS over SHA-384 with MGF1-SHA-384 and a
    /// 48-octet salt, parameters written into the `AlgorithmIdentifier`.
    RsaPssSha384,
    /// `id-RSASSA-PSS` - RSASSA-PSS over SHA-512 with MGF1-SHA-512 and a
    /// 64-octet salt, parameters written into the `AlgorithmIdentifier`.
    RsaPssSha512,
    /// `ecdsa-with-SHA256`. Signature is the `Ecdsa-Sig-Value` DER SEQUENCE.
    EcdsaSha256,
    /// `ecdsa-with-SHA384`. Signature is the `Ecdsa-Sig-Value` DER SEQUENCE.
    EcdsaSha384,
    /// `ecdsa-with-SHA512`. Signature is the `Ecdsa-Sig-Value` DER SEQUENCE.
    EcdsaSha512,
    /// `id-Ed25519` (PureEdDSA, RFC 8410). Signature is the raw 64-byte R‖S.
    Ed25519,
}

impl SignatureAlgId {
    /// The `signatureAlgorithm` OID arcs for this algorithm.
    pub(crate) fn sig_alg_oid(self) -> &'static [u64] {
        match self {
            SignatureAlgId::RsaPkcs1Sha256 => oid::SHA256_WITH_RSA,
            SignatureAlgId::RsaPkcs1Sha384 => oid::SHA384_WITH_RSA,
            SignatureAlgId::RsaPkcs1Sha512 => oid::SHA512_WITH_RSA,
            SignatureAlgId::RsaPssSha256
            | SignatureAlgId::RsaPssSha384
            | SignatureAlgId::RsaPssSha512 => oid::ID_RSASSA_PSS,
            SignatureAlgId::EcdsaSha256 => oid::ECDSA_WITH_SHA256,
            SignatureAlgId::EcdsaSha384 => oid::ECDSA_WITH_SHA384,
            SignatureAlgId::EcdsaSha512 => oid::ECDSA_WITH_SHA512,
            SignatureAlgId::Ed25519 => oid::ID_ED25519,
        }
    }

    /// The DER `AlgorithmIdentifier` for this algorithm. RSA-PKCS1 carries a
    /// NULL `parameters`, RSA-PSS its `RSASSA-PSS-params`; everything else
    /// is the bare OID, matching [`CertSigner::algorithm_identifier`].
    pub(crate) fn algorithm_identifier(self) -> Vec<u8> {
        if let Some(hash) = self.pss_hash() {
            return rsassa_pss_algid(hash);
        }
        algorithm_identifier(
            self.sig_alg_oid(),
            matches!(
                self,
                SignatureAlgId::RsaPkcs1Sha256
                    | SignatureAlgId::RsaPkcs1Sha384
                    | SignatureAlgId::RsaPkcs1Sha512
            ),
        )
    }

    /// The PSS digest of the three `RsaPss*` variants, `None` otherwise.
    fn pss_hash(self) -> Option<PssHash> {
        match self {
            SignatureAlgId::RsaPssSha256 => Some(PssHash::Sha256),
            SignatureAlgId::RsaPssSha384 => Some(PssHash::Sha384),
            SignatureAlgId::RsaPssSha512 => Some(PssHash::Sha512),
            _ => None,
        }
    }
}

fn rsassa_pss_algid(hash: PssHash) -> Vec<u8> {
    let params = PssRestriction::for_hash(hash).encode_params();
    encode_sequence(&[oid_tlv(oid::ID_RSASSA_PSS), params].concat())
}

/// Signs `tbs` with RSASSA-PSS over `D` and a deterministic salt as long as
/// the digest. The salt is derived (HMAC-DRBG) from the public modulus and
/// the message: PSS's security does not rest on salt secrecy or
/// unpredictability - a verifier recovers the salt from the signature - so
/// a public, message-bound derivation keeps issuance deterministic like
/// every other [`CertSigner`] variant without weakening the signature.
fn sign_pss_deterministic<D: Digest>(
    key: &BoxedRsaPrivateKey,
    tbs: &[u8],
) -> Result<Vec<u8>, Error> {
    let modulus = key.public_key().to_pkcs1_der();
    let seed = Sha256::digest(&modulus);
    let nonce = Sha256::digest(tbs);
    let mut drbg = crate::rng::HmacDrbg::<Sha256>::new(
        seed.as_ref(),
        nonce.as_ref(),
        b"straumr x509 RSASSA-PSS salt",
    );
    Ok(PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Digest).sign(key, tbs, &mut drbg)?)
}

impl CertSigner<'_> {
    /// The DER AlgorithmIdentifier for the signature.
    pub(crate) fn algorithm_identifier(&self) -> Vec<u8> {
        match self {
            Self::Rsa(_) => SignatureAlgId::RsaPkcs1Sha256,
            Self::RsaPss(_, hash) => return rsassa_pss_algid(*hash),
            Self::Ecdsa(k) => match k.curve().natural_hash() {
                HashId::Sha256 => SignatureAlgId::EcdsaSha256,
                HashId::Sha384 => SignatureAlgId::EcdsaSha384,
                HashId::Sha512 => SignatureAlgId::EcdsaSha512,
            },
            Self::Ed25519(_) => SignatureAlgId::Ed25519,
        }
        .algorithm_identifier()
    }

    /// Signs `tbs`, returning the bytes for the signature BIT STRING.
    pub(crate) fn sign(&self, tbs: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            CertSigner::Rsa(k) => Ok(k.sign_pkcs1v15::<Sha256>(tbs)?),
            CertSigner::RsaPss(k, hash) => match hash {
                PssHash::Sha256 => sign_pss_deterministic::<Sha256>(k, tbs),
                PssHash::Sha384 => sign_pss_deterministic::<Sha384>(k, tbs),
                PssHash::Sha512 => sign_pss_deterministic::<Sha512>(k, tbs),
            },
            CertSigner::Ecdsa(k) => Ok(k.sign_natural(tbs).map_err(Error::Ec)?.to_der()),
            // Ed25519 is PureEdDSA: the raw 64-byte R‖S over the message itself.
            CertSigner::Ed25519(k) => Ok(k.sign(tbs).to_bytes().to_vec()),
        }
    }

    /// The signer's own public key - the subject key when self-signing.
    pub fn public_key(&self) -> AnyPublicKey {
        match self {
            CertSigner::Rsa(k) => AnyPublicKey::Rsa(k.public_key()),
            CertSigner::RsaPss(k, hash) => {
                AnyPublicKey::RsaPss(k.public_key(), PssRestriction::for_hash(*hash))
            }
            CertSigner::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),

            CertSigner::Ed25519(k) => AnyPublicKey::Ed25519(k.public_key()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::CurveId;
    use crate::x509::SignatureAlgorithmIdentifier;

    #[test]
    fn ecdsa_signing_and_identifier_agree_on_every_curve() {
        for (curve, oid) in [
            (CurveId::P256, oid::ECDSA_WITH_SHA256),
            (CurveId::P384, oid::ECDSA_WITH_SHA384),
            (CurveId::P521, oid::ECDSA_WITH_SHA512),
        ] {
            let key = BoxedEcdsaPrivateKey::from_bytes(curve, &[1]).unwrap();
            let signer = CertSigner::Ecdsa(&key);
            let alg =
                SignatureAlgorithmIdentifier::from_der(&signer.algorithm_identifier()).unwrap();
            assert_eq!(alg.oid(), oid);
            let signature = signer.sign(b"certificate").unwrap();
            signer
                .public_key()
                .verify(&alg, b"certificate", &signature)
                .unwrap();
        }
    }
}
