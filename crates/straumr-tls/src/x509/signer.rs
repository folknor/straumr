//! A signing key for issuing certificates and certification requests - RSA
//! (PKCS#1 v1.5 or PSS), ECDSA or pure ML-DSA.

use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;
use straumr_crypto::rng::RngCore;
use straumr_crypto::rsa::{Mgf1Scheme, PssSpec};

use super::Error;
use straumr_crypto::der::algorithm_identifier;
use straumr_crypto::der::{encode_sequence, oid_tlv};
use straumr_crypto::ec::BoxedEcdsaPrivateKey;
use straumr_crypto::hash::{Digest, HashId, Sha256};
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey, PssParams, PssRestriction};

use straumr_crypto::rsa::BoxedRsaPrivateKey;

/// A certificate/CSR signing key.
///
/// RSA signs with PKCS#1 v1.5 over SHA-256 (`sha256WithRSAEncryption`) or,
/// as [`RsaPss`](Self::RsaPss), RSASSA-PSS over the named SHA-2 digest
/// (`id-RSASSA-PSS` with explicit `RSASSA-PSS-params`, RFC 4055); ECDSA
/// signs `ecdsa-with-SHAxxx` with the hash matched to the curve (P-256 →
/// SHA-256, P-384 → SHA-384, P-521 → SHA-512).
///
/// RSA and ECDSA issuance is deterministic. ECDSA derives its nonce per
/// RFC 6979 and PSS derives its public salt from the modulus and message.
/// ML-DSA uses fresh randomness from [`straumr_crypto::rng::OsRng`] for each signature.
/// A failed draw or exhausted retries return [`Error::Entropy`]. For an
/// external RNG, use [`SignatureAlgId`] with the two-phase issuance APIs.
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
    /// [`PssParams::for_hash`]: straumr_crypto::keys::PssParams::for_hash
    RsaPss(&'a BoxedRsaPrivateKey, HashId),
    /// An ECDSA signing key.
    Ecdsa(&'a BoxedEcdsaPrivateKey),
    /// An ML-DSA signing key with its own parameter set.
    MlDsa(&'a straumr_crypto::mldsa::PrivateKey),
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
    /// Pure ML-DSA over the TBS bytes with empty context. Supply the raw signature.
    MlDsa(straumr_crypto::mldsa::ParameterSet),
}

impl SignatureAlgId {
    /// The `signatureAlgorithm` OID arcs for this algorithm.
    pub(crate) fn sig_alg_oid(self) -> &'static [u64] {
        match self {
            SignatureAlgId::RsaPkcs1Sha256 => algorithm_oid::SHA256_WITH_RSA,
            SignatureAlgId::RsaPkcs1Sha384 => algorithm_oid::SHA384_WITH_RSA,
            SignatureAlgId::RsaPkcs1Sha512 => algorithm_oid::SHA512_WITH_RSA,
            SignatureAlgId::RsaPssSha256
            | SignatureAlgId::RsaPssSha384
            | SignatureAlgId::RsaPssSha512 => algorithm_oid::ID_RSASSA_PSS,
            SignatureAlgId::EcdsaSha256 => algorithm_oid::ECDSA_WITH_SHA256,
            SignatureAlgId::EcdsaSha384 => algorithm_oid::ECDSA_WITH_SHA384,
            SignatureAlgId::EcdsaSha512 => algorithm_oid::ECDSA_WITH_SHA512,
            Self::MlDsa(set) => set.oid(),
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
    fn pss_hash(self) -> Option<HashId> {
        match self {
            SignatureAlgId::RsaPssSha256 => Some(HashId::Sha256),
            SignatureAlgId::RsaPssSha384 => Some(HashId::Sha384),
            SignatureAlgId::RsaPssSha512 => Some(HashId::Sha512),
            _ => None,
        }
    }
}

fn rsassa_pss_algid(hash: HashId) -> Vec<u8> {
    let params = PssParams::for_hash(hash).encode();
    encode_sequence(&[oid_tlv(algorithm_oid::ID_RSASSA_PSS), params].concat())
}

/// Signs `tbs` with RSASSA-PSS over `D` and a deterministic salt as long as
/// the digest. The salt is derived (HMAC-DRBG) from the public key and
/// the message: PSS's security does not rest on salt secrecy or
/// unpredictability - a verifier recovers the salt from the signature - so
/// a public, message-bound derivation keeps PSS issuance deterministic.
fn sign_pss_deterministic<D: Digest>(
    key: &BoxedRsaPrivateKey,
    tbs: &[u8],
) -> Result<Vec<u8>, Error> {
    let seed = Sha256::digest(&key.public_key().to_pkcs1_der());
    let nonce = Sha256::digest(tbs);
    let mut drbg = straumr_crypto::rng::HmacDrbg::<Sha256>::new(
        seed.as_ref(),
        nonce.as_ref(),
        b"straumr x509 RSASSA-PSS salt",
    )
    .map_err(Error::Entropy)?;
    let mut salt = D::zeroed_output();
    drbg.try_fill_bytes(salt.as_mut())
        .map_err(straumr_crypto::rsa::Error::Entropy)?;
    Ok(PssSpec::<Mgf1Scheme<D>>::sign_with_salt(
        key,
        tbs,
        salt.as_ref(),
    )?)
}

/// Borrows a key to issue certificates, CRLs and OCSP responses with, e.g. via
/// [`Certificate::self_signed_general`](super::Certificate::self_signed_general).
///
/// The kinds that sign (RSA, ECDSA, ML-DSA) map directly. X25519 agrees on keys and signs
/// nothing, which is [`Error::UnsupportedAlgorithm`].
impl<'a> TryFrom<&'a AnyPrivateKey> for CertSigner<'a> {
    type Error = Error;

    fn try_from(key: &'a AnyPrivateKey) -> Result<Self, Error> {
        match key {
            AnyPrivateKey::Rsa(k) => Ok(Self::Rsa(k)),
            AnyPrivateKey::Ecdsa(k) => Ok(Self::Ecdsa(k)),
            AnyPrivateKey::MlDsa(k) => Ok(Self::MlDsa(k)),
            AnyPrivateKey::X25519(_) => Err(Error::UnsupportedAlgorithm),
        }
    }
}

impl CertSigner<'_> {
    /// The DER AlgorithmIdentifier for the signature.
    pub(crate) fn algorithm_identifier(&self) -> Vec<u8> {
        match self {
            Self::Rsa(_) => SignatureAlgId::RsaPkcs1Sha256,
            Self::RsaPss(_, hash) => return rsassa_pss_algid(*hash),
            Self::MlDsa(k) => SignatureAlgId::MlDsa(k.parameter_set()),
            Self::Ecdsa(k) => match k.curve().natural_hash() {
                HashId::Sha256 => SignatureAlgId::EcdsaSha256,
                HashId::Sha384 => SignatureAlgId::EcdsaSha384,
                HashId::Sha512 => SignatureAlgId::EcdsaSha512,
            },
        }
        .algorithm_identifier()
    }

    /// Signs `tbs`, returning the bytes for the signature BIT STRING.
    pub(crate) fn sign(&self, tbs: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            CertSigner::Rsa(k) => Ok(k.sign_pkcs1v15::<Sha256>(tbs)?),
            CertSigner::RsaPss(k, hash) => {
                straumr_crypto::with_digest!(*hash, D => sign_pss_deterministic::<D>(k, tbs))
            }
            Self::MlDsa(k) => k
                .try_sign(&mut straumr_crypto::rng::OsRng, tbs)
                .map_err(Error::Entropy),
            CertSigner::Ecdsa(k) => Ok(k.sign_natural(tbs).map_err(Error::Ec)?.to_der()),
        }
    }

    /// The signer's own public key - the subject key when self-signing.
    pub fn public_key(&self) -> AnyPublicKey {
        match self {
            CertSigner::Rsa(k) => AnyPublicKey::Rsa(k.public_key().clone()),
            CertSigner::RsaPss(k, hash) => {
                AnyPublicKey::RsaPss(k.public_key().clone(), PssRestriction::for_hash(*hash))
            }
            Self::MlDsa(k) => AnyPublicKey::MlDsa(k.public_key().clone()),
            CertSigner::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::SignatureAlgorithmIdentifier;
    use straumr_crypto::ec::CurveId;

    /// Whoever issues the same certificate twice gets the same bytes, also from
    /// another version of this crate. So the signatures are held to their digests.
    #[test]
    fn pss_issuance_gives_the_signatures_it_always_gave() {
        let key = crate::test_util::rsa_test_key_a();
        let digests = [HashId::Sha256, HashId::Sha384, HashId::Sha512].map(|hash| {
            let signature = CertSigner::RsaPss(&key, hash).sign(b"certificate").unwrap();
            let digest = Sha256::digest(&signature);
            let hex = digest.iter().map(|byte| alloc::format!("{byte:02x}"));
            hex.collect::<alloc::string::String>()
        });
        assert_eq!(
            digests,
            [
                "a24765154c3d52d0b1b1f7e0e2f89b165aec589a292c0220be600299ad81933b",
                "28497748a95a9567fdfb57a907bc01abb7c845ef65d2e013b03b98c9bef3a45f",
                "9e44f9143109c3112a88e9c0799e4ca46fc65a99d198c03c04c97654da03b7a9",
            ]
        );
    }

    #[test]
    fn pss_issuance_says_that_a_key_is_too_small() {
        let key = BoxedRsaPrivateKey::from_pkcs8_pem_with_policy(
            include_str!("../../../straumr-crypto/testdata/rsa512_selfsigned_key.pem"),
            &straumr_crypto::rsa::RsaPolicy::LEGACY,
        )
        .unwrap();
        assert_eq!(
            CertSigner::RsaPss(&key, HashId::Sha256).sign(b"certificate"),
            Err(Error::Rsa(straumr_crypto::rsa::Error::MessageTooLong))
        );
    }

    #[test]
    fn ecdsa_signing_and_identifier_agree_on_every_curve() {
        for (curve, oid) in [
            (CurveId::P256, algorithm_oid::ECDSA_WITH_SHA256),
            (CurveId::P384, algorithm_oid::ECDSA_WITH_SHA384),
            (CurveId::P521, algorithm_oid::ECDSA_WITH_SHA512),
        ] {
            let key = BoxedEcdsaPrivateKey::from_bytes(curve, &[1]).unwrap();
            let signer = CertSigner::Ecdsa(&key);
            let alg =
                SignatureAlgorithmIdentifier::from_der(&signer.algorithm_identifier()).unwrap();
            assert_eq!(alg.oid(), oid);
            let signature = signer.sign(b"certificate").unwrap();
            let public = signer.public_key();
            crate::signature_registry::verify(&public, &alg, b"certificate", &signature).unwrap();
        }
    }
}
