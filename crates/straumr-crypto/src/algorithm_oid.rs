//! Object identifiers of algorithms, kinds of key, curves and digests.
//!
//! They name what this crate computes, how its keys are written down and the signature
//! algorithms built on that. `id-Ed25519` is only a name. That an identifier is here says
//! nothing about whether anybody accepts it.

use crate::der::Oid;

/// `id-PBES2` (RFC 8018 §A.4).
pub const PBES2: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 5, 13);
/// `id-PBKDF2` (RFC 8018 §A.2).
pub const PBKDF2: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 5, 12);
/// `hmacWithSHA256` (RFC 8018 §B.1.2).
pub const HMAC_WITH_SHA256: Oid<'static> = crate::oid!(1, 2, 840, 113549, 2, 9);
/// `hmacWithSHA512`.
pub const HMAC_WITH_SHA512: Oid<'static> = crate::oid!(1, 2, 840, 113549, 2, 11);
/// `aes256-CBC-PAD` (NIST aes algorithms, RFC 8018 §A.4).
pub const AES256_CBC_PAD: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 1, 42);
/// `aes256-GCM` (RFC 5084).
pub const AES256_GCM: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 1, 46);

/// `prime-field` (`1.2.840.10045.1.1`), the X9.62 `FieldID` type of a curve
/// over `F_p`.
pub const PRIME_FIELD: Oid<'static> = crate::oid!(1, 2, 840, 10045, 1, 1);

/// `rsaEncryption` (1.2.840.113549.1.1.1).
pub const RSA_ENCRYPTION: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 1);
/// `sha1WithRSAEncryption` (1.2.840.113549.1.1.5). Legacy:
/// SHA-1 is broken for signatures.
pub const SHA1_WITH_RSA: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 5);
/// `id-RSASSA-PSS` (1.2.840.113549.1.1.10). Both the key OID (for an
/// RSA-PSS-key-restricted SPKI) and the signature OID (with PSS
/// parameters living in the AlgorithmIdentifier).
pub const ID_RSASSA_PSS: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 10);
/// `id-RSASSA-PSS-SHAKE128` (1.3.6.1.5.5.7.6.30) - RSASSA-PSS with
/// SHAKE128 as hash and MGF, salt 32 (RFC 8702 §3.1). A signature
/// algorithm only; its parameters are absent.
pub const ID_RSASSA_PSS_SHAKE128: Oid<'static> = crate::oid!(1, 3, 6, 1, 5, 5, 7, 6, 30);
/// `id-RSASSA-PSS-SHAKE256` (1.3.6.1.5.5.7.6.31) - RSASSA-PSS with
/// SHAKE256 as hash and MGF, salt 64 (RFC 8702 §3.1).
pub const ID_RSASSA_PSS_SHAKE256: Oid<'static> = crate::oid!(1, 3, 6, 1, 5, 5, 7, 6, 31);
/// `sha256WithRSAEncryption` (1.2.840.113549.1.1.11).
pub const SHA256_WITH_RSA: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 11);
/// `sha384WithRSAEncryption` (1.2.840.113549.1.1.12).
pub const SHA384_WITH_RSA: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 12);
/// `sha512WithRSAEncryption` (1.2.840.113549.1.1.13).
pub const SHA512_WITH_RSA: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 13);

/// `id-ecPublicKey` (1.2.840.10045.2.1).
pub const EC_PUBLIC_KEY: Oid<'static> = crate::oid!(1, 2, 840, 10045, 2, 1);
/// `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7).
pub const PRIME256V1: Oid<'static> = crate::oid!(1, 2, 840, 10045, 3, 1, 7);
/// `secp384r1` (1.3.132.0.34).
pub const SECP384R1: Oid<'static> = crate::oid!(1, 3, 132, 0, 34);
/// `secp521r1` (1.3.132.0.35).
pub const SECP521R1: Oid<'static> = crate::oid!(1, 3, 132, 0, 35);
/// `ecdsa-with-SHA256` (1.2.840.10045.4.3.2).
pub const ECDSA_WITH_SHA256: Oid<'static> = crate::oid!(1, 2, 840, 10045, 4, 3, 2);
/// `ecdsa-with-SHA384` (1.2.840.10045.4.3.3).
pub const ECDSA_WITH_SHA384: Oid<'static> = crate::oid!(1, 2, 840, 10045, 4, 3, 3);
/// `ecdsa-with-SHA512` (1.2.840.10045.4.3.4).
pub const ECDSA_WITH_SHA512: Oid<'static> = crate::oid!(1, 2, 840, 10045, 4, 3, 4);
/// `id-Ed25519` (1.3.101.112) - both the key and signature algorithm
/// (RFC 8410). A name only: no key or signature on it is accepted here.
pub const ID_ED25519: Oid<'static> = crate::oid!(1, 3, 101, 112);
/// `id-X25519` (1.3.101.110) - X25519 key-agreement key (RFC 8410).
pub const ID_X25519: Oid<'static> = crate::oid!(1, 3, 101, 110);
/// RFC 9881 ML-DSA-44 public keys and signatures.
pub const ID_ML_DSA_44: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 3, 17);
/// RFC 9881 ML-DSA-65 public keys and signatures.
pub const ID_ML_DSA_65: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 3, 18);
/// RFC 9881 ML-DSA-87 public keys and signatures.
pub const ID_ML_DSA_87: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 3, 19);

/// `id-sha1` (1.3.14.3.2.26).
pub const ID_SHA1: Oid<'static> = crate::oid!(1, 3, 14, 3, 2, 26);
/// `id-sha256` (2.16.840.1.101.3.4.2.1).
pub const ID_SHA256: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 2, 1);
/// `id-sha384` (2.16.840.1.101.3.4.2.2).
pub const ID_SHA384: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2);
/// `id-sha512` (2.16.840.1.101.3.4.2.3).
pub const ID_SHA512: Oid<'static> = crate::oid!(2, 16, 840, 1, 101, 3, 4, 2, 3);
/// `id-mgf1` (1.2.840.113549.1.1.8) - the MGF1 mask generation function
/// inside `RSASSA-PSS-params` (RFC 4055 §2.2).
pub const ID_MGF1: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1, 8);

/// `pkcs-1` (1.2.840.113549.1.1), the arc of the RSA signatures.
pub const PKCS1_ARC: Oid<'static> = crate::oid!(1, 2, 840, 113549, 1, 1);

use crate::hash::HashId;

impl HashId {
    /// The digest's object identifier.
    pub const fn oid(self) -> Oid<'static> {
        match self {
            Self::Sha256 => ID_SHA256,
            Self::Sha384 => ID_SHA384,
            Self::Sha512 => ID_SHA512,
        }
    }
    /// Look up a registered digest by object identifier.
    pub fn from_oid(oid: Oid<'_>) -> Option<Self> {
        Self::ALL.iter().copied().find(|hash| hash.oid() == oid)
    }
}

#[test]
fn registered_sha2_identifiers() {
    use crate::hash::{IdentifiedDigest, Sha256, Sha384, Sha512};
    use crate::with_digest;
    let expected = [(Sha256::ID, 1), (Sha384::ID, 2), (Sha512::ID, 3)];
    assert_eq!(expected.len(), HashId::ALL.len());
    for (id, arc) in expected {
        assert_eq!(id.oid().body(), &[96, 134, 72, 1, 101, 3, 4, 2, arc]);
        assert_eq!(HashId::from_oid(id.oid()), Some(id));
        assert_eq!(with_digest!(id, D => D::ID), id);
    }
    assert_eq!(HashId::from_oid(crate::algorithm_oid::ID_SHA1), None);
}
