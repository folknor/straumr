//! X.509 v3 certificates (RFC 5280), built on the [`der`](crate::der) and
//! [`rsa`](crate::rsa) layers.
//!
//! Supports generating self-signed certificates, issuing (signing)
//! certificates from a CA key, and parsing + signature verification, using
//! RSA, ECDSA and pure ML-DSA.

// Keep DER byte assignments and their inverse together, including reserved gaps.
macro_rules! byte_enum {
    ($(#[$attr:meta])* pub enum $name:ident {
        $($(#[$doc:meta])* $variant:ident = $value:expr,)*
    }
    $(#[$method:meta])* $vis:vis fn $decode:ident) => {
        $(#[$attr])*
        #[repr(u8)]
        pub enum $name {
            $($(#[$doc])* $variant = $value,)*
        }

        impl $name {
            $(#[$method])*
            $vis fn $decode(byte: u8) -> Result<Self, Error> {
                $(if byte == Self::$variant as u8 {
                    return Ok(Self::$variant);
                })*
                Err(Error::Malformed)
            }
        }
    };
}

// Issuance is part of the base X.509 API. The server's loopback
// identity and the certificate builders share the same key types and
// encoders as verification, with no optional dependency to isolate.
pub(crate) mod cert;
mod crl;
mod csr;
pub mod extension;
pub(crate) mod limits;
mod name;
mod name_constraints;
pub mod ocsp;
mod privkey;
mod pubkey;
pub mod sct;
mod serial;
mod sigalg;
mod signer;
mod time;

pub use cert::{CaStatus, Certificate, PreparedCertificate, SanIp};
pub use crl::{
    CertificateRevocationList, CrlBuilder, CrlError, CrlReason, PreparedCrl, RevokedCertificate,
};
pub use csr::CertificationRequest;
pub use extension::{
    ExtendedKeyUsage, Extension, GeneralName, KeyPurpose, KeyUsage, KeyUsageBit, KeyUsageBits,
    PolicyOid,
};
pub use name::{DistinguishedName, Name, NameAttribute, NameValue, ToName};
pub(crate) use name::{EMPTY_NAME, check_directory_string, read_subject};
pub use name_constraints::{
    DnsSubtree, EmailSubtree, GeneralNameForm, GeneralNameForms, HostSubtree, IpSubtree,
    NameConstraints, NameSubtrees,
};
pub use ocsp::{
    OcspCertStatus, OcspCheckOptions, OcspHash, OcspRequest, OcspRequestBuilder, OcspResponse,
    OcspResponseBuilder, OcspResponseStatus, OcspSigner, OcspSingleResponse, PreparedOcsp,
    VerifiedStaple,
};
pub use privkey::{AnyPrivateKey, Pkcs8ReadOptions};
pub use pubkey::{AnyPublicKey, PssParams, PssRestriction};
pub use sct::{CtLog, MAX_SCTS, Sct, SctVerification, SctVersion};
pub use serial::SerialNumber;
pub use sigalg::{SignatureAlgorithmIdentifier, SignatureParams};
pub use signer::{CertSigner, SignatureAlgId};
pub use time::{Time, Validity};

use alloc::vec::Vec;

/// The raw `subjectPublicKey` BIT STRING content of a DER
/// `SubjectPublicKeyInfo` TLV - the bytes an OCSP `issuerKeyHash` is computed
/// over (RFC 6960 §4.1.1: excluding the tag, length and unused-bits octets).
/// SKI method 1 hashes the same bytes, including for a newly generated key.
pub(crate) fn spki_key_bits(spki_der: &[u8]) -> Result<&[u8], Error> {
    let mut spki = crate::der::Reader::only_sequence(spki_der)?;
    spki.read_sequence()?; // AlgorithmIdentifier
    let bits = spki.read_bit_string()?;
    spki.finish()?;
    Ok(bits)
}

/// Object identifiers for certificates, revocation and key formats, as arc sequences.
pub mod oid {
    /// `id-ce-cRLNumber` (2.5.29.20) - non-critical monotonic CRL sequence number
    /// (RFC 5280 §5.2.3). Recognized; carries no policy we must act on.
    pub const CRL_NUMBER: &[u64] = &[2, 5, 29, 20];
    /// `id-ce-deltaCRLIndicator` (2.5.29.27) - marks a *delta* CRL and is always
    /// critical (RFC 5280 §5.2.4). We do not implement delta-CRL processing, so a
    /// CRL bearing it MUST be rejected rather than silently treated as a base CRL.
    pub const DELTA_CRL_INDICATOR: &[u64] = &[2, 5, 29, 27];
    /// `id-ce-issuingDistributionPoint` (2.5.29.28) - scoping extension
    /// (RFC 5280 §5.2.5). Recognized but not evaluated, so a CRL bearing one is
    /// refused regardless of its critical bit.
    pub const ISSUING_DISTRIBUTION_POINT: &[u64] = &[2, 5, 29, 28];

    /// `id-ce-certificateIssuer` (2.5.29.29) - per-entry extension used by
    /// *indirect* CRLs; always critical (RFC 5280 §5.3.3). We do not implement
    /// indirect CRLs, so an entry bearing it is refused as unsupported.
    pub const CERTIFICATE_ISSUER: &[u64] = &[2, 5, 29, 29];
    /// `id-ce-invalidityDate` (2.5.29.24) - non-critical per-entry hint
    /// (RFC 5280 §5.3.2). Recognized and ignored.
    pub const INVALIDITY_DATE: &[u64] = &[2, 5, 29, 24];

    /// `id-PBES2` (RFC 8018 §A.4).
    pub const PBES2: &[u64] = &[1, 2, 840, 113549, 1, 5, 13];
    /// `id-PBKDF2` (RFC 8018 §A.2).
    pub const PBKDF2: &[u64] = &[1, 2, 840, 113549, 1, 5, 12];
    /// `hmacWithSHA256` (RFC 8018 §B.1.2).
    pub const HMAC_WITH_SHA256: &[u64] = &[1, 2, 840, 113549, 2, 9];
    /// `hmacWithSHA512`.
    pub const HMAC_WITH_SHA512: &[u64] = &[1, 2, 840, 113549, 2, 11];
    /// `aes256-CBC-PAD` (NIST aes algorithms, RFC 8018 §A.4).
    pub const AES256_CBC_PAD: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
    /// `aes256-GCM` (RFC 5084).
    pub const AES256_GCM: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 46];

    /// `prime-field` (`1.2.840.10045.1.1`), the X9.62 `FieldID` type of a curve
    /// over `F_p`.
    pub const PRIME_FIELD: &[u64] = &[1, 2, 840, 10045, 1, 1];

    /// `pkcs-1` (1.2.840.113549.1.1), the arc of the RSA signatures.
    pub(crate) const PKCS1_ARC: &[u64] = &[1, 2, 840, 113549, 1, 1];
    /// The arc of the algorithms that the OSI implementors' workshop named
    /// (1.3.14.3.2), still found in old certificates.
    pub(crate) const OIW: &[u64] = &[1, 3, 14, 3, 2];
    /// `id-dsa-with-sha1` (1.2.840.10040.4.3).
    pub(crate) const DSA_WITH_SHA1: &[u64] = &[1, 2, 840, 10040, 4, 3];
    /// `ecdsa-with-SHA1` (1.2.840.10045.4.1).
    pub(crate) const ECDSA_WITH_SHA1: &[u64] = &[1, 2, 840, 10045, 4, 1];
    /// `digestAlgorithm` of RSA Data Security (1.2.840.113549.2): MD2, MD4 and MD5
    /// among others.
    pub(crate) const DIGESTS: &[u64] = &[1, 2, 840, 113549, 2];
    /// `id-qt-cps` (1.3.6.1.5.5.7.2.1), the qualifier with a pointer to a CPS.
    pub const CPS_URI: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 2, 1];
    /// `id-qt-unotice` (1.3.6.1.5.5.7.2.2), the qualifier with a user notice.
    pub const USER_NOTICE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 2, 2];

    /// `rsaEncryption` (1.2.840.113549.1.1.1).
    pub const RSA_ENCRYPTION: &[u64] = &[1, 2, 840, 113549, 1, 1, 1];
    /// `sha1WithRSAEncryption` (1.2.840.113549.1.1.5). Legacy; in the
    /// registry for opt-in interop, never on the default whitelist.
    pub const SHA1_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 5];
    /// `id-RSASSA-PSS` (1.2.840.113549.1.1.10). Both the key OID (for an
    /// RSA-PSS-key-restricted SPKI) and the signature OID (with PSS
    /// parameters living in the AlgorithmIdentifier).
    pub const ID_RSASSA_PSS: &[u64] = &[1, 2, 840, 113549, 1, 1, 10];
    /// `id-RSASSA-PSS-SHAKE128` (1.3.6.1.5.5.7.6.30) - RSASSA-PSS with
    /// SHAKE128 as hash and MGF, salt 32 (RFC 8702 §3.1). A signature
    /// algorithm only; its parameters are absent.
    pub const ID_RSASSA_PSS_SHAKE128: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 30];
    /// `id-RSASSA-PSS-SHAKE256` (1.3.6.1.5.5.7.6.31) - RSASSA-PSS with
    /// SHAKE256 as hash and MGF, salt 64 (RFC 8702 §3.1).
    pub const ID_RSASSA_PSS_SHAKE256: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 31];
    /// `sha256WithRSAEncryption` (1.2.840.113549.1.1.11).
    pub const SHA256_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
    /// `sha384WithRSAEncryption` (1.2.840.113549.1.1.12).
    pub const SHA384_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 12];
    /// `sha512WithRSAEncryption` (1.2.840.113549.1.1.13).
    pub const SHA512_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 13];

    /// `id-ecPublicKey` (1.2.840.10045.2.1).
    pub const EC_PUBLIC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
    /// `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7).
    pub const PRIME256V1: &[u64] = &[1, 2, 840, 10045, 3, 1, 7];
    /// `secp384r1` (1.3.132.0.34).
    pub const SECP384R1: &[u64] = &[1, 3, 132, 0, 34];
    /// `secp521r1` (1.3.132.0.35).
    pub const SECP521R1: &[u64] = &[1, 3, 132, 0, 35];
    /// `ecdsa-with-SHA256` (1.2.840.10045.4.3.2).
    pub const ECDSA_WITH_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
    /// `ecdsa-with-SHA384` (1.2.840.10045.4.3.3).
    pub const ECDSA_WITH_SHA384: &[u64] = &[1, 2, 840, 10045, 4, 3, 3];
    /// `ecdsa-with-SHA512` (1.2.840.10045.4.3.4).
    pub const ECDSA_WITH_SHA512: &[u64] = &[1, 2, 840, 10045, 4, 3, 4];
    /// `id-Ed25519` (1.3.101.112) - both the key and signature algorithm
    /// (RFC 8410). A name only: no key or signature on it is accepted here.
    pub const ID_ED25519: &[u64] = &[1, 3, 101, 112];
    /// `id-X25519` (1.3.101.110) - X25519 key-agreement key (RFC 8410).
    pub const ID_X25519: &[u64] = &[1, 3, 101, 110];

    // Algorithms this crate does not implement. Tests check that they are
    // refused.
    #[cfg(test)]
    pub(crate) const SECP256K1: &[u64] = &[1, 3, 132, 0, 10];
    #[cfg(test)]
    pub(crate) const SM2_P256V1: &[u64] = &[1, 2, 156, 10197, 1, 301];
    #[cfg(test)]
    pub(crate) const SECP224R1: &[u64] = &[1, 3, 132, 0, 33];
    #[cfg(test)]
    pub(crate) const BRAINPOOL_P224R1: &[u64] = &[1, 3, 36, 3, 3, 2, 8, 1, 1, 5];
    #[cfg(test)]
    pub(crate) const BRAINPOOL_P256R1: &[u64] = &[1, 3, 36, 3, 3, 2, 8, 1, 1, 7];
    #[cfg(test)]
    pub(crate) const BRAINPOOL_P320R1: &[u64] = &[1, 3, 36, 3, 3, 2, 8, 1, 1, 9];
    #[cfg(test)]
    pub(crate) const BRAINPOOL_P384R1: &[u64] = &[1, 3, 36, 3, 3, 2, 8, 1, 1, 11];
    #[cfg(test)]
    pub(crate) const BRAINPOOL_P512R1: &[u64] = &[1, 3, 36, 3, 3, 2, 8, 1, 1, 13];
    #[cfg(test)]
    pub(crate) const ID_ED448: &[u64] = &[1, 3, 101, 113];
    /// RFC 9881 ML-DSA-44 public keys and signatures.
    pub const ID_ML_DSA_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
    /// RFC 9881 ML-DSA-65 public keys and signatures.
    pub const ID_ML_DSA_65: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
    /// RFC 9881 ML-DSA-87 public keys and signatures.
    pub const ID_ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];

    /// `id-at-commonName` (2.5.4.3).
    pub const COMMON_NAME: &[u64] = &[2, 5, 4, 3];
    /// `id-at-countryName` (2.5.4.6).
    pub const COUNTRY: &[u64] = &[2, 5, 4, 6];
    /// `id-at-organizationName` (2.5.4.10).
    pub const ORGANIZATION: &[u64] = &[2, 5, 4, 10];
    /// `id-at-organizationalUnitName` (2.5.4.11).
    pub const ORGANIZATIONAL_UNIT: &[u64] = &[2, 5, 4, 11];
    /// `id-at-x500UniqueIdentifier` (2.5.4.45), a BIT STRING.
    pub const X500_UNIQUE_IDENTIFIER: &[u64] = &[2, 5, 4, 45];
    /// PKCS#9 `emailAddress` attribute (1.2.840.113549.1.9.1).
    pub const EMAIL_ADDRESS: &[u64] = &[1, 2, 840, 113549, 1, 9, 1];

    /// `id-ce-basicConstraints` (2.5.29.19).
    pub const BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
    /// `id-ce-keyUsage` (2.5.29.15).
    pub const KEY_USAGE: &[u64] = &[2, 5, 29, 15];
    /// `anyExtendedKeyUsage` (2.5.29.37.0).
    pub const ANY_EXTENDED_KEY_USAGE: &[u64] = &[2, 5, 29, 37, 0];
    /// `id-ce-extKeyUsage` (2.5.29.37).
    pub const EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 37];
    /// `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1).
    pub const ID_KP_SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
    /// `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2).
    pub const ID_KP_CLIENT_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];
    /// `id-ce-subjectAltName` (2.5.29.17).
    pub const SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];
    /// `id-ce-subjectKeyIdentifier` (2.5.29.14).
    pub const SUBJECT_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 14];
    /// `id-ce-authorityKeyIdentifier` (2.5.29.35).
    pub const AUTHORITY_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 35];
    /// `id-ce-nameConstraints` (2.5.29.30).
    pub const NAME_CONSTRAINTS: &[u64] = &[2, 5, 29, 30];
    /// `id-ce-certificatePolicies` (2.5.29.32).
    pub const CERTIFICATE_POLICIES: &[u64] = &[2, 5, 29, 32];
    /// `anyPolicy` (2.5.29.32.0) - the special policy identifier that, in a
    /// `certificatePolicies` extension, asserts the CA makes no policy
    /// commitment, and in `inhibitAnyPolicy` / policy processing is the
    /// wildcard (RFC 5280 §4.2.1.4).
    pub const ANY_POLICY: &[u64] = &[2, 5, 29, 32, 0];
    /// `id-ce-policyMappings` (2.5.29.33) (RFC 5280 §4.2.1.5).
    pub const POLICY_MAPPINGS: &[u64] = &[2, 5, 29, 33];
    /// `id-ce-policyConstraints` (2.5.29.36) (RFC 5280 §4.2.1.11).
    pub const POLICY_CONSTRAINTS: &[u64] = &[2, 5, 29, 36];
    /// `id-ce-inhibitAnyPolicy` (2.5.29.54) (RFC 5280 §4.2.1.14).
    pub const INHIBIT_ANY_POLICY: &[u64] = &[2, 5, 29, 54];
    /// `id-ce-cRLDistributionPoints` (2.5.29.31).
    pub const CRL_DISTRIBUTION_POINTS: &[u64] = &[2, 5, 29, 31];
    /// `SignedCertificateTimestampList` (1.3.6.1.4.1.11129.2.4.2) - the
    /// X.509v3 extension that carries embedded SCTs in a certificate
    /// (RFC 6962 §3.3).
    pub const SCT_LIST: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];
    /// `CT Precertificate Poison` (1.3.6.1.4.1.11129.2.4.3) - the critical
    /// extension that marks a precertificate (RFC 6962 §3.1). It is removed
    /// from the TBSCertificate when reconstructing the signed precert entry.
    pub const CT_POISON: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 3];
    /// `id-kp-codeSigning` (1.3.6.1.5.5.7.3.3).
    pub const ID_KP_CODE_SIGNING: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
    /// `id-kp-emailProtection` (1.3.6.1.5.5.7.3.4).
    pub const ID_KP_EMAIL_PROTECTION: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 4];
    /// `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8).
    pub const ID_KP_TIME_STAMPING: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];
    /// `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9).
    pub const ID_KP_OCSP_SIGNING: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 9];
    /// `extensionRequest` PKCS#9 attribute (1.2.840.113549.1.9.14).
    pub const EXTENSION_REQUEST: &[u64] = &[1, 2, 840, 113549, 1, 9, 14];

    /// `id-ce-cRLReason` (2.5.29.21) - per-entry CRL extension carrying a
    /// `CRLReason ::= ENUMERATED` (RFC 5280 §5.3.1).
    pub const CRL_REASON_CODE: &[u64] = &[2, 5, 29, 21];

    /// `id-pkix-ocsp-basic` (1.3.6.1.5.5.7.48.1.1) - the `responseType` OID
    /// nested inside an `OCSPResponse.responseBytes` field carrying a
    /// `BasicOCSPResponse` (RFC 6960 §4.2.1).
    pub const ID_PKIX_OCSP_BASIC: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 1];
    /// `id-pkix-ocsp-nocheck` (1.3.6.1.5.5.7.48.1.5) - extension on a
    /// delegated OCSP responder cert telling relying parties not to attempt
    /// revocation status checks on the responder itself (RFC 6960 §4.2.2.2.1).
    pub const ID_PKIX_OCSP_NOCHECK: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5];
    /// `id-pkix-ocsp-nonce` (1.3.6.1.5.5.7.48.1.2) - request/response
    /// extension carrying a client-chosen random value that the responder
    /// must echo verbatim. Used to defeat replay of stapled responses; the
    /// client rejects a response whose nonce differs from (or omits) the
    /// one in its request (RFC 6960 §4.4.1, §4.4.7).
    pub const ID_PKIX_OCSP_NONCE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 2];

    /// `id-sha1` (1.3.14.3.2.26) - the AlgorithmIdentifier OID used in OCSP
    /// `CertID.hashAlgorithm` for SHA-1-based identification. Default per
    /// RFC 6960 §4.3 (the OCSP profile mandates SHA-1 support for interop
    /// even when modern responders prefer SHA-256).
    pub const ID_SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
    /// `id-sha256` (2.16.840.1.101.3.4.2.1).
    pub const ID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
    /// `id-sha384` (2.16.840.1.101.3.4.2.2).
    pub const ID_SHA384: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
    /// `id-sha512` (2.16.840.1.101.3.4.2.3).
    pub const ID_SHA512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
    /// `id-mgf1` (1.2.840.113549.1.1.8) - the MGF1 mask generation function
    /// inside `RSASSA-PSS-params` (RFC 4055 §2.2).
    pub const ID_MGF1: &[u64] = &[1, 2, 840, 113549, 1, 1, 8];
}

/// Errors from X.509 encoding, parsing, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A DER/PEM decoding error.
    Der(crate::der::Error),
    /// An RSA error (e.g. signature verification failure).
    Rsa(crate::rsa::Error),
    /// Elliptic curve encoding or key validation failed.
    Ec(crate::ec::Error),
    /// Key generation, nonce generation or signing failed to obtain randomness
    /// or exhausted its retries.
    Entropy(crate::rng::RngError),
    /// The certificate uses an algorithm this implementation does not support.
    UnsupportedAlgorithm,
    /// A structural problem in the certificate.
    Malformed,
    /// It has more entries of a kind than this crate reads, which says nothing
    /// about whether it is sound.
    LimitExceeded(ParseLimit),
    /// There is a name that this crate does not read: one with an attribute whose
    /// value is of another type than it knows, or an `otherName`, `x400Address`,
    /// `ediPartyName` or `registeredID` where it would have to be acted on, such
    /// as in a critical `subjectAltName`. That says nothing about whether the rest
    /// is sound either.
    UnsupportedName,
    /// A signature failed verification.
    Verification,
    /// The certificate is outside its validity period (`notBefore`/`notAfter`).
    Expired,
    /// The certificate does not match the expected host name.
    NameMismatch,
    /// A PKCS#8 `EncryptedPrivateKeyInfo` was supplied without a password to
    /// decrypt it (see
    /// [`AnyPrivateKey::from_pkcs8_der`](crate::x509::AnyPrivateKey::from_pkcs8_der)).
    PasswordRequired,
    /// A PKCS#8 `EncryptedPrivateKeyInfo` was not decrypted. The cause tells a
    /// wrong password or a damaged file from parameters that are not accepted.
    Decryption(crate::der::pkcs8::pbes2::Error),
}

/// A bound on what this crate reads of one certificate, request or CRL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseLimit {
    /// Extensions: 64 in a certificate or a request, 32 in a CRL and in each of
    /// its entries.
    Extensions,
    /// Entries of `certificatePolicies`, 256.
    CertificatePolicies,
    /// Pairs of `policyMappings`, 256.
    PolicyMappings,
}

impl From<crate::der::Error> for Error {
    fn from(e: crate::der::Error) -> Self {
        Error::Der(e)
    }
}

impl From<crate::rsa::Error> for Error {
    fn from(e: crate::rsa::Error) -> Self {
        Error::Rsa(e)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Der(_) => f.write_str("the X.509 structure is not valid DER"),
            Error::Entropy(_) => {
                f.write_str("randomness or retries exhausted for the X.509 operation")
            }
            Error::Ec(_) => f.write_str("an elliptic curve key or signature cannot be used"),
            Error::Rsa(_) => f.write_str("an RSA key or signature cannot be used"),
            Error::UnsupportedAlgorithm => f.write_str("unsupported X.509 algorithm"),
            Error::Malformed => f.write_str("malformed X.509 structure"),
            Error::LimitExceeded(limit) => f.write_str(match limit {
                ParseLimit::Extensions => "more X.509 extensions than are read",
                ParseLimit::CertificatePolicies => "more certificate policies than are read",
                ParseLimit::PolicyMappings => "more policy mappings than are read",
            }),
            Error::UnsupportedName => {
                f.write_str("a name is of a form, or has a type of value, that is not supported")
            }
            Error::Verification => f.write_str("X.509 signature verification failed"),
            Error::Expired => f.write_str("X.509 certificate outside its validity period"),
            Error::NameMismatch => f.write_str("X.509 certificate host name mismatch"),
            Error::PasswordRequired => {
                f.write_str("encrypted PKCS#8 private key requires a password")
            }
            Error::Decryption(_) => f.write_str("encrypted PKCS#8 private key was not decrypted"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Rsa(cause) => Some(cause),
            Self::Ec(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            Self::Decryption(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Reads a `BOOLEAN DEFAULT FALSE` field at the reader's current position
/// - an `Extension`'s `critical`, `BasicConstraints`' `cA` and the like.
///
/// Absent yields `false`, `TRUE` yields `true`. An explicit `FALSE` is
/// [`Error::Malformed`]: DER (X.690 §11.5) forbids encoding a value equal
/// to its DEFAULT, and a decoder that tolerates it accepts an encoding a
/// strict peer rejects - the kind of disagreement that lets two parsers
/// read different policy from the same bytes. The embedded root bundle
/// and the fixtures all omit the default, so there is nothing to grandfather.
pub(crate) fn read_default_false_boolean(r: &mut crate::der::Reader<'_>) -> Result<bool, Error> {
    if r.peek_tag() != Some(crate::der::tag::BOOLEAN) {
        return Ok(false);
    }
    if r.read_boolean()? {
        Ok(true)
    } else {
        Err(Error::Malformed)
    }
}

/// Encodes an `AlgorithmIdentifier`: `SEQUENCE { algorithm OID, parameters }`.
/// For the algorithms here, `parameters` is `NULL` when `null_params` is set
/// (RSA), else absent.
pub(crate) fn algorithm_identifier(algorithm: &[u64], null_params: bool) -> Vec<u8> {
    use crate::der::{encode_null, encode_sequence, oid_tlv};
    let mut body = oid_tlv(algorithm);
    if null_params {
        body.extend_from_slice(&encode_null());
    }
    encode_sequence(&body)
}

mod identity;
#[cfg(test)]
mod mldsa_tests;

/// The extension a certificate or a CRL was refused for. In a certificate it
/// is always a critical one; [`CrlError`] says which others a CRL is refused
/// for. Inspect its arcs explicitly: peer-supplied identifiers are excluded
/// from diagnostic formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct UnsupportedExtension(Vec<u64>);

impl UnsupportedExtension {
    /// The arcs of its object identifier.
    pub fn arcs(&self) -> &[u64] {
        &self.0
    }
}

impl core::fmt::Debug for UnsupportedExtension {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnsupportedExtension")
    }
}

impl cert::CaRole {
    fn recognizes_critical(self, arcs: &[u64]) -> bool {
        match arcs {
            oid::BASIC_CONSTRAINTS
            | oid::KEY_USAGE
            | oid::EXT_KEY_USAGE
            | oid::SUBJECT_ALT_NAME => true,
            oid::NAME_CONSTRAINTS | oid::POLICY_CONSTRAINTS | oid::INHIBIT_ANY_POLICY => {
                matches!(self, Self::Anchor | Self::Intermediate | Self::Leaf)
            }
            oid::CERTIFICATE_POLICIES | oid::POLICY_MAPPINGS => {
                matches!(self, Self::Intermediate | Self::Leaf)
            }
            oid::ID_PKIX_OCSP_NOCHECK => matches!(self, Self::OcspResponder),
            _ => false,
        }
    }

    pub(crate) fn check_critical_extensions(
        self,
        cert: &cert::CertFields<'_>,
    ) -> Result<(), UnsupportedExtension> {
        for arcs in &cert.critical {
            if !self.recognizes_critical(arcs) {
                return Err(UnsupportedExtension(arcs.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod profile_tests {
    use super::{cert::CaRole::*, oid};

    #[test]
    fn critical_certificate_extensions_by_role() {
        let profiles = [Anchor, Intermediate, Leaf, OcspResponder];
        for (arcs, expected) in [
            (oid::BASIC_CONSTRAINTS, [true; 4]),
            (oid::KEY_USAGE, [true; 4]),
            (oid::EXT_KEY_USAGE, [true; 4]),
            (oid::SUBJECT_ALT_NAME, [true; 4]),
            (oid::NAME_CONSTRAINTS, [true, true, true, false]),
            (oid::CERTIFICATE_POLICIES, [false, true, true, false]),
            (oid::POLICY_MAPPINGS, [false, true, true, false]),
            (oid::POLICY_CONSTRAINTS, [true, true, true, false]),
            (oid::INHIBIT_ANY_POLICY, [true, true, true, false]),
            (oid::ID_PKIX_OCSP_NOCHECK, [false, false, false, true]),
            (oid::ID_PKIX_OCSP_NONCE, [false; 4]),
            (oid::SUBJECT_KEY_IDENTIFIER, [false; 4]),
            (oid::AUTHORITY_KEY_IDENTIFIER, [false; 4]),
            (oid::CRL_DISTRIBUTION_POINTS, [false; 4]),
            (oid::SCT_LIST, [false; 4]),
            (oid::CT_POISON, [false; 4]),
        ] {
            assert_eq!(
                profiles.map(|profile| profile.recognizes_critical(arcs)),
                expected,
                "{arcs:?}"
            );
        }
    }
}
