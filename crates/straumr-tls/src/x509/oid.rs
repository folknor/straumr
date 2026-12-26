//! Object identifiers of certificates, as arc sequences: names, extensions, purposes,
//! policies and revocation.
//!
//! Those of algorithms and keys are in [`algorithm_oid`](straumr_crypto::algorithm_oid). Here are only
//! the ones that nothing but the reading of certificates knows, to check the grammar of an
//! `AlgorithmIdentifier` or to refuse what it names.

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
