//! RFC 6962 Certificate Transparency: Signed Certificate Timestamp (SCT)
//! parsing and signature verification.
//!
//! Certificate Transparency (RFC 6962) makes CA misissuance publicly
//! detectable by requiring certificates to be logged in append-only,
//! cryptographically-verifiable logs. A log returns a **Signed Certificate
//! Timestamp** (SCT) - a signed promise to incorporate the (pre)certificate
//! within a bounded delay. A relying party that trusts a set of logs can
//! demand a quorum of valid SCTs before accepting a certificate.
//!
//! This module provides:
//!   * [`parse_sct_list`] - decode a TLS-serialized `SignedCertificateTimestamp
//!     List` (RFC 6962 §3.3), as carried in the cert's embedded-SCT extension
//!     (OID 1.3.6.1.4.1.11129.2.4.2), in a TLS `signed_certificate_timestamp`
//!     extension, or in an OCSP response.
//!   * [`Sct`] - one parsed SCT of version 1 (log id, timestamp, extensions,
//!     and the TLS `digitally-signed` blob), and [`ListedSct`], which can also be
//!     of a version that nobody here knows.
//!   * [`CtLog`] - a trusted log: its key and its `LogID` (SHA-256 of the log's
//!     SPKI).
//!   * [`verify_embedded_scts`] and [`verify_standalone_scts`] - verify the SCTs
//!     embedded in a certificate, or delivered beside it, against a
//!     set of trusted logs at a given time. [`CheckedScts`] has the result for each
//!     and the **distinct logs** that produced a valid SCT (duplicated
//!     SCTs from one log count once). The trust policy ("≥ N distinct
//!     logs") is the caller's decision.
//!
//! **Opt-in.** Nothing here runs in the default certificate-validation path;
//! a caller must explicitly invoke it.
//!
//! Signed data reconstruction (the subtle part) is handled per RFC 6962 §3.2
//! by [`Sct::signed_data_for_precert`] / [`Sct::signed_data_for_x509`]; see
//! those for the byte layout.

use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;

use super::fault::SctField;
use super::{Certificate, Error, Fault, ParseLimit, Time, oid};
use straumr_crypto::der::Reader;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::{Digest, Sha256};
use straumr_crypto::keys::{AnyPublicKey, PublicKeyError, SubjectPublicKeyInfo};
use straumr_crypto::rsa::RsaPolicy;

/// Upper bound on the number of SCTs accepted in one
/// `SignedCertificateTimestampList`. Every entry naming a trusted log
/// costs a signature verification, so the count is a work factor the
/// certificate controls; real certificates carry two to five SCTs.
/// A longer list is [`Error::LimitExceeded`].
pub const MAX_SCTS: usize = 32;

/// The keys of a log: RFC 6962 §2.1.4 asks for at least 2048 bits. The ceiling is
/// that of the parsers. What a peer of a connection may have for a key is decided
/// elsewhere and does not govern logs.
const LOG_KEYS: RsaPolicy = RsaPolicy {
    min_bits: 2048,
    ..RsaPolicy::DEFAULT
};

/// An entry of a `SignedCertificateTimestampList`. RFC 6962 §3.3 wraps each one by
/// itself, so that a client can pass over those that are newer than it is.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ListedSct {
    /// One of version 1.
    V1(Sct),
    /// One of a version that this crate does not know. What else is in it cannot be
    /// told.
    Unsupported {
        /// The version on the wire.
        version: u8,
    },
}

/// One parsed Signed Certificate Timestamp of version 1 (RFC 6962 §3.2). The
/// `digitally-signed` blob is kept in its TLS-serialized parts so verification
/// can reconstruct the exact bytes the log signed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Sct {
    /// `LogID`: the SHA-256 of the issuing log's `SubjectPublicKeyInfo`.
    pub log_id: [u8; 32],
    /// `timestamp`: milliseconds since the Unix epoch (RFC 6962 §3.2).
    pub timestamp: u64,
    /// `CtExtensions`: opaque, echoed verbatim into the signed structure.
    pub extensions: Vec<u8>,
    /// TLS `SignatureAndHashAlgorithm.hash` (RFC 5246 §7.4.1.4.1).
    pub sig_hash: u8,
    /// TLS `SignatureAndHashAlgorithm.signature`.
    pub sig_alg: u8,
    /// The raw signature bytes (for ECDSA, a DER `Ecdsa-Sig-Value`; for RSA,
    /// the PKCS#1 v1.5 signature octets).
    pub signature: Vec<u8>,
}

/// A trusted Certificate-Transparency log, as supplied by the relying party.
#[derive(Clone, Debug)]
pub struct CtLog {
    id: [u8; 32],
    key: AnyPublicKey,
}

/// Why a key is not that of a [`CtLog`]. This is about the list of logs that the
/// application trusts, and never about a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CtLogError {
    /// The key cannot be read, or is an RSA key with fewer than 2048 bits.
    Key(PublicKeyError),
    /// The key can be read and is not one that a log signs with: neither
    /// `rsaEncryption` nor an ECDSA key on P-256 with its point uncompressed.
    Unfit,
}

impl core::fmt::Display for CtLogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Key(_) => "the key of the transparency log cannot be used",
            Self::Unfit => {
                "a transparency log has an RSA key, or one on P-256 with its point uncompressed"
            }
        })
    }
}

impl core::error::Error for CtLogError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Key(cause) => Some(cause),
            Self::Unfit => None,
        }
    }
}

impl CtLog {
    /// Reads the key of a log from its `SubjectPublicKeyInfo` in DER, as lists of logs
    /// have it.
    ///
    /// Every key that is taken has a single encoding. So two logs with different
    /// [`log_id`](Self::log_id)s have different keys, and none can count twice.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, CtLogError> {
        let key = AnyPublicKey::from_spki_der_with_rsa_policy(spki_der, &LOG_KEYS)
            .map_err(CtLogError::Key)?;
        let fit = match &key {
            AnyPublicKey::Rsa(_) => true,
            // A compressed point is the same key under another `LogID`.
            AnyPublicKey::Ecdsa(ec) => {
                let spki = SubjectPublicKeyInfo::from_der(spki_der)
                    .map_err(|error| CtLogError::Key(PublicKeyError::Der(error)))?;
                ec.curve() == CurveId::P256 && spki.key.first() == Some(&4)
            }
            AnyPublicKey::RsaPss(..) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_) => false,
        };
        if !fit {
            return Err(CtLogError::Unfit);
        }
        Ok(CtLog {
            id: Sha256::digest(spki_der),
            key,
        })
    }

    /// The `LogID`: the SHA-256 of the key's DER (RFC 6962 §3.2). An SCT names its log
    /// by it, and lists of logs state it beside the key.
    pub fn log_id(&self) -> &[u8; 32] {
        &self.id
    }
}

/// The result of verifying one SCT.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SctVerification {
    /// The SCT verified against a trusted log.
    Valid,
    /// No trusted log matched the SCT's `LogID`.
    UnknownLog,
    /// A trusted log matched, and it is not a signature of that log as this crate
    /// takes them for version 1: ECDSA or RSA PKCS#1 v1.5, as its key is, with
    /// SHA-256.
    BadSignature,
    /// The SCT's `timestamp` is in the future relative to the supplied
    /// verification time (RFC 6962 §5.2). That has whole seconds and the timestamp
    /// milliseconds, so an SCT from within the running second is one too.
    FutureTimestamp,
    /// It is of a version that this crate does not know. That says nothing about the
    /// certificate or the other SCTs.
    UnsupportedVersion,
    /// The signed entry or its extensions cannot be encoded at their wire lengths.
    Malformed,
    /// An earlier SCT in the same list already verified for this `LogID`.
    /// The signature was not checked: a second SCT from a log that has
    /// already spoken cannot raise the distinct-log count, so verifying it
    /// would only let a certificate buy extra signature checks.
    DuplicateLog,
}

/// What was found out about a list of SCTs.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckedScts {
    /// The result for each SCT, in the order of the list.
    pub results: Vec<SctVerification>,
    /// The [`CtLog::log_id`] of every log with a [`Valid`](SctVerification::Valid) SCT,
    /// once each.
    ///
    /// The logs and not the SCTs are what a policy counts: nothing de-duplicates a
    /// list, so a CA colluding with (or an attacker who compromised) a single
    /// log could have two SCTs of that log in it and satisfy
    /// "≥ 2 logs" with one, which is exactly what such a policy is to
    /// prevent. For a certificate whose SCTs came in several ways, unite these.
    pub logs: Vec<[u8; 32]>,
}

/// Parses a TLS-serialized `SignedCertificateTimestampList` (RFC 6962 §3.3).
///
/// `body` is the inner bytes of the list (the value after any DER `OCTET
/// STRING` wrapper has been stripped - see [`sct_list_from_extension`] for the
/// embedded-cert case). The list is `opaque SerializedSCT<1..2^16-1>` repeated
/// under a single 2-byte total-length prefix. A list must have one to
/// [`MAX_SCTS`] entries, of whatever version. One of version 1 that cannot be read
/// is [`Error::Malformed`], and so is the list.
pub fn parse_sct_list(body: &[u8]) -> Result<Vec<ListedSct>, Error> {
    let mut r = Cursor(body);
    let mut entries = Cursor(r.vec_u16(SctField::List)?);
    // The declared list length must consume the whole body exactly.
    if !r.is_empty() {
        return Err(Error::Malformed(Fault::SctListTrailing));
    }
    let mut out = Vec::new();
    while !entries.is_empty() {
        if out.len() == MAX_SCTS {
            return Err(Error::LimitExceeded(ParseLimit::Scts));
        }
        let entry = entries.vec_u16(SctField::Entry)?;
        out.push(parse_listed_sct(entry)?);
    }
    if out.is_empty() {
        return Err(Error::Malformed(Fault::EmptySctList));
    }
    Ok(out)
}

/// What is left to read. Every read is told what it reads, for the error if there are not
/// enough bytes. An SCT has the encoding of TLS and is no part of a TLS message here.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn array<const N: usize>(&mut self, field: SctField) -> Result<[u8; N], Error> {
        let taken = self.0.split_first_chunk();
        let (taken, rest) = taken.ok_or(Error::Malformed(Fault::SctShort(field)))?;
        self.0 = rest;
        Ok(*taken)
    }

    /// Reads a `u16`-length-prefixed byte string.
    fn vec_u16(&mut self, field: SctField) -> Result<&'a [u8], Error> {
        let len = usize::from(u16::from_be_bytes(self.array(field)?));
        let taken = self.0.split_off(..len);
        taken.ok_or(Error::Malformed(Fault::SctShort(field)))
    }
}

/// Strips the DER `OCTET STRING` wrapper from an embedded-SCT extension value
/// and parses the inner `SignedCertificateTimestampList`. The
/// `SignedCertificateTimestampList` extension's `extnValue` is itself a DER
/// `OCTET STRING` whose content is the TLS-serialized list (RFC 6962 §3.3).
pub fn sct_list_from_extension(ext_value: &[u8]) -> Result<Vec<ListedSct>, Error> {
    let mut r = Reader::new(ext_value);
    let inner = r.read_octet_string()?;
    r.finish()?;
    parse_sct_list(inner)
}

/// Parses one `SerializedSCT` (RFC 6962 §3.2).
fn parse_listed_sct(entry: &[u8]) -> Result<ListedSct, Error> {
    let mut r = Cursor(entry);
    let [version] = r.array(SctField::Version)?;
    if version != 0 {
        return Ok(ListedSct::Unsupported { version });
    }
    let log_id = r.array(SctField::LogId)?;
    let timestamp = u64::from_be_bytes(r.array(SctField::Timestamp)?);
    let extensions = r.vec_u16(SctField::Extensions)?.to_vec();
    // digitally-signed: SignatureAndHashAlgorithm { hash, signature } then
    // opaque signature<0..2^16-1>.
    let [sig_hash] = r.array(SctField::HashAlgorithm)?;
    let [sig_alg] = r.array(SctField::SignatureAlgorithm)?;
    let signature = r.vec_u16(SctField::Signature)?.to_vec();
    // RFC 6962 §3.2: nothing follows the signature inside one SerializedSCT.
    if !r.is_empty() {
        return Err(Error::Malformed(Fault::SctTrailing));
    }
    Ok(ListedSct::V1(Sct {
        log_id,
        timestamp,
        extensions,
        sig_hash,
        sig_alg,
        signature,
    }))
}

impl Sct {
    /// Reconstructs the bytes a log signs for an **embedded** (precertificate)
    /// SCT (RFC 6962 §3.2), given the issuer's `SubjectPublicKeyInfo` DER and
    /// the precert's reconstructed `TBSCertificate` (poison + SCT-list
    /// extensions removed). Layout:
    ///
    /// ```text
    /// digitally-signed struct {
    ///   u8   version              = 0 (v1)
    ///   u8   signature_type       = 0 (certificate_timestamp)
    ///   u64  timestamp
    ///   u16  entry_type           = 1 (precert_entry)
    ///   opaque issuer_key_hash[32]                  // SHA-256(issuer SPKI)
    ///   opaque tbs_certificate<1..2^24-1>           // reconstructed TBS
    ///   opaque ct_extensions<0..2^16-1>             // echo of self.extensions
    /// }
    /// ```
    ///
    /// Returns [`Error::Malformed`] for an empty TBS or an out-of-range length.
    pub fn signed_data_for_precert(
        &self,
        issuer_spki_der: &[u8],
        tbs_der: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.signed_data(Some(issuer_spki_der), tbs_der)
    }

    /// Reconstructs the bytes a log signs for an **X.509-cert** SCT (the
    /// `x509_entry` case of RFC 6962 §3.2), delivered via the TLS extension or
    /// OCSP rather than embedded. `cert_der` is the full leaf certificate DER.
    ///
    /// ```text
    /// digitally-signed struct {
    ///   u8   version        = 0
    ///   u8   signature_type = 0
    ///   u64  timestamp
    ///   u16  entry_type     = 0 (x509_entry)
    ///   opaque certificate<1..2^24-1>     // full ASN.1Cert DER
    ///   opaque ct_extensions<0..2^16-1>
    /// }
    /// ```
    ///
    /// Returns [`Error::Malformed`] for an empty certificate or an out-of-range length.
    pub fn signed_data_for_x509(&self, cert_der: &[u8]) -> Result<Vec<u8>, Error> {
        self.signed_data(None, cert_der)
    }

    fn signed_data(&self, issuer_spki: Option<&[u8]>, entry: &[u8]) -> Result<Vec<u8>, Error> {
        let len = match u32::try_from(entry.len()) {
            Ok(len @ 1..=0xff_ffff) => len,
            _ if issuer_spki.is_some() => {
                return Err(Error::Malformed(Fault::SctPrecertificateLength));
            }
            _ => return Err(Error::Malformed(Fault::SctCertificateLength)),
        };
        let extensions_len = wire_len(self.extensions.len(), Fault::SctExtensionsLength)?;
        let mut out = Vec::with_capacity(49 + entry.len() + self.extensions.len());
        out.push(0); // version v1
        out.push(0); // signature_type = certificate_timestamp
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&u16::from(issuer_spki.is_some()).to_be_bytes());
        if let Some(spki) = issuer_spki {
            out.extend_from_slice(&Sha256::digest(spki));
        }
        out.extend_from_slice(&len.to_be_bytes()[1..]);
        out.extend_from_slice(entry);
        out.extend_from_slice(&extensions_len);
        out.extend_from_slice(&self.extensions);
        Ok(out)
    }

    /// Verifies this SCT's signature over `signed_data` against `log`'s public
    /// key, mapping the TLS `SignatureAndHashAlgorithm` to the corresponding
    /// X.509 signature-algorithm OID.
    ///
    /// Whether that goes with the key is for the registry to say. SHA-256 is the only
    /// `hash` that is taken. RFC 6962 §2.1.4 names it for RSA, and for ECDSA no other.
    fn verify_signature(&self, log: &CtLog, signed_data: &[u8]) -> bool {
        // TLS HashAlgorithm.sha256 = 4 (RFC 5246 §7.4.1.4.1).
        if self.sig_hash != 4 {
            return false;
        }
        // TLS SignatureAlgorithm: rsa = 1, ecdsa = 3.
        let sig_alg_oid = match self.sig_alg {
            1 => algorithm_oid::SHA256_WITH_RSA,
            3 => algorithm_oid::ECDSA_WITH_SHA256,
            _ => return false,
        };
        let sig_alg = super::SignatureAlgorithmIdentifier::from_oid(sig_alg_oid);
        crate::signature_registry::verify(&log.key, &sig_alg, signed_data, &self.signature).is_ok()
    }

    /// Whether a log of `logs` had signed this by `now`, for `entry`: a certificate, or
    /// with the key of its issuer the `TBSCertificate` of its precertificate.
    fn verify(
        &self,
        issuer_spki: Option<&[u8]>,
        entry: &[u8],
        logs: &[CtLog],
        now: &Time,
    ) -> SctVerification {
        // No timestamp is before 1970, so to such a clock all of them are to come.
        let past = |now: u64| u128::from(self.timestamp) <= u128::from(now) * 1000;
        if !now.to_unix_checked().is_some_and(past) {
            return SctVerification::FutureTimestamp;
        }
        let Some(log) = logs.iter().find(|log| log.id == self.log_id) else {
            return SctVerification::UnknownLog;
        };
        let Ok(signed) = self.signed_data(issuer_spki, entry) else {
            return SctVerification::Malformed;
        };
        if self.verify_signature(log, &signed) {
            SctVerification::Valid
        } else {
            SctVerification::BadSignature
        }
    }
}

impl Sct {
    /// Serializes this SCT to its `SerializedSCT` wire form (RFC 6962 §3.2):
    /// `version ‖ log_id ‖ timestamp ‖ ext-len ‖ ext ‖ hash ‖ sig ‖ sig-len ‖
    /// sig`. The inverse of the per-SCT parser; used to assemble a
    /// `SignedCertificateTimestampList` and in round-trip tests.
    ///
    /// Returns [`Error::Malformed`] if the serialized SCT exceeds 65535 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<[u8; 2], Error> {
        let start = out.len();
        let extensions_len = wire_len(self.extensions.len(), Fault::SctExtensionsLength)?;
        let signature_len = wire_len(self.signature.len(), Fault::SctSignatureLength)?;
        out.push(0); // version v1
        out.extend_from_slice(&self.log_id);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&extensions_len);
        out.extend_from_slice(&self.extensions);
        out.push(self.sig_hash);
        out.push(self.sig_alg);
        out.extend_from_slice(&signature_len);
        out.extend_from_slice(&self.signature);
        wire_len(out.len() - start, Fault::SctEntryLength)
    }
}

/// Serializes one to [`MAX_SCTS`] SCTs of version 1 into a
/// `SignedCertificateTimestampList` (RFC 6962 §3.3). None at all is
/// [`Error::Malformed`], as are framed entries that together exceed 65535 bytes. More
/// than are read is [`Error::LimitExceeded`].
pub fn serialize_sct_list(scts: &[Sct]) -> Result<Vec<u8>, Error> {
    if scts.is_empty() {
        return Err(Error::Malformed(Fault::EmptySctList));
    }
    if scts.len() > MAX_SCTS {
        return Err(Error::LimitExceeded(ParseLimit::Scts));
    }
    let mut out = alloc::vec![0, 0];
    for sct in scts {
        let start = out.len();
        out.extend_from_slice(&[0, 0]);
        let len = sct.encode(&mut out)?;
        out[start..start + 2].copy_from_slice(&len);
        let total = wire_len(out.len() - 2, Fault::SctListLength)?;
        out[..2].copy_from_slice(&total);
    }
    Ok(out)
}

fn wire_len(len: usize, too_long: Fault) -> Result<[u8; 2], Error> {
    Ok(u16::try_from(len)
        .map_err(|_| Error::Malformed(too_long))?
        .to_be_bytes())
}

/// Reconstructs a precertificate's `TBSCertificate` per RFC 6962 §3.2: the
/// leaf's TBS with both the CT poison extension (1.3.6.1.4.1.11129.2.4.3) and
/// the embedded-SCT-list extension (1.3.6.1.4.1.11129.2.4.2) removed.
///
/// This is what the log signed: when a CA submits a precertificate (carrying
/// the poison), the log signs the precert's TBS *minus the poison*. The final
/// certificate then carries the SCT list in place of the poison, so to verify
/// the embedded SCT we must reproduce the signed TBS by stripping BOTH
/// extensions from the issued cert's TBS and re-encoding.
///
/// Returns the re-encoded `TBSCertificate` DER. All that stays is copied as it is. A
/// certificate that the other readers refuse for its names, its validity or the structure of
/// its extensions is refused here as well.
pub fn reconstruct_precert_tbs(cert: &Certificate) -> Result<Vec<u8>, Error> {
    use straumr_crypto::der::{encode_context, encode_sequence};

    let (fields, extensions) = cert.split_at_extensions()?;
    let kept: Vec<u8> = extensions
        .iter()
        .filter(|extension| ![oid::CT_POISON, oid::SCT_LIST].contains(&extension.id))
        .flat_map(|extension| extension.der)
        .copied()
        .collect();
    let mut rebuilt = fields.to_vec();
    // A list of extensions is not empty (RFC 5280 §4.1.2.9), so without any there is no
    // field. A precertificate always has the poison, and need not have another.
    if !kept.is_empty() {
        rebuilt.extend_from_slice(&encode_context(3, &encode_sequence(&kept)));
    }
    Ok(encode_sequence(&rebuilt))
}

/// Verifies the **embedded** SCTs of `cert` (the leaf) against `logs` at the time
/// `now`, using `issuer` to compute the precert `issuer_key_hash`.
///
/// The relying party decides whether the [`logs`](CheckedScts::logs) that vouch for the
/// certificate meet its policy (e.g. ≥ 2 distinct logs).
///
/// Nothing is found if the certificate carries no embedded-SCT extension. One
/// whose list cannot be read is an error.
pub fn verify_embedded_scts(
    cert: &Certificate,
    issuer: &Certificate,
    logs: &[CtLog],
    now: &Time,
) -> Result<CheckedScts, Error> {
    let Some(ext_value) = cert.sct_list_extension()? else {
        return Ok(CheckedScts {
            results: Vec::new(),
            logs: Vec::new(),
        });
    };
    let scts = sct_list_from_extension(&ext_value)?;
    let issuer_spki = issuer.spki_der()?;
    let tbs = reconstruct_precert_tbs(cert)?;
    Ok(check_all(&scts, |sct| {
        sct.verify(Some(issuer_spki), &tbs, logs, now)
    }))
}

/// Verifies standalone SCTs (delivered via the TLS `signed_certificate_
/// timestamp` extension or an OCSP response, RFC 6962 §3.3) over the **full
/// leaf certificate** (the `x509_entry` form), against `logs` at the time `now`.
///
/// Unlike [`verify_embedded_scts`] this needs no precert reconstruction - the
/// signed entry is the leaf's complete DER. Each SCT of a trusted log can cost a
/// signature verification: [`parse_sct_list`] bounds how many there are.
pub fn verify_standalone_scts(
    scts: &[ListedSct],
    leaf_cert_der: &[u8],
    logs: &[CtLog],
    now: &Time,
) -> CheckedScts {
    check_all(scts, |sct| sct.verify(None, leaf_cert_der, logs, now))
}

fn check_all(scts: &[ListedSct], verify: impl Fn(&Sct) -> SctVerification) -> CheckedScts {
    let mut results = Vec::with_capacity(scts.len());
    let mut logs: Vec<[u8; 32]> = Vec::new();
    for sct in scts {
        results.push(match sct {
            ListedSct::Unsupported { .. } => SctVerification::UnsupportedVersion,
            ListedSct::V1(sct) if logs.contains(&sct.log_id) => SctVerification::DuplicateLog,
            ListedSct::V1(sct) => {
                let result = verify(sct);
                if result == SctVerification::Valid {
                    logs.push(sct.log_id);
                }
                result
            }
        });
    }
    CheckedScts { results, logs }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::rsa_test_key_a;
    use crate::x509::extension;
    use crate::x509::fault::{ExtensionsField, ExtensionsRule};
    use crate::x509::{
        CertSigner, Certificate, DistinguishedName, Extension, GeneralName, Validity,
    };
    use alloc::vec;
    use straumr_crypto::ec::BoxedEcdsaPrivateKey;

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
    }

    /// A test CT log: an ECDSA P-256 key we control plus the matching [`CtLog`]
    /// (SPKI + LogID).
    struct TestLog {
        sk: BoxedEcdsaPrivateKey,
        log: CtLog,
    }

    fn make_test_log(seed: &[u8]) -> TestLog {
        let mut rng = crate::test_util::drbg(b"ct-log", seed);
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let log = CtLog::from_spki_der(&spki).unwrap();
        TestLog { sk, log }
    }

    /// Signs `signed_data` with the log key, producing an SCT carrying a real
    /// ECDSA-P256-SHA256 signature naming this log.
    fn sign_sct(log: &TestLog, timestamp: u64, signed_data: &[u8]) -> Sct {
        let sig = log.sk.sign::<Sha256>(signed_data).unwrap();
        Sct {
            signature: sig.to_der(),
            ..unsigned(log, timestamp)
        }
    }

    fn unsigned(log: &TestLog, timestamp: u64) -> Sct {
        Sct {
            log_id: *log.log.log_id(),
            timestamp,
            extensions: Vec::new(),
            sig_hash: 4, // sha256
            sig_alg: 3,  // ecdsa
            signature: Vec::new(),
        }
    }

    /// When the logs of these tests sign, in seconds and in milliseconds.
    const SIGNED: u64 = 1_700_000_000;
    const SIGNED_MS: u64 = SIGNED * 1000;

    /// The entries that this crate knows.
    fn v1(entries: &[ListedSct]) -> Vec<&Sct> {
        let mut known = Vec::new();
        for entry in entries {
            match entry {
                ListedSct::V1(sct) => known.push(sct),
                ListedSct::Unsupported { version } => panic!("version {version}"),
            }
        }
        known
    }

    /// What becomes of a single SCT over the whole certificate.
    fn standalone(sct: &Sct, leaf: &[u8], logs: &[CtLog], now: &Time) -> SctVerification {
        let checked = verify_standalone_scts(&[ListedSct::V1(sct.clone())], leaf, logs, now);
        let valid = checked.results == [SctVerification::Valid];
        assert_eq!(checked.logs, if valid { vec![sct.log_id] } else { vec![] });
        checked.results[0].clone()
    }

    /// Issues an RSA-signed issuer (CA) + a leaf (no SCT extension), returning
    /// `(issuer, leaf)`.
    fn issue_issuer_and_leaf() -> (Certificate, Certificate) {
        let ca_key = rsa_test_key_a();
        let ca_b = BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap();
        let ca_name = DistinguishedName::common_name("CT Issuer");
        let leaf_name = DistinguishedName::common_name("ct.example");
        let issuer = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&ca_b),
            &ca_name,
            &leaf_name,
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
            ],
        )
        .unwrap();
        (issuer, leaf)
    }

    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    #[test]
    fn sct_list_round_trip() {
        let log = make_test_log(b"rt");
        let sct = sign_sct(&log, 1_700_000_000_000, b"data");
        let list = serialize_sct_list(core::slice::from_ref(&sct)).unwrap();
        let parsed = parse_sct_list(&list).unwrap();
        let parsed = v1(&parsed);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].log_id, sct.log_id);
        assert_eq!(parsed[0].timestamp, sct.timestamp);
        assert_eq!(parsed[0].signature, sct.signature);
        // And through the DER OCTET STRING extension wrapper.
        let ext = extension::sct_list(&list);
        let via_ext = sct_list_from_extension(&ext.value).unwrap();
        let via_ext = v1(&via_ext);
        assert_eq!(via_ext.len(), 1);
        assert_eq!(via_ext[0].timestamp, sct.timestamp);
    }

    #[test]
    fn sct_list_count_limit() {
        let log = make_test_log(b"many");
        let sct = sign_sct(&log, 1_700_000_000_000, b"data");
        let full = vec![sct.clone(); MAX_SCTS];
        let mut encoded = serialize_sct_list(&full).unwrap();
        assert_eq!(parse_sct_list(&encoded).unwrap().len(), MAX_SCTS);
        assert_eq!(
            serialize_sct_list(&vec![sct.clone(); MAX_SCTS + 1]),
            Err(Error::LimitExceeded(ParseLimit::Scts))
        );
        // Append a framed entry independently of the encoder's count limit.
        let extra = serialize_sct_list(&[sct]).unwrap();
        encoded.extend_from_slice(&extra[2..]);
        let len = u16::try_from(encoded.len() - 2).unwrap();
        encoded[..2].copy_from_slice(&len.to_be_bytes());
        let too_many = Error::LimitExceeded(ParseLimit::Scts);
        assert_eq!(parse_sct_list(&encoded).unwrap_err(), too_many);
        // One that is passed over takes its place too.
        let unknown = [[0, 1, 9]; MAX_SCTS + 1].concat();
        let of = |n: usize| list_of(&unknown[..3 * n]);
        assert_eq!(parse_sct_list(&of(MAX_SCTS)).unwrap().len(), MAX_SCTS);
        assert_eq!(parse_sct_list(&of(MAX_SCTS + 1)).unwrap_err(), too_many);
        assert_eq!(
            serialize_sct_list(&[]),
            Err(Error::Malformed(Fault::EmptySctList))
        );
        assert_eq!(
            parse_sct_list(&[0, 0]).unwrap_err(),
            Error::Malformed(Fault::EmptySctList)
        );
    }

    /// The framing of a list around `entries` with theirs.
    fn list_of(entries: &[u8]) -> Vec<u8> {
        [
            &wire_len(entries.len(), Fault::SctListLength).unwrap()[..],
            entries,
        ]
        .concat()
    }

    /// Each entry stands by itself, so a newer one takes nothing from those beside it
    /// (RFC 6962 section 3.3). One that is broken does.
    #[test]
    fn an_entry_of_an_unknown_version_is_passed_over() {
        let log = make_test_log(b"versions");
        let leaf = b"certificate";
        let signed = unsigned(&log, 1).signed_data_for_x509(leaf).unwrap();
        let known = serialize_sct_list(&[sign_sct(&log, 1, &signed)]).unwrap();
        let known = &known[2..];
        // Its version alone, or something behind it that only looks like version 1.
        let mut later = known.to_vec();
        later[2] = 1;
        let list = list_of(&[&[0, 1, 0xff][..], known, &later].concat());
        let parsed = parse_sct_list(&list).unwrap();
        assert!(matches!(
            parsed[..],
            [
                ListedSct::Unsupported { version: 0xff },
                ListedSct::V1(_),
                ListedSct::Unsupported { version: 1 },
            ]
        ));
        let now = Time::from_unix(1);
        let checked = verify_standalone_scts(&parsed, leaf, core::slice::from_ref(&log.log), &now);
        let unsupported = SctVerification::UnsupportedVersion;
        let results = [unsupported.clone(), SctVerification::Valid, unsupported];
        assert_eq!(checked.results, results);
        assert_eq!(checked.logs, [*log.log.log_id()]);

        let mut cut_off = known[..known.len() - 1].to_vec();
        cut_off[..2].copy_from_slice(&wire_len(known.len() - 3, Fault::SctEntryLength).unwrap());
        for (broken, field) in [
            (&[0, 0][..], SctField::Version),
            (&cut_off, SctField::Signature),
            (&[0, 2, 9], SctField::Entry),
        ] {
            let fault = Fault::SctShort(field);
            let list = list_of(&[known, broken].concat());
            assert_eq!(parse_sct_list(&list).unwrap_err(), Error::Malformed(fault));
        }
    }

    /// A list that ends too early says in which part, and one that goes on says after what.
    /// That there are too many entries is found before the next of them is looked at.
    #[test]
    fn a_list_that_is_cut_off_says_where() {
        let refused = |list: &[u8]| parse_sct_list(list).unwrap_err();
        let short = |field| Error::Malformed(Fault::SctShort(field));
        for list in [&[][..], &[0], &[0, 3, 0, 1]] {
            assert_eq!(refused(list), short(SctField::List), "{list:?}");
        }
        let after = Error::Malformed(Fault::SctListTrailing);
        assert_eq!(refused(&[0, 3, 0, 1, 9, 0]), after);

        let framed = |entry: &[u8]| {
            let length = wire_len(entry.len(), Fault::SctEntryLength).unwrap();
            [&length[..], entry].concat()
        };
        let parts = [
            (SctField::Version, vec![0]),
            (SctField::LogId, vec![7; 32]),
            (SctField::Timestamp, vec![0; 8]),
            (SctField::Extensions, vec![0, 1, 5]),
            (SctField::HashAlgorithm, vec![4]),
            (SctField::SignatureAlgorithm, vec![3]),
            (SctField::Signature, vec![0, 1, 9]),
        ];
        let mut entry = Vec::new();
        for (field, part) in parts {
            for octet in part {
                assert_eq!(refused(&list_of(&framed(&entry))), short(field));
                entry.push(octet);
            }
        }
        assert_eq!(parse_sct_list(&list_of(&framed(&entry))).unwrap().len(), 1);
        entry.push(0);
        let after = Error::Malformed(Fault::SctTrailing);
        assert_eq!(refused(&list_of(&framed(&entry))), after);

        let full = [[0, 1, 9]; MAX_SCTS].concat();
        for (broken, field) in [
            (&[0][..], SctField::Entry),
            (&[0, 2, 0], SctField::Entry),
            (&[0, 0], SctField::Version),
        ] {
            let last = list_of(&[&full[3..], broken].concat());
            assert_eq!(refused(&last), short(field));
            let one_more = list_of(&[&full[..], broken].concat());
            assert_eq!(refused(&one_more), Error::LimitExceeded(ParseLimit::Scts));
        }
    }

    /// What cannot be the key of a log is refused where the list of logs is loaded, and
    /// a certificate is not blamed for it later.
    #[test]
    fn a_log_has_a_key_that_can_be_used() {
        use straumr_crypto::der::{
            algorithm_identifier, encode_bit_string, encode_integer, encode_sequence,
        };
        use straumr_crypto::keys::PssRestriction;
        let p256 = make_test_log(b"key").sk.public_key();
        let plain = AnyPublicKey::Ecdsa(p256.clone()).to_spki_der();
        let log = CtLog::from_spki_der(&plain).unwrap();
        assert_eq!(log.log_id(), &Sha256::digest(&plain));
        let rsa = rsa_test_key_a().public_key().clone();
        CtLog::from_spki_der(&AnyPublicKey::Rsa(rsa.clone()).to_spki_der()).unwrap();

        let refused = |spki: &[u8]| CtLog::from_spki_der(spki).unwrap_err();
        // It would be the same log under a second id, and count twice.
        assert_eq!(refused(&p256.compressed_spki_der()), CtLogError::Unfit);
        let p384 = crate::test_util::p384_key(b"log").public_key();
        assert_eq!(
            refused(&AnyPublicKey::Ecdsa(p384).to_spki_der()),
            CtLogError::Unfit
        );
        let pss = AnyPublicKey::RsaPss(rsa, PssRestriction::Unrestricted);
        assert_eq!(refused(&pss.to_spki_der()), CtLogError::Unfit);

        let weak = encode_sequence(&[encode_integer(&[0xff; 128]), encode_integer(&[3])].concat());
        let rsa = algorithm_identifier(algorithm_oid::RSA_ENCRYPTION, true);
        let weak = encode_sequence(&[rsa, encode_bit_string(&weak)].concat());
        let read = AnyPublicKey::from_spki_der_with_rsa_policy(&weak, &RsaPolicy::LEGACY);
        assert!(matches!(read, Ok(AnyPublicKey::Rsa(_))));
        assert!(matches!(
            refused(&weak),
            CtLogError::Key(PublicKeyError::Rsa(_))
        ));
        assert!(matches!(
            refused(b""),
            CtLogError::Key(PublicKeyError::Der(_))
        ));
        let trailing = [&plain[..], &[0]].concat();
        assert!(matches!(refused(&trailing), CtLogError::Key(_)));
    }

    /// The time of the check has whole seconds. Whatever is after the beginning of
    /// that second may be to come.
    #[test]
    fn a_timestamp_is_compared_in_milliseconds() {
        let log = make_test_log(b"time");
        let leaf = b"certificate";
        let at = |timestamp, now: Time| {
            let signed = unsigned(&log, timestamp).signed_data_for_x509(leaf);
            let sct = sign_sct(&log, timestamp, &signed.unwrap());
            standalone(&sct, leaf, core::slice::from_ref(&log.log), &now)
        };
        let (valid, future) = (SctVerification::Valid, SctVerification::FutureTimestamp);
        let now = || Time::from_unix(SIGNED);
        assert_eq!(at(SIGNED_MS - 1, now()), valid);
        assert_eq!(at(SIGNED_MS, now()), valid);
        assert_eq!(at(SIGNED_MS + 1, now()), future);
        assert_eq!(at(SIGNED_MS + 999, now()), future);
        assert_eq!(at(SIGNED_MS + 999, Time::from_unix(SIGNED + 1)), valid);
        assert_eq!(at(0, Time::from_unix(0)), valid);
        assert_eq!(at(0, Time::utc(1969, 12, 31, 23, 59, 59)), future);
        assert_eq!(at(u64::MAX, now()), future);
        assert_eq!(at(u64::MAX, Time::from_unix(u64::MAX)), valid);
    }

    #[test]
    fn sct_wire_lengths_include_the_framing() {
        let log = make_test_log(b"framing");
        let mut sct = sign_sct(&log, 1, b"data");
        let max = usize::from(u16::MAX);
        let fixed = sct.to_bytes().unwrap().len();
        sct.extensions.resize(max - 2 - fixed, 42);
        let list = serialize_sct_list(core::slice::from_ref(&sct)).unwrap();
        assert_eq!(list.len(), max + 2);
        assert_eq!(&list[..4], &[0xff, 0xff, 0xff, 0xfd]);
        let parsed = parse_sct_list(&list).unwrap();
        assert_eq!(v1(&parsed)[0].extensions, sct.extensions);
        sct.extensions.push(42);
        assert_eq!(
            serialize_sct_list(core::slice::from_ref(&sct)),
            Err(Error::Malformed(Fault::SctListLength))
        );
        sct.extensions.push(42);
        assert_eq!(sct.to_bytes().unwrap().len(), max);
        sct.signature.push(42);
        assert_eq!(sct.to_bytes(), Err(Error::Malformed(Fault::SctEntryLength)));
        sct.signature.resize(max + 1, 42);
        assert_eq!(
            sct.to_bytes(),
            Err(Error::Malformed(Fault::SctSignatureLength))
        );
    }

    #[test]
    fn signed_entries_check_their_wire_lengths() {
        let log = make_test_log(b"lengths");
        let mut sct = sign_sct(&log, 1, b"data");
        assert_eq!(
            sct.signed_data_for_x509(&[]),
            Err(Error::Malformed(Fault::SctCertificateLength))
        );
        let entry = vec![0; 1 << 24];
        assert_eq!(
            sct.signed_data_for_precert(b"issuer", &entry),
            Err(Error::Malformed(Fault::SctPrecertificateLength))
        );
        let signed = sct.signed_data_for_x509(&entry[..0x01_0203]).unwrap();
        assert_eq!(&signed[12..15], &[1, 2, 3]);
        sct.extensions.resize(1 << 16, 0);
        assert_eq!(
            sct.signed_data_for_x509(b"cert"),
            Err(Error::Malformed(Fault::SctExtensionsLength))
        );
        assert_eq!(
            standalone(&sct, b"cert", &[log.log], &Time::from_unix(1)),
            SctVerification::Malformed
        );
    }

    /// An identifier that begins with that of the list is another one, and the log
    /// signed what has it.
    #[test]
    fn only_the_extensions_of_the_protocol_are_taken_out() {
        use straumr_crypto::der::Oid;
        let below = Oid::from_body(&[oid::SCT_LIST.body(), &[0x84], &[0x80; 17], &[1]].concat())
            .unwrap()
            .into();
        let mut kept: Vec<Extension> = [below]
            .into_iter()
            .chain(oid::of_any_size())
            .map(|oid| Extension {
                oid,
                critical: false,
                value: vec![5, 0],
            })
            .collect();
        let issue = |extensions: &[Extension]| {
            Certificate::self_signed_with_extensions(
                &CertSigner::Rsa(&rsa_test_key_a()),
                &DistinguishedName::common_name("x"),
                &validity(),
                1,
                extensions,
            )
            .unwrap()
        };
        let without = issue(&kept);
        kept.insert(2, extension::sct_list(&[0, 0]));
        kept.insert(0, extension::ct_poison());
        let rebuilt = reconstruct_precert_tbs(&issue(&kept)).unwrap();
        assert_eq!(rebuilt, without.tbs_der().unwrap());

        // Without another extension there is no list at all, and none to begin with is no
        // reason to refuse.
        let bare = issue(&[]);
        let (list, poison) = (extension::sct_list(&[0, 0]), extension::ct_poison());
        for only in [&[][..], &[list], &[poison]] {
            let rebuilt = reconstruct_precert_tbs(&issue(only)).unwrap();
            assert_eq!(rebuilt, bare.tbs_der().unwrap(), "{only:?}");
        }
    }

    /// Nobody vouches for bytes that another reader would refuse to go by.
    #[test]
    fn a_certificate_that_is_refused_elsewhere_is_not_rebuilt() {
        let twice = [extension::ct_poison(), extension::ct_poison()];
        let good = Certificate::self_signed_with_extensions(
            &CertSigner::Rsa(&rsa_test_key_a()),
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            &twice[..1],
        )
        .unwrap();
        assert!(reconstruct_precert_tbs(&good).is_ok());
        let mut fields = Reader::only_sequence(good.tbs_der().unwrap()).unwrap();
        let mut tbs = Vec::new();
        while fields.peek_tag() != Some(0xa3) {
            tbs.extend_from_slice(fields.read_element().unwrap());
        }
        tbs.extend(extension::encode_extensions_field(&twice));
        let mut outer = Reader::only_sequence(good.to_der()).unwrap();
        outer.read_element().unwrap();
        let tbs = straumr_crypto::der::encode_sequence(&tbs);
        let der = [&tbs[..], outer.remaining()].concat();
        let bad = Certificate::from_der(straumr_crypto::der::encode_sequence(&der)).unwrap();
        assert_eq!(
            reconstruct_precert_tbs(&bad),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Certificate,
                ExtensionsRule::Duplicate
            )))
        );
    }

    #[test]
    fn standalone_x509_sct_accepts_and_rejects() {
        let (_issuer, leaf) = issue_issuer_and_leaf();
        let leaf_der = leaf.to_der().to_vec();
        let log = make_test_log(b"x509");
        let ts = SIGNED_MS;
        let now = &Time::from_unix(SIGNED + 1);

        // Build a valid x509-entry SCT over the full leaf cert.
        let proto = unsigned(&log, ts);
        let signed = proto.signed_data_for_x509(&leaf_der).unwrap();
        let sct = sign_sct(&log, ts, &signed);

        // Accepts against the right log.
        assert_eq!(
            standalone(&sct, &leaf_der, core::slice::from_ref(&log.log), now),
            SctVerification::Valid
        );
        // Unknown log → UnknownLog.
        let other = make_test_log(b"other");
        assert_eq!(
            standalone(&sct, &leaf_der, core::slice::from_ref(&other.log), now),
            SctVerification::UnknownLog
        );
        // Tampered timestamp → signature no longer matches (BadSignature),
        // because the timestamp is part of the signed structure.
        let mut tampered = sct.clone();
        tampered.timestamp = ts + 5;
        assert_eq!(
            standalone(&tampered, &leaf_der, core::slice::from_ref(&log.log), now),
            SctVerification::BadSignature
        );
        // Tampered signature bytes → BadSignature.
        let mut badsig = sct.clone();
        let n = badsig.signature.len();
        badsig.signature[n - 1] ^= 0x01;
        assert_eq!(
            standalone(&badsig, &leaf_der, core::slice::from_ref(&log.log), now),
            SctVerification::BadSignature
        );
        // Future timestamp (now before the SCT) → FutureTimestamp.
        assert_eq!(
            standalone(
                &sct,
                &leaf_der,
                core::slice::from_ref(&log.log),
                &Time::from_unix(SIGNED - 1)
            ),
            SctVerification::FutureTimestamp
        );
    }

    /// `verify_embedded_scts` must report DISTINCT logs, not valid
    /// list elements. Nothing de-duplicates the SCT list, so a CA colluding
    /// with (or an attacker who compromised) one log could embed that log's
    /// SCT twice and satisfy a caller's documented "≥ 2 distinct logs"
    /// policy with a single log.
    #[test]
    fn duplicate_log_id_counts_once() {
        let (issuer, _leaf) = issue_issuer_and_leaf();
        let issuer_spki = issuer.spki_der().unwrap().to_vec();
        let ca_key = rsa_test_key_a();
        let ca_b = BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap();
        let ts = SIGNED_MS;
        let now = &Time::from_unix(SIGNED + 1);

        // Build the precert TBS the log will sign: the SCT-bearing leaf's TBS
        // with the SCT extension stripped, which equals the SCT-free leaf's.
        let base_exts = [
            extension::basic_constraints(false, None).unwrap(),
            extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
        ];
        let bare = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&ca_b),
            &DistinguishedName::common_name("CT Issuer"),
            &DistinguishedName::common_name("ct.example"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &base_exts,
        )
        .unwrap();
        let tbs = reconstruct_precert_tbs(&bare).unwrap();

        let log_a = make_test_log(b"dup-a");
        let log_b = make_test_log(b"dup-b");
        let sign_for = |log: &TestLog, timestamp: u64| {
            let signed = unsigned(log, timestamp)
                .signed_data_for_precert(&issuer_spki, &tbs)
                .unwrap();
            sign_sct(log, timestamp, &signed)
        };

        let embed = |scts: &[Sct]| {
            let list = serialize_sct_list(scts).unwrap();
            let mut exts = vec![
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
            ];
            exts.push(extension::sct_list(&list));
            Certificate::issue_with_extensions(
                &CertSigner::Rsa(&ca_b),
                &DistinguishedName::common_name("CT Issuer"),
                &DistinguishedName::common_name("ct.example"),
                &AnyPublicKey::Rsa(ca_b.public_key().clone()),
                &validity(),
                2,
                &exts,
            )
            .unwrap()
        };

        // Two SCTs from ONE log (distinct timestamps, so they are not even
        // byte-identical - de-duplication must key on `log_id`).
        let dup = embed(&[sign_for(&log_a, ts), sign_for(&log_a, ts + 1)]);
        let logs = vec![log_a.log.clone(), log_b.log.clone()];
        let checked = verify_embedded_scts(&dup, &issuer, &logs, now).unwrap();
        let (a, b) = (*log_a.log.log_id(), *log_b.log.log_id());
        // The first verifies; the second speaks for a log already counted
        // and is not verified again (it would verify, but cannot add a log).
        assert_eq!(
            checked.results,
            [SctVerification::Valid, SctVerification::DuplicateLog]
        );
        assert_eq!(checked.logs, [a]);
        // A bad-signature duplicate of a counted log is likewise skipped,
        // while a bad signature from a log not yet counted is reported.
        let mut bad_a = sign_for(&log_a, ts + 1);
        bad_a.signature[0] ^= 0x80;
        let mut bad_b = sign_for(&log_b, ts);
        bad_b.signature[0] ^= 0x80;
        let mixed = embed(&[sign_for(&log_a, ts), bad_a.clone(), bad_b]);
        let checked = verify_embedded_scts(&mixed, &issuer, &logs, now).unwrap();
        assert_eq!(
            checked.results,
            [
                SctVerification::Valid,
                SctVerification::DuplicateLog,
                SctVerification::BadSignature
            ]
        );
        assert_eq!(checked.logs, [a]);
        // A log is not given up over a first SCT that is wrong.
        let later = embed(&[bad_a, sign_for(&log_a, ts)]);
        let checked = verify_embedded_scts(&later, &issuer, &logs, now).unwrap();
        assert_eq!(
            checked.results,
            [SctVerification::BadSignature, SctVerification::Valid]
        );
        assert_eq!(checked.logs, [a]);

        // Two genuinely different logs do reach 2.
        let two = embed(&[sign_for(&log_a, ts), sign_for(&log_b, ts)]);
        let embedded = verify_embedded_scts(&two, &issuer, &logs, now).unwrap();
        assert_eq!(
            embedded.results,
            [SctVerification::Valid, SctVerification::Valid]
        );
        assert_eq!(embedded.logs, [a, b]);

        // With one beside the certificate it is a union, by the names of the logs.
        let whole = unsigned(&log_a, ts).signed_data_for_x509(two.to_der());
        let beside = [ListedSct::V1(sign_sct(&log_a, ts, &whole.unwrap()))];
        let beside = verify_standalone_scts(&beside, two.to_der(), &logs, now);
        assert_eq!(beside.logs, [a]);
        let union: alloc::collections::BTreeSet<_> =
            embedded.logs.iter().chain(&beside.logs).collect();
        assert_eq!(union.len(), 2);
    }

    #[test]
    fn embedded_precert_sct_accepts_and_rejects() {
        let (issuer, leaf) = issue_issuer_and_leaf();
        let nothing = verify_embedded_scts(&leaf, &issuer, &[], &Time::from_unix(0)).unwrap();
        assert!(nothing.results.is_empty() && nothing.logs.is_empty());
        let issuer_spki = issuer.spki_der().unwrap().to_vec();
        // The reconstructed precert TBS is the leaf's TBS with poison + SCT
        // removed. The leaf has neither yet, so reconstruction returns its TBS.
        let tbs = reconstruct_precert_tbs(&leaf).unwrap();

        let log = make_test_log(b"embed");
        let ts = SIGNED_MS;
        let now = &Time::from_unix(SIGNED + 1);

        // Sign over the precert entry.
        let proto = unsigned(&log, ts);
        let signed = proto.signed_data_for_precert(&issuer_spki, &tbs).unwrap();
        let sct = sign_sct(&log, ts, &signed);

        // Re-issue the leaf WITH the embedded SCT extension. Reconstruction of
        // THIS cert removes the SCT extension, recovering the same `tbs`.
        let list = serialize_sct_list(core::slice::from_ref(&sct)).unwrap();
        let ca_key = rsa_test_key_a();
        let ca_b = BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap();
        let leaf_with_sct = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&ca_b),
            &DistinguishedName::common_name("CT Issuer"),
            &DistinguishedName::common_name("ct.example"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
                extension::sct_list(&list),
            ],
        )
        .unwrap();

        // Sanity: reconstruction of the SCT-bearing cert equals the signed TBS.
        assert_eq!(reconstruct_precert_tbs(&leaf_with_sct).unwrap(), tbs);

        // Verify the embedded SCT.
        let check = |issuer: &Certificate, log: &TestLog, now: &Time| {
            let logs = core::slice::from_ref(&log.log);
            verify_embedded_scts(&leaf_with_sct, issuer, logs, now).unwrap()
        };
        let checked = check(&issuer, &log, now);
        assert_eq!(checked.results, [SctVerification::Valid]);
        assert_eq!(checked.logs, [*log.log.log_id()]);

        // Wrong issuer (different SPKI) → issuer_key_hash differs → BadSignature.
        let wrong_issuer = {
            let k = crate::test_util::rsa_test_key_b();
            Certificate::self_signed(
                &k,
                &DistinguishedName::common_name("Wrong"),
                &validity(),
                9,
                true,
            )
            .unwrap()
        };
        for (checked, expected) in [
            (
                check(&wrong_issuer, &log, now),
                SctVerification::BadSignature,
            ),
            (
                check(&issuer, &make_test_log(b"nope"), now),
                SctVerification::UnknownLog,
            ),
            (
                check(&issuer, &log, &Time::from_unix(SIGNED - 1)),
                SctVerification::FutureTimestamp,
            ),
        ] {
            assert_eq!(checked.results, [expected]);
            assert!(checked.logs.is_empty());
        }
    }

    #[test]
    fn precert_reconstruction_strips_poison_and_sct() {
        // A cert carrying poison + SCT-list, plus BC/SAN. Reconstruction must
        // drop exactly poison + SCT and keep BC + SAN, and the result must
        // re-parse as a valid TBS prefix.
        let ca_key = rsa_test_key_a();
        let ca_b = BoxedRsaPrivateKey::from_pkcs1_der(&ca_key.to_pkcs1_der()).unwrap();
        let with_both = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&ca_b),
            &DistinguishedName::common_name("CA"),
            &DistinguishedName::common_name("leaf"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::ct_poison(),
                extension::subject_alt_name(&[GeneralName::Dns("leaf".into())]).unwrap(),
                extension::sct_list(&[0x00, 0x00]),
            ],
        )
        .unwrap();
        // Same cert WITHOUT poison/SCT - its TBS is the reconstruction target.
        let without = Certificate::issue_with_extensions(
            &CertSigner::Rsa(&ca_b),
            &DistinguishedName::common_name("CA"),
            &DistinguishedName::common_name("leaf"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(false, None).unwrap(),
                extension::subject_alt_name(&[GeneralName::Dns("leaf".into())]).unwrap(),
            ],
        )
        .unwrap();
        let rebuilt = reconstruct_precert_tbs(&with_both).unwrap();
        assert_eq!(rebuilt, without.tbs_der().unwrap());
    }
}
