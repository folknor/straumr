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
//!     extension, or in an OCSP response. [`crate::x509::OcspSingleResponse::sct_list`]
//!     handles the OCSP extension wrapper and parses the list.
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

use super::fault::SctField;
use super::{Certificate, Error, Fault, ParseLimit, Time, oid};
use straumr_crypto::der::Reader;
use straumr_crypto::ec::CurveId;
#[cfg(test)]
use straumr_crypto::hash::{Digest, Sha256};
use straumr_crypto::keys::{AnyPublicKey, PublicKeyError};
use straumr_crypto::rsa::RsaPolicy;

/// Upper bound on the number of SCTs accepted in one
/// `SignedCertificateTimestampList`. Every entry naming a trusted log
/// costs a signature verification, so the count is a work factor the
/// certificate controls; real certificates carry two to five SCTs.
/// A longer list is [`Error::LimitExceeded`].
pub const MAX_SCTS: usize = super::limits::SCTS;

/// The keys of a log: RFC 6962 §2.1.4 asks for at least 2048 bits. The ceiling is
/// that of the parsers. What a peer of a connection may have for a key is decided
/// elsewhere and does not govern logs.
const LOG_KEYS: RsaPolicy = RsaPolicy {
    min_bits: 2048,
    ..RsaPolicy::DEFAULT
};

/// An entry of a `SignedCertificateTimestampList`. RFC 6962 §3.3 wraps each one by
/// itself, so that a client can pass over those that are newer than it is.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListedSct {
    /// One of version 1.
    V1(Sct),
    /// One of a version that this crate does not know. What else is in it cannot be
    /// told.
    Unsupported {
        /// The version on the wire.
        version: core::num::NonZeroU8,
        payload: Vec<u8>,
    },
}

impl core::fmt::Debug for ListedSct {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::V1(sct) => f.debug_tuple("V1").field(sct).finish(),
            Self::Unsupported { version, payload } => f
                .debug_struct("Unsupported")
                .field("version", version)
                .field("payload_bytes", &payload.len())
                .finish(),
        }
    }
}

/// SHA-256 of a CT log's encoded public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogId([u8; 32]);
impl LogId {
    /// The identifier included in the SCT.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Milliseconds since the Unix epoch, as signed by a CT log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CtTimestamp(pub u64);

#[derive(Clone, Copy)]
enum Entry<'a> {
    Certificate(&'a [u8]),
    Precertificate {
        issuer_spki: super::SpkiRef<'a>,
        tbs: &'a PrecertTbs,
    },
}

/// One parsed Signed Certificate Timestamp of version 1 (RFC 6962 §3.2). The
/// `digitally-signed` blob is kept in its TLS-serialized parts so verification
/// can reconstruct the exact bytes the log signed.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sct {
    /// `LogID`: the SHA-256 of the issuing log's `SubjectPublicKeyInfo`.
    pub log_id: LogId,
    /// `timestamp`: milliseconds since the Unix epoch (RFC 6962 §3.2).
    pub timestamp: CtTimestamp,
    /// `CtExtensions`: opaque, echoed verbatim into the signed structure.
    pub extensions: Vec<u8>,
    /// The TLS signature and hash pair.
    pub scheme: [u8; 2],
    /// The raw signature bytes (for ECDSA, a DER `Ecdsa-Sig-Value`; for RSA,
    /// the PKCS#1 v1.5 signature octets).
    pub signature: Vec<u8>,
}

impl core::fmt::Debug for Sct {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sct")
            .field("scheme", &self.scheme)
            .field("extension_bytes", &self.extensions.len())
            .field("signature_bytes", &self.signature.len())
            .finish()
    }
}

/// A trusted Certificate-Transparency log, as supplied by the relying party.
#[derive(Clone, Debug)]
pub struct CtLog {
    id: LogId,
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

impl core::error::Error for CtLogError
where
    Self: Send + Sync + 'static,
{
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
            AnyPublicKey::Ecdsa(ec) => ec.curve() == CurveId::P256 && key.to_spki_der() == spki_der,
            AnyPublicKey::RsaPss(..) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_) => false,
        };
        if !fit {
            return Err(CtLogError::Unfit);
        }
        Ok(CtLog {
            id: LogId(straumr_crypto::hash::sha256(spki_der)),
            key,
        })
    }

    /// The `LogID`: the SHA-256 of the key's DER (RFC 6962 §3.2). An SCT names its log
    /// by it, and lists of logs state it beside the key.
    pub fn log_id(&self) -> &LogId {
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
    BadSignature(Error),
    /// The SCT requested a hash other than SHA-256.
    UnsupportedHash(u8),
    /// The signature scheme is unknown for SHA-256.
    UnsupportedSignature(u8),
    /// The SCT's `timestamp` is in the future relative to the supplied
    /// verification time (RFC 6962 §5.2). That has whole seconds and the timestamp
    /// milliseconds, so an SCT from within the running second is one too.
    FutureTimestamp,
    /// It is of a version that this crate does not know. That says nothing about the
    /// certificate or the other SCTs.
    UnsupportedVersion,
    /// The signed entry or its extensions cannot be encoded at their wire lengths.
    Malformed(Error),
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
    results: Vec<SctVerification>,
    /// The [`CtLog::log_id`] of every log with a [`Valid`](SctVerification::Valid) SCT,
    /// once each.
    ///
    /// The logs and not the SCTs are what a policy counts: nothing de-duplicates a
    /// list, so a CA colluding with (or an attacker who compromised) a single
    /// log could have two SCTs of that log in it and satisfy
    /// "≥ 2 logs" with one, which is exactly what such a policy is to
    /// prevent. For a certificate whose SCTs came in several ways, unite these.
    logs: Vec<LogId>,
}

impl CheckedScts {
    /// One verdict for each input entry, in order.
    pub fn results(&self) -> &[SctVerification] {
        &self.results
    }

    /// Distinct successful log IDs. Take their union across sources.
    pub fn logs(&self) -> &[LogId] {
        &self.logs
    }
}

/// A nonempty list of at most [MAX_SCTS] entries, including unknown versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SctList(Vec<ListedSct>);

impl TryFrom<Vec<ListedSct>> for SctList {
    type Error = Error;

    fn try_from(entries: Vec<ListedSct>) -> Result<Self, Error> {
        ParseLimit::Scts.check(entries.len())?;
        if entries.is_empty() {
            return Err(Error::Malformed(Fault::EmptySctList));
        }
        Ok(Self(entries))
    }
}

impl core::ops::Deref for SctList {
    type Target = [ListedSct];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> IntoIterator for &'a SctList {
    type Item = &'a ListedSct;
    type IntoIter = core::slice::Iter<'a, ListedSct>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Parses a TLS-serialized `SignedCertificateTimestampList` (RFC 6962 §3.3).
///
/// `body` is the inner bytes of the list (the value after any DER `OCTET
/// STRING` wrapper has been stripped - see [`sct_list_from_extension`] for the
/// embedded-cert case). The list is `opaque SerializedSCT<1..2^16-1>` repeated
/// under a single 2-byte total-length prefix. A list must have one to
/// [`MAX_SCTS`] entries, of whatever version. One of version 1 that cannot be read
/// is [`Error::Malformed`], and so is the list.
pub fn parse_sct_list(body: &[u8]) -> Result<SctList, Error> {
    let mut r = Cursor(body);
    let mut entries = Cursor(r.vec_u16(SctField::List)?);
    // The declared list length must consume the whole body exactly.
    if !r.is_empty() {
        return Err(Error::Malformed(Fault::SctListTrailing));
    }
    let mut out = Vec::new();
    while !entries.is_empty() {
        ParseLimit::Scts.check(out.len() + 1)?;
        let entry = entries.vec_u16(SctField::Entry)?;
        out.push(parse_listed_sct(entry)?);
    }
    SctList::try_from(out)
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

/// Strips the DER `OCTET STRING` wrapper from a certificate or OCSP SCT extension
/// and parses the inner `SignedCertificateTimestampList`. The
/// `SignedCertificateTimestampList` extension's `extnValue` is itself a DER
/// `OCTET STRING` whose content is the TLS-serialized list (RFC 6962 §3.3).
pub fn sct_list_from_extension(ext_value: &[u8]) -> Result<SctList, Error> {
    let mut r = Reader::new(ext_value);
    let inner = r.read_octet_string()?;
    r.finish()?;
    parse_sct_list(inner)
}

/// Parses one `SerializedSCT` (RFC 6962 §3.2).
fn parse_listed_sct(entry: &[u8]) -> Result<ListedSct, Error> {
    let mut r = Cursor(entry);
    let [version] = r.array(SctField::Version)?;
    if let Some(version) = core::num::NonZeroU8::new(version) {
        return Ok(ListedSct::Unsupported {
            version,
            payload: r.0.to_vec(),
        });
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
        log_id: LogId(log_id),
        timestamp: CtTimestamp(timestamp),
        extensions,
        scheme: [sig_hash, sig_alg],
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
        issuer_spki_der: super::SpkiRef<'_>,
        tbs_der: &PrecertTbs,
    ) -> Result<Vec<u8>, Error> {
        self.signed_data(Entry::Precertificate {
            issuer_spki: issuer_spki_der,
            tbs: tbs_der,
        })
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
        self.signed_data(Entry::Certificate(cert_der))
    }

    fn signed_data(&self, entry: Entry<'_>) -> Result<Vec<u8>, Error> {
        let (issuer_spki, entry) = match entry {
            Entry::Certificate(der) => (None, der),
            Entry::Precertificate { issuer_spki, tbs } => (Some(issuer_spki), tbs.as_bytes()),
        };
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
        out.extend_from_slice(&self.timestamp.0.to_be_bytes());
        out.extend_from_slice(&u16::from(issuer_spki.is_some()).to_be_bytes());
        if let Some(spki) = issuer_spki {
            out.extend_from_slice(spki.fingerprint().as_bytes());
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
    fn verify_signature(&self, log: &CtLog, signed_data: &[u8]) -> Result<(), SctVerification> {
        use crate::signature_registry::{SignatureScheme, Use, find_by_tls_scheme};
        let [hash, signature] = self.scheme;
        if hash != 4 {
            return Err(SctVerification::UnsupportedHash(hash));
        }
        let scheme = match signature {
            1 | 3 => SignatureScheme::from_codepoint(u16::from_be_bytes(self.scheme)),
            _ => None,
        };
        let id = scheme
            .and_then(|s| {
                find_by_tls_scheme(crate::tls::ProtocolVersion::TLSv1_2, Use::Handshake, s)
            })
            .ok_or(SctVerification::UnsupportedSignature(signature))?;
        id.with_key(&log.key)
            .ok_or(SctVerification::BadSignature(Error::KeyMismatch))?
            .verify(
                signed_data,
                straumr_crypto::signature::Signature(&self.signature),
            )
            .map_err(|e| SctVerification::BadSignature(e.into()))
    }

    /// Whether a log of `logs` had signed this by `now`, for `entry`: a certificate, or
    /// with the key of its issuer the `TBSCertificate` of its precertificate.
    fn verify(&self, entry: Entry<'_>, logs: &[CtLog], now: &Time) -> SctVerification {
        // No timestamp is before 1970, so to such a clock all of them are to come.
        let past = |now: u64| u128::from(self.timestamp.0) <= u128::from(now) * 1000;
        if !now.to_unix_checked().is_some_and(past) {
            return SctVerification::FutureTimestamp;
        }
        let Some(log) = logs.iter().find(|log| log.id == self.log_id) else {
            return SctVerification::UnknownLog;
        };
        match self.signed_data(entry) {
            Err(error) => SctVerification::Malformed(error),
            Ok(signed) => match self.verify_signature(log, &signed) {
                Ok(()) => SctVerification::Valid,
                Err(reason) => reason,
            },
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
        out.extend_from_slice(&self.log_id.0);
        out.extend_from_slice(&self.timestamp.0.to_be_bytes());
        out.extend_from_slice(&extensions_len);
        out.extend_from_slice(&self.extensions);
        out.extend_from_slice(&self.scheme);
        out.extend_from_slice(&signature_len);
        out.extend_from_slice(&self.signature);
        wire_len(out.len() - start, Fault::SctEntryLength)
    }
}

/// Serializes a checked list, preserving entries of unknown versions.
pub fn serialize_sct_list(scts: &SctList) -> Result<Vec<u8>, Error> {
    let mut out = alloc::vec![0, 0];
    for sct in scts {
        let start = out.len();
        out.extend_from_slice(&[0, 0]);
        let len = match sct {
            ListedSct::V1(sct) => sct.encode(&mut out)?,
            ListedSct::Unsupported { version, payload } => {
                let len = wire_len(1 + payload.len(), Fault::SctListLength)?;
                out.push(version.get());
                out.extend_from_slice(payload);
                len
            }
        };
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
pub fn reconstruct_precert_tbs(cert: &Certificate) -> Result<PrecertTbs, Error> {
    let (fields, extensions) = cert.split_at_extensions();
    Ok(rebuild(fields, extensions.iter()))
}
pub(super) fn rebuild<'a>(
    fields: &[u8],
    extensions: impl Iterator<Item = super::extension::ExtensionRef<'a>>,
) -> PrecertTbs {
    use straumr_crypto::der::{encode_context, encode_sequence};
    let kept: Vec<u8> = extensions
        .filter(|extension| ![oid::CT_POISON, oid::SCT_LIST].contains(&extension.id))
        .flat_map(|extension| extension.der)
        .copied()
        .collect();
    let mut rebuilt = fields.to_vec();
    // A list of extensions is not empty (RFC 5280 §4.1.2.9), so without any there is no
    // field. A precertificate always has the poison, and need not have another.
    if !kept.is_empty() {
        rebuilt.extend_from_slice(&encode_context::<3>(&encode_sequence(&kept)));
    }
    PrecertTbs(encode_sequence(&rebuilt))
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
    let Some(scts) = cert.embedded_scts() else {
        return Ok(CheckedScts {
            results: Vec::new(),
            logs: Vec::new(),
        });
    };

    let issuer_spki = issuer.spki_der();
    let tbs = reconstruct_precert_tbs(cert)?;
    Ok(check_all(&scts, |sct| {
        sct.verify(
            Entry::Precertificate {
                issuer_spki,
                tbs: &tbs,
            },
            logs,
            now,
        )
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
    scts: &SctList,
    leaf_cert_der: &[u8],
    logs: &[CtLog],
    now: &Time,
) -> CheckedScts {
    check_all(scts, |sct| {
        sct.verify(Entry::Certificate(leaf_cert_der), logs, now)
    })
}

fn check_all(scts: &SctList, verify: impl Fn(&Sct) -> SctVerification) -> CheckedScts {
    let mut results = Vec::with_capacity(scts.len());
    let mut logs: Vec<LogId> = Vec::new();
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
mod tests;

#[test]
fn debug_omits_payloads() {
    let item = ListedSct::V1(Sct {
        log_id: LogId([219; 32]),
        timestamp: CtTimestamp(42),
        extensions: alloc::vec![219;4096],
        signature: alloc::vec![219;4096],
        scheme: [4, 3],
    });
    let text = alloc::format!("{item:?} {item:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}

/// Reconstructed TBSCertificate as signed by a transparency log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrecertTbs(Vec<u8>);
impl PrecertTbs {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
