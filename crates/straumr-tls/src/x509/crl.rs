//! X.509 v2 Certificate Revocation Lists (RFC 5280 §5).
//!
//! A CRL is a signed list of revoked certificate serials, scoped to one
//! issuer. The signer is the same authority that issued the certificates
//! being revoked. The `tls::pki` chain validator consults a
//! [`crate::tls::pki::CrlStore`] of these objects to short-circuit any
//! signed-by-the-anchor certificate that appears in a covering CRL.
//!
//! The wire format (RFC 5280 §5.1):
//!
//! ```text
//! CertificateList  ::=  SEQUENCE {
//!     tbsCertList          TBSCertList,
//!     signatureAlgorithm   AlgorithmIdentifier,
//!     signatureValue       BIT STRING
//! }
//!
//! TBSCertList  ::=  SEQUENCE {
//!     version              Version OPTIONAL,         -- v2 = 1 here
//!     signature            AlgorithmIdentifier,      -- inner; MUST equal outer
//!     issuer               Name,
//!     thisUpdate           Time,
//!     nextUpdate           Time OPTIONAL,
//!     revokedCertificates  SEQUENCE OF SEQUENCE {
//!         userCertificate     CertificateSerialNumber,  -- INTEGER
//!         revocationDate      Time,
//!         crlEntryExtensions  Extensions OPTIONAL
//!     } OPTIONAL,
//!     crlExtensions        [0] EXPLICIT Extensions OPTIONAL
//! }
//! ```
//!
//! See [`CertificateRevocationList`] and [`CrlBuilder`] for the read/write APIs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;

use super::SerialNumber;

use super::time::read_time;
use super::{
    CertSigner, Error, Name, ParseLimit, SignatureAlgId, SignatureParams, Time, ToName,
    UnsupportedExtension, oid,
};
use straumr_crypto::der::{
    Oid, OidBuf, Reader, encode_bit_string, encode_context, encode_integer, encode_sequence,
    pem_decode, pem_encode, tag,
};
use straumr_crypto::keys::AnyPublicKey;

const PEM_LABEL: &str = "X509 CRL";

/// Upper bound on the number of top-level `crlExtensions` entries accepted.
///
/// Duplicate detection in [`CertificateRevocationList::validate_extensions`]
/// is a linear scan over the OIDs seen so far, so an extension block is
/// quadratic in its entry count - and it is parsed BEFORE any signature is
/// checked, from bytes a TLS peer can staple wholesale. A 128 KiB blob of
/// distinct 8-byte OIDs would otherwise cost on the order of 10^8 slice
/// comparisons. Real CRLs carry two to four top-level extensions
/// (`cRLNumber`, `authorityKeyIdentifier`, occasionally an IDP), so 32 is far
/// above anything conformant.
const MAX_CRL_EXTENSIONS: usize = super::limits::VERIFY_LIMITS.crl_extensions;

byte_enum! {
    /// Reasons a certificate may be revoked (RFC 5280 §5.3.1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CrlReason {
        /// `unspecified` (0). No `crlEntryExtensions` will be emitted when this
        /// is the only reason on an entry.
        Unspecified = 0,
        /// `keyCompromise` (1).
        KeyCompromise = 1,
        /// `cACompromise` (2).
        CACompromise = 2,
        /// `affiliationChanged` (3).
        AffiliationChanged = 3,
        /// `superseded` (4).
        Superseded = 4,
        /// `cessationOfOperation` (5).
        CessationOfOperation = 5,
        /// `certificateHold` (6).
        CertificateHold = 6,
        /// `removeFromCRL` (8). Only allowed in delta CRLs. Both [`CrlBuilder`]
        /// and [`CertificateRevocationList`] handle complete CRLs and refuse it.
        RemoveFromCRL = 8,
        /// `privilegeWithdrawn` (9).
        PrivilegeWithdrawn = 9,
        /// `aACompromise` (10).
        AaCompromise = 10,
    }

    /// Parses a single-byte ENUMERATED value into a `CrlReason`. Returns
    /// `Err(Error::Malformed)` for values outside the set defined in
    /// RFC 5280 §5.3.1 (value 7 is reserved; values ≥ 11 are unassigned).
    /// Callers that want a permissive mapping can `.unwrap_or(Unspecified)`
    /// explicitly.
    pub fn from_u8
}

impl CrlReason {
    /// RFC 5280 §5.3.1 reserves removeFromCRL for a change to a base CRL.
    fn in_complete_crl(self) -> Result<Self, Error> {
        match self {
            Self::RemoveFromCRL => Err(Error::Malformed),
            reason => Ok(reason),
        }
    }
}

/// Why a CRL was refused when it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlError {
    /// It is malformed, has more than this crate reads, or could not be signed.
    Invalid(Error),
    /// The list has an extension this crate cannot act on: any critical one
    /// it does not know, a `deltaCRLIndicator`, or an
    /// `issuingDistributionPoint`, critical or not.
    UnsupportedExtension(UnsupportedExtension),
    /// One of its entries has such an extension: a critical one this crate
    /// does not know, or a `certificateIssuer`, critical or not.
    UnsupportedEntryExtension(UnsupportedExtension),
}

impl From<Error> for CrlError {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<straumr_crypto::der::Error> for CrlError {
    fn from(error: straumr_crypto::der::Error) -> Self {
        Self::Invalid(error.into())
    }
}

impl core::fmt::Display for CrlError {
    /// The identifier is the CRL's own choice, so it is left out here.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid(_) => f.write_str("the CRL cannot be read or made"),
            Self::UnsupportedExtension(_) => f.write_str("unsupported CRL extension"),
            Self::UnsupportedEntryExtension(_) => f.write_str("unsupported CRL entry extension"),
        }
    }
}

impl core::error::Error for CrlError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::UnsupportedExtension(_) | Self::UnsupportedEntryExtension(_) => None,
        }
    }
}

/// One row in the CRL's `revokedCertificates` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertificate {
    /// Serial number of the revoked certificate.
    pub serial: SerialNumber,
    /// Time at which the certificate was revoked.
    pub revocation_date: Time,
    /// Optional reason code from the `cRLReason` entry extension.
    pub reason: Option<CrlReason>,
}

/// A signed, DER-encoded X.509 v2 CRL. Its entry list is parsed and checked
/// once, when the value is made: a CRL whose entries cannot be read, or that
/// lists a serial twice, never exists. Cloning shares the DER.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateRevocationList(Arc<Listed>);

impl core::fmt::Debug for CertificateRevocationList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificateRevocationList")
            .field("der_len", &self.0.der.len())
            .field("entries", &self.0.serials.len())
            .finish()
    }
}

#[derive(PartialEq, Eq)]
struct Listed {
    this_update: Time,
    next_update: Option<Time>,
    /// The parameters of the signature's algorithm. Its identifier is read again from `der`.
    algorithm: Result<SignatureParams, Error>,
    number: Result<Option<Vec<u8>>, Error>,
    der: Vec<u8>,
    /// Where each listed serial's magnitude lies in `der`, sorted by the
    /// magnitude's bytes, so a lookup is a binary search.
    serials: Vec<Range<usize>>,
}

/// Builder for a [`CertificateRevocationList`].
pub struct CrlBuilder {
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    entries: Vec<RevokedCertificate>,
    /// `cRLNumber` as an unsigned big-endian magnitude, when set.
    crl_number: Option<Vec<u8>>,
}

impl CrlBuilder {
    /// Starts a new CRL of `issuer`: the subject of the CA's certificate, as
    /// [`Certificate::subject`](super::Certificate::subject) gives it. It is
    /// [`Error::Malformed`] if that is empty (RFC 5280 §5.1.2.3) or has nothing
    /// but white space in its attributes, or if `next_update` is before
    /// `this_update`.
    ///
    /// RFC 5280 §5.2.3 requires conforming CRL issuers to include a
    /// `cRLNumber` extension, and the chain validator refuses a CRL without
    /// one, so the builder starts at `cRLNumber` 1. Pass the issuer's
    /// persisted counter to [`crl_number`](Self::crl_number) instead.
    ///
    /// §5.1.2.5 requires a `nextUpdate` as well: by then there is a newer
    /// list, and after it this one counts for nothing any more.
    pub fn new(issuer: &dyn ToName, this_update: Time, next_update: Time) -> Result<Self, Error> {
        let issuer = issuer.to_name()?;
        if issuer.is_empty() {
            return Err(Error::Malformed);
        }
        issuer.check_for_signing()?;
        check_window(&this_update, Some(&next_update))?;
        Ok(CrlBuilder {
            issuer,
            this_update,
            next_update: Some(next_update),
            entries: Vec::new(),
            crl_number: Some(alloc::vec![1]),
        })
    }

    /// Leaves `nextUpdate` out, as no CA may.
    #[cfg(test)]
    pub(crate) fn undated(mut self) -> Self {
        self.next_update = None;
        self
    }

    /// Sets the `cRLNumber` extension (RFC 5280 §5.2.3): a monotonically
    /// increasing sequence number for CRLs issued by this CA, emitted
    /// non-critical as the RFC mandates. Call it with the issuer's persisted
    /// counter; calling again replaces the earlier value.
    pub fn crl_number(&mut self, number: u64) -> &mut Self {
        self.crl_number = Some(number.to_be_bytes().to_vec());
        self
    }

    /// Adds a revoked entry. `serial_be` is the raw big-endian serial number
    /// (the integer magnitude); it is canonicalized into a strict-DER INTEGER
    /// body at sign time. Signing and preparation reject [`CrlReason::RemoveFromCRL`]
    /// because the builder produces complete CRLs.
    pub fn revoke(
        &mut self,
        serial_be: &[u8],
        revocation_date: Time,
        reason: Option<CrlReason>,
    ) -> &mut Self {
        self.entries.push(RevokedCertificate {
            serial: SerialNumber::from_magnitude(serial_be),
            revocation_date,
            reason,
        });
        self
    }

    /// Signs the accumulated CRL with `signer`, producing a
    /// [`CertificateRevocationList`].
    pub fn sign(self, signer: &CertSigner<'_>) -> Result<CertificateRevocationList, CrlError> {
        let algid = signer.algorithm_identifier();
        let tbs = encode_tbs_cert_list(
            self.issuer.to_der(),
            &self.this_update,
            self.next_update.as_ref(),
            &self.entries,
            self.crl_number.as_deref(),
            &algid,
        )?;
        let sig = signer.sign(&tbs)?;
        PreparedCrl { tbs, algid }.finish(&sig)
    }

    /// Begins two-phase signing for a CA key held outside the process
    /// (TPM/HSM): encodes the `TBSCertList` with the `sig_alg` algorithm
    /// identifier and returns a [`PreparedCrl`] exposing the exact bytes to
    /// sign. The caller signs [`PreparedCrl::tbs`] with its external key and
    /// calls [`PreparedCrl::finish`] with the signature to assemble the CRL.
    ///
    /// No key material is required here - `sig_alg` must match the algorithm
    /// the external signer will use, since it is written into both the inner
    /// `signature` field and the outer `signatureAlgorithm`.
    pub fn prepare(self, sig_alg: SignatureAlgId) -> Result<PreparedCrl, Error> {
        let algid = sig_alg.algorithm_identifier();
        let tbs = encode_tbs_cert_list(
            self.issuer.to_der(),
            &self.this_update,
            self.next_update.as_ref(),
            &self.entries,
            self.crl_number.as_deref(),
            &algid,
        )?;
        Ok(PreparedCrl { tbs, algid })
    }
}

/// A `TBSCertList` awaiting an externally produced signature.
///
/// Returned by [`CrlBuilder::prepare`]. Sign [`tbs`](Self::tbs) with the CA's
/// out-of-process key, then call [`finish`](Self::finish) with the resulting
/// signature to obtain the complete [`CertificateRevocationList`].
pub struct PreparedCrl {
    tbs: Vec<u8>,
    algid: Vec<u8>,
}

impl PreparedCrl {
    /// The DER `TBSCertList` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`CrlBuilder::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `CertificateList` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoding as documented on
    /// the [`SignatureAlgId`] variant).
    /// The assembled DER goes through [`CertificateRevocationList::from_der`],
    /// so a signed CRL meets every check a received one does.
    pub fn finish(self, signature: &[u8]) -> Result<CertificateRevocationList, CrlError> {
        let der = encode_sequence(&[self.tbs, self.algid, encode_bit_string(signature)].concat());
        CertificateRevocationList::from_der(der)
    }
}

/// A list that ends before it begins is never current, so it could neither revoke
/// anything nor say that something is not revoked.
fn check_window(this_update: &Time, next_update: Option<&Time>) -> Result<(), Error> {
    if this_update.current_through(next_update, this_update) {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

/// Encodes a `cRLReason` per-entry extension carrying an ENUMERATED.
fn crl_reason_extension(reason: CrlReason) -> super::Extension {
    // ENUMERATED ::= a single-byte body for the reason code.
    let enumerated = straumr_crypto::der::encode_enumerated(reason as u8);
    super::Extension {
        oid: OidBuf::from_static(oid::CRL_REASON_CODE),
        critical: false,
        value: enumerated,
    }
}

/// Encodes one row of `revokedCertificates`.
fn encode_revoked(entry: &RevokedCertificate) -> Result<Vec<u8>, Error> {
    let serial = encode_integer(entry.serial.magnitude());
    let rdate = entry.revocation_date.to_der_choice()?;
    let mut body = Vec::new();
    body.extend_from_slice(&serial);
    body.extend_from_slice(&rdate);
    if let Some(reason) = entry.reason
        && reason != CrlReason::Unspecified
    {
        // `crlEntryExtensions ::= Extensions ::= SEQUENCE OF Extension`.
        let ext = crl_reason_extension(reason.in_complete_crl()?);
        body.extend_from_slice(&super::extension::encode_extensions(&[ext]));
    }
    Ok(encode_sequence(&body))
}

/// Encodes the non-critical `cRLNumber` top-level extension carrying the
/// unsigned big-endian `number` as a DER INTEGER.
fn crl_number_extension(number: &[u8]) -> super::Extension {
    super::Extension {
        oid: OidBuf::from_static(oid::CRL_NUMBER),
        critical: false,
        value: encode_integer(number),
    }
}

/// Encodes a `TBSCertList`, with the inner `signature` algid set to `algid`
/// (DER bytes - the outer `signatureAlgorithm` must equal this) and, when
/// `crl_number` is given, a `crlExtensions` block holding the `cRLNumber`.
fn encode_tbs_cert_list(
    issuer_der: &[u8],
    this_update: &Time,
    next_update: Option<&Time>,
    entries: &[RevokedCertificate],
    crl_number: Option<&[u8]>,
    algid: &[u8],
) -> Result<Vec<u8>, Error> {
    // A serial listed twice makes a CRL no parser here accepts: refused
    // before anything is signed.
    let mut serials: Vec<&[u8]> = entries.iter().map(|e| e.serial.magnitude()).collect();
    serials.sort_unstable();
    if serials.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Malformed);
    }
    let mut body = Vec::new();
    // version = v2 (1) - required when extensions or v2 fields are present.
    body.extend_from_slice(&encode_integer(&[1]));
    body.extend_from_slice(algid);
    body.extend_from_slice(issuer_der);
    body.extend_from_slice(&this_update.to_der_choice()?);
    if let Some(n) = next_update {
        body.extend_from_slice(&n.to_der_choice()?);
    }
    if !entries.is_empty() {
        let mut list = Vec::new();
        for e in entries {
            list.extend_from_slice(&encode_revoked(e)?);
        }
        body.extend_from_slice(&encode_sequence(&list));
    }
    // `crlExtensions [0] EXPLICIT Extensions OPTIONAL`.
    if let Some(number) = crl_number {
        let exts = super::extension::encode_extensions(&[crl_number_extension(number)]);
        body.extend_from_slice(&encode_context(0, &exts));
    }
    Ok(encode_sequence(&body))
}

/// The three top-level parts of a `CertificateList`.
struct CrlParts<'a> {
    /// Raw `TBSCertList` TLV (used for signature verification).
    tbs: &'a [u8],
    /// DER of the outer signature AlgorithmIdentifier, including parameters.
    sig_algid: &'a [u8],
    /// Signature bits.
    signature: &'a [u8],
}

impl CertificateRevocationList {
    /// Wraps existing CRL DER. Validates that it is a single SEQUENCE with no
    /// trailing bytes (strict, matching the certificate parser) and that any
    /// `crlExtensions` it carries are acceptable - in particular, any
    /// **unrecognized critical** top-level extension causes rejection
    /// (RFC 5280 §5.2), and a delta CRL (which we do not implement) is
    /// refused. Every `revokedCertificates` entry is parsed with the checks
    /// of [`entries`](Self::entries), and a serial listed twice is refused. So are
    /// an empty signature and a `nextUpdate` before `thisUpdate`.
    /// This fails closed, mirroring the certificate parser.
    pub fn from_der(der: Vec<u8>) -> Result<Self, CrlError> {
        let parts = Self::parts_of(&der)?;
        // Preserve structural parsing of lists with unsupported algorithms.
        let algorithm = super::SignatureAlgorithmIdentifier::from_der(parts.sig_algid)
            .map(|algorithm| algorithm.params());
        let seq = Self::tbs_after_algid(parts.tbs)?;
        let (seq, this_update, next_update) = Self::tbs_at_crl_extensions(seq)?;
        check_window(&this_update, next_update.as_ref())?;
        let number = Self::validate_extensions(seq)?;
        let mut serials = Vec::new();
        Self::each_entry(&der, |magnitude, _, _| serials.push(magnitude))?;
        // Compared by magnitude, as the lookups are. A serial listed twice
        // is malformed: the two entries can disagree on date and reason, a
        // differential on a signed object (CA/Browser Forum servercert issue
        // 589; rustls-webpki and x509-limbo reject it too).
        serials.sort_unstable_by(|a, b| der[a.clone()].cmp(&der[b.clone()]));
        if serials
            .windows(2)
            .any(|w| der[w[0].clone()] == der[w[1].clone()])
        {
            return Err(Error::Malformed.into());
        }
        Ok(CertificateRevocationList(Arc::new(Listed {
            der,
            serials,
            this_update,
            next_update,
            algorithm,
            number,
        })))
    }

    /// Parses a PEM `X509 CRL` document (RFC 7468 label). The decoded body
    /// goes through exactly the checks of [`from_der`](Self::from_der).
    pub fn from_pem(pem: &str) -> Result<Self, CrlError> {
        Self::from_der(pem_decode(pem, PEM_LABEL)?)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.0.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.0.der)
    }

    /// Splits the outer CRL into its three top-level parts.
    fn parts(&self) -> Result<CrlParts<'_>, Error> {
        Self::parts_of(self.to_der())
    }

    fn parts_of(der: &[u8]) -> Result<CrlParts<'_>, Error> {
        let mut crl = Reader::only_sequence(der)?;
        let tbs = crl.read_element()?;
        let sig_algid = crl.read_element()?;
        let signature = crl.read_bit_string()?;
        // Strict DER (X.690 §11): no trailing bytes inside the outer
        // SEQUENCE.
        crl.finish()?;
        if signature.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(CrlParts {
            tbs,
            sig_algid,
            signature,
        })
    }

    /// Sub-reader over the `TBSCertList` body, positioned after the inner
    /// signature `AlgorithmIdentifier`.
    fn tbs_after_algid(tbs: &[u8]) -> Result<Reader<'_>, Error> {
        let mut seq = Reader::only_sequence(tbs)?;
        // Optional INTEGER version; v2 = 1. RFC 5280 §5.1 defines only v1
        // (absent) and v2 (1) - anything else is malformed.
        if seq.peek_tag() == Some(tag::INTEGER) {
            let v = seq.read_integer_bytes()?;
            // Single-byte 0 (v1) or 1 (v2); reject everything else.
            if v.len() != 1 || (v[0] != 0 && v[0] != 1) {
                return Err(Error::Malformed);
            }
        }
        seq.read_sequence()?; // inner signature AlgorithmIdentifier
        Ok(seq)
    }

    /// Returns the DER bytes of the inner `signature` AlgorithmIdentifier
    /// inside `TBSCertList`.
    pub(crate) fn inner_signature_algid_der(&self) -> Result<&[u8], Error> {
        let tbs = self.parts()?.tbs;
        let mut seq = Reader::only_sequence(tbs)?;
        if seq.peek_tag() == Some(tag::INTEGER) {
            let v = seq.read_integer_bytes()?;
            if v.len() != 1 || (v[0] != 0 && v[0] != 1) {
                return Err(Error::Malformed);
            }
        }
        Ok(seq.read_element()?)
    }

    /// Returns the DER bytes of the outer `signatureAlgorithm`
    /// AlgorithmIdentifier (RFC 5280 §5.1.1.2).
    pub(crate) fn outer_signature_algid_der(&self) -> Result<&[u8], Error> {
        let mut crl = Reader::only_sequence(&self.0.der)?;
        crl.read_element()?; // skip TBSCertList
        Ok(crl.read_element()?)
    }

    /// RFC 5280 §5.1.1.2: the inner and outer signature AlgorithmIdentifier
    /// fields MUST be identical. Compares raw DER (parameters included),
    /// mirroring `super::Certificate::check_signature_algid_consistent`.
    pub fn check_signature_algid_consistent(&self) -> Result<(), Error> {
        let inner = self.inner_signature_algid_der()?;
        let outer = self.outer_signature_algid_der()?;
        if inner == outer {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// The CRL issuer.
    pub fn issuer(&self) -> Result<Name, Error> {
        Name::decode(&mut Self::tbs_after_algid(self.parts()?.tbs)?)
    }

    /// `thisUpdate`.
    pub fn this_update(&self) -> Time {
        self.0.this_update.clone()
    }

    /// `nextUpdate`, if present. RFC 5280 §5.1.2.5 requires it. To the chain
    /// validator a list without one can revoke a certificate, and never says
    /// that one is not revoked.
    pub fn next_update(&self) -> Option<Time> {
        self.0.next_update.clone()
    }

    /// The OID of the CRL's outer `signatureAlgorithm` field,
    /// parameters ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Result<Oid<'_>, Error> {
        super::sigalg::algid_oid(self.parts()?.sig_algid)
    }

    /// The CRL's outer `signatureAlgorithm` - OID plus the parameters that
    /// select the verifier (the `RSASSA-PSS-params` of an `id-RSASSA-PSS`
    /// signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> Result<super::SignatureAlgorithmIdentifier<'_>, Error> {
        let params = self.0.algorithm?;
        Ok(super::SignatureAlgorithmIdentifier::from_parts(
            self.signature_algorithm_oid()?,
            params,
        ))
    }

    /// Verifies the CRL signature against `issuer_key`, dispatching on the
    /// CRL's `signatureAlgorithm` through the signature registry.
    ///
    /// As mandated by RFC 5280 §5.1.1.2, this first confirms the outer
    /// `signatureAlgorithm` is byte-identical to the inner
    /// `TBSCertList.signature` AlgorithmIdentifier (returning
    /// [`Error::Malformed`] otherwise), closing the signature-algorithm-
    /// confusion gap. The check is idempotent.
    ///
    /// This checks the signature without a strength policy. The registry
    /// includes RSA with SHA-1. Callers must apply their own algorithm and
    /// key-size rules, as the TLS path does before checking the signature.
    pub fn verify_signature_with(&self, issuer_key: &AnyPublicKey) -> Result<(), Error> {
        self.check_signature_algid_consistent()?;
        let parts = self.parts()?;
        crate::signature_registry::verify(
            issuer_key,
            &self.signature_algorithm()?,
            parts.tbs,
            parts.signature,
        )
    }

    /// Returns a sub-reader positioned at the optional `crlExtensions [0]`
    /// field of the `TBSCertList`, having consumed every field that precedes
    /// it (issuer, thisUpdate, optional nextUpdate, optional
    /// revokedCertificates). The returned reader is empty when no
    /// `crlExtensions` field is present.
    fn tbs_at_crl_extensions(
        mut seq: Reader<'_>,
    ) -> Result<(Reader<'_>, Time, Option<Time>), Error> {
        seq.read_element()?; // issuer
        let this_update = read_time(&mut seq)?;
        let next_update = match seq.peek_tag() {
            Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Some(read_time(&mut seq)?),
            _ => None,
        };
        // Optional revokedCertificates SEQUENCE OF SEQUENCE.
        if seq.peek_tag() == Some(tag::SEQUENCE) {
            seq.read_element()?;
        }
        Ok((seq, this_update, next_update))
    }

    /// Parses and vets the top-level `crlExtensions [0] EXPLICIT Extensions`
    /// field (RFC 5280 §5.2), failing closed exactly as the certificate parser
    /// does for certificate extensions:
    ///
    /// * Any **unrecognized critical** extension causes rejection - the CRL is
    ///   not silently consumed as understood.
    /// * `deltaCRLIndicator` (2.5.29.27) is refused outright: this crate does
    ///   not implement delta-CRL processing, so applying a delta CRL as if it
    ///   were a base CRL would mis-state revocation status.
    /// * An `issuingDistributionPoint` (2.5.29.28) is refused whether or not
    ///   it is marked critical: the CRL validator treats a CRL as covering
    ///   everything its issuer signed, but an IDP narrows that scope in ways
    ///   we do not evaluate - honouring the CRL anyway risks reporting a
    ///   revoked certificate as good.
    /// * At most [`MAX_CRL_EXTENSIONS`] top-level extensions are accepted.
    /// * `cRLNumber` (2.5.29.20) and `authorityKeyIdentifier` (2.5.29.35) are
    ///   recognized; per RFC 5280 they MUST be non-critical, so a critical
    ///   instance is rejected.
    /// * A duplicate top-level extension OID is rejected (matching the
    ///   certificate parser's CVE-2014-1568-shaped guard).
    fn validate_extensions(
        mut seq: Reader<'_>,
    ) -> Result<Result<Option<Vec<u8>>, Error>, CrlError> {
        // crlExtensions [0] EXPLICIT - absent is fine, but it is the last
        // TBSCertList field (RFC 5280 §5.1), so the only things that may
        // remain here are that wrapper or nothing. Any other element is
        // malformed: treating an unexpected tag as "no extensions" can let
        // a stray element spliced in before `[0]` hide every
        // CRL extension - an unrecognized critical one, a deltaCRLIndicator,
        // an issuingDistributionPoint - from the fail-closed checks below,
        // and trailing junk after `[0]` was accepted outright.
        match seq.peek_tag() {
            None => {
                seq.finish()?;
                return Ok(Ok(None));
            }
            Some(t) if t == tag::context(0) => {}
            Some(_) => return Err(Error::Malformed.into()),
        }
        let wrapper = seq.read_tlv(tag::context(0))?;
        seq.finish()?;
        let mut exts = Reader::only_sequence(wrapper)?;
        // Extensions ::= SEQUENCE SIZE (1..MAX): a present-but-empty block is
        // malformed.
        if exts.is_empty() {
            return Err(Error::Malformed.into());
        }
        let mut number = Ok(None);
        let mut seen: Vec<Oid<'_>> = Vec::new();
        while !exts.is_empty() {
            let mut ext = exts.read_sequence()?;
            let id = ext.read_oid()?;
            if seen.contains(&id) {
                return Err(Error::Malformed.into());
            }
            if seen.len() >= MAX_CRL_EXTENSIONS {
                return Err(Error::LimitExceeded(ParseLimit::Extensions).into());
            }
            seen.push(id);
            let critical = super::read_default_false_boolean(&mut ext)?;
            let value = ext.read_octet_string()?;
            ext.finish()?;
            if id == oid::DELTA_CRL_INDICATOR {
                // Delta CRLs are not supported; refuse regardless of the
                // critical flag (the RFC requires it to be critical anyway).
                return Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                    id.into(),
                )));
            } else if id == oid::ISSUING_DISTRIBUTION_POINT {
                // We do not evaluate the IDP scoping fields (onlySomeReasons,
                // onlyContainsUserCerts / onlyContainsCACerts, indirectCRL),
                // so we cannot know what this CRL actually covers - yet the
                // validator treats a CRL as authoritative for everything its
                // issuer signed. A non-critical IDP is just as scope-narrowing
                // as a critical one: honouring a CRL scoped
                // `onlyContainsCACerts` as if it covered end-entity certs
                // turns a legitimately absent serial into "not revoked".
                // Refuse regardless of the critical bit, exactly like
                // `deltaCRLIndicator` above.
                return Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                    id.into(),
                )));
            } else if id == oid::CRL_NUMBER || id == oid::AUTHORITY_KEY_IDENTIFIER {
                // Recognized informational extensions. RFC 5280 mandates these
                // be non-critical; a critical instance is malformed.
                if critical {
                    return Err(Error::Malformed.into());
                }
                if id == oid::CRL_NUMBER {
                    // A bad number disqualifies the list at policy evaluation.
                    // Keep checking all later extensions even in that case.
                    number = Self::parse_number(value).map(Some);
                }
            } else if critical {
                // RFC 5280 §5.2: an unrecognized critical extension MUST cause
                // the CRL to be rejected.
                return Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                    id.into(),
                )));
            }
            // Unrecognized non-critical extensions are ignored.
        }
        Ok(number)
    }

    /// The `cRLNumber` extension value (RFC 5280 §5.2.3) as an unsigned
    /// big-endian magnitude (no sign pad; up to 20 octets per the RFC), or
    /// `None` when the CRL carries no such extension. The value is the one
    /// [`CrlBuilder::crl_number`] set.
    pub fn crl_number(&self) -> Result<Option<Vec<u8>>, Error> {
        self.0.number.clone()
    }

    fn parse_number(value: &[u8]) -> Result<Vec<u8>, Error> {
        let mut r = Reader::new(value);
        let n = r.read_unsigned_integer_bytes()?;
        r.finish()?;
        Ok(SerialNumber::without_sign_pad(n).to_vec())
    }

    /// The `revokedCertificates` entries, in the order the CRL lists them;
    /// empty if the field is absent. Parsed again from the DER, which
    /// [`from_der`](Self::from_der) already checked: lookups do not need this.
    pub fn entries(&self) -> Result<Vec<RevokedCertificate>, CrlError> {
        let mut out = Vec::new();
        Self::each_entry(self.to_der(), |magnitude, revocation_date, reason| {
            out.push(RevokedCertificate {
                serial: SerialNumber::from_magnitude(&self.0.der[magnitude]),
                revocation_date,
                reason,
            });
        })?;
        Ok(out)
    }

    /// Parses every `revokedCertificates` entry with all its checks, and
    /// hands `f` where its serial's magnitude lies in the DER, its date and
    /// its reason.
    fn each_entry(
        der: &[u8],
        mut f: impl FnMut(Range<usize>, Time, Option<CrlReason>),
    ) -> Result<(), CrlError> {
        let mut seq = Self::tbs_after_algid(Self::parts_of(der)?.tbs)?;
        seq.read_element()?; // issuer
        read_time(&mut seq)?; // thisUpdate

        // Skip nextUpdate when present.
        if let Some(t) = seq.peek_tag()
            && (t == tag::UTC_TIME || t == tag::GENERALIZED_TIME)
        {
            read_time(&mut seq)?;
        }

        // Optional revokedCertificates SEQUENCE OF SEQUENCE.
        if seq.peek_tag() == Some(tag::SEQUENCE) {
            let inner = seq.read_element()?;
            let mut list = Reader::only_sequence(inner)?;
            while !list.is_empty() {
                let mut entry = list.read_sequence()?;
                // Minimal DER, so one sign pad at most, as SerialNumber::read.
                let body = entry.read_unsigned_integer_bytes()?;
                let magnitude = SerialNumber::without_sign_pad(body);
                // A slice of `der`, so its place in it is its offset.
                let start = (magnitude.as_ptr() as usize)
                    .checked_sub(der.as_ptr() as usize)
                    .ok_or(Error::Malformed)?;
                let end = start
                    .checked_add(magnitude.len())
                    .filter(|&end| end <= der.len())
                    .ok_or(Error::Malformed)?;
                let serial = start..end;
                let revocation_date = read_time(&mut entry)?;
                let mut reason = None;
                // Optional crlEntryExtensions (Extensions ::= SEQUENCE OF
                // Extension); scan for the cRLReason entry.
                if !entry.is_empty() {
                    let mut exts = entry.read_sequence()?;
                    // Same strictness as the top-level `validate_extensions`:
                    // a duplicate entry-extension OID is malformed. Without
                    // this the loop was last-write-wins on a repeated
                    // `cRLReason`, a parser differential on a *signed* object
                    // (two implementations disagreeing on the revocation
                    // reason of the same DER).
                    let mut seen: Vec<Oid<'_>> = Vec::new();
                    while !exts.is_empty() {
                        let mut ext = exts.read_sequence()?;
                        let id = ext.read_oid()?;
                        if seen.contains(&id) {
                            return Err(Error::Malformed.into());
                        }
                        if seen.len() >= MAX_CRL_EXTENSIONS {
                            return Err(Error::LimitExceeded(ParseLimit::Extensions).into());
                        }
                        seen.push(id);
                        let critical = super::read_default_false_boolean(&mut ext)?;
                        let value = ext.read_octet_string()?;
                        // No trailing bytes inside the Extension SEQUENCE.
                        ext.finish()?;
                        if id == oid::CRL_REASON_CODE {
                            let mut vr = Reader::new(value);
                            let code = CrlReason::from_u8(vr.read_enumerated()?)?;
                            vr.finish()?;
                            reason = Some(code.in_complete_crl()?);
                        } else if id == oid::CERTIFICATE_ISSUER {
                            // Indirect CRLs are not supported; refuse the entry
                            // rather than mis-attribute it to the CRL issuer.
                            return Err(CrlError::UnsupportedEntryExtension(UnsupportedExtension(
                                id.into(),
                            )));
                        } else if id == oid::INVALIDITY_DATE {
                            // Recognized, non-critical hint; nothing to do.
                        } else if critical {
                            // RFC 5280 §5.2: an unrecognized *critical* entry
                            // extension MUST cause rejection. Fail closed.
                            return Err(CrlError::UnsupportedEntryExtension(UnsupportedExtension(
                                id.into(),
                            )));
                        }
                        // Unrecognized non-critical entry extensions: ignored.
                    }
                }
                // No trailing bytes after crlEntryExtensions (the last field
                // of the entry SEQUENCE).
                entry.finish()?;
                f(serial, revocation_date, reason);
            }
        }
        Ok(())
    }

    /// Whether the CRL lists this magnitude: a binary search of the index.
    fn lists(&self, magnitude: &[u8]) -> bool {
        let Listed { der, serials, .. } = &*self.0;
        serials
            .binary_search_by(|range| der[range.clone()].cmp(magnitude))
            .is_ok()
    }

    /// Checks whether the CRL lists this serial number.
    pub fn contains_serial(&self, serial: &SerialNumber) -> bool {
        self.lists(serial.magnitude())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertSigner, DistinguishedName, Validity};
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::algorithm_identifier;
    use straumr_crypto::der::{encode_octet_string, encode_oid, encode_tlv};
    use straumr_crypto::rsa::BoxedRsaPrivateKey;

    fn rsa_a() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../straumr-crypto/testdata/rsa2048_test_a.pem"
        ))
        .expect("rsa key A")
    }
    fn rsa_b() -> BoxedRsaPrivateKey {
        BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../../../straumr-crypto/testdata/rsa2048_test_b.pem"
        ))
        .expect("rsa key B")
    }

    fn validity() -> Validity {
        Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
    }

    fn issuer_dn() -> DistinguishedName {
        DistinguishedName::common_name("straumr CRL test")
    }

    /// `from_pem` must apply the same trailing-bytes check as `from_der`:
    /// a PEM body carrying junk after the CertificateList SEQUENCE is
    /// rejected, so `to_der()` of a parsed CRL is always exactly one DER
    /// object regardless of which constructor produced it.
    #[test]
    fn from_pem_rejects_trailing_bytes() {
        let key = rsa_a();
        let crl = CrlBuilder::new(
            &issuer_dn(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&CertSigner::Rsa(&key))
        .unwrap();
        let mut der = crl.to_der().to_vec();
        der.push(0x00);
        assert!(CertificateRevocationList::from_der(der.clone()).is_err());
        assert!(CertificateRevocationList::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
        // The clean encoding still parses through PEM.
        CertificateRevocationList::from_pem(&crl.to_pem()).unwrap();
    }

    #[test]
    fn roundtrip_two_entries_and_verify() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let mut b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2026, 12, 31, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            &[0x01],
            Time::utc(2026, 2, 1, 0, 0, 0),
            Some(CrlReason::KeyCompromise),
        );
        b.revoke(
            &[0x02, 0x03],
            Time::utc(2026, 2, 2, 0, 0, 0),
            Some(CrlReason::Superseded),
        );
        let crl = b.sign(&signer).unwrap();

        // Round-trip through DER and PEM.
        let from_der = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
        assert_eq!(from_der, crl);
        let pem = crl.to_pem();
        assert!(pem.contains("BEGIN X509 CRL"));
        let from_pem = CertificateRevocationList::from_pem(&pem).unwrap();
        assert_eq!(from_pem, crl);

        // Issuer / dates / algid consistency.
        assert_eq!(crl.issuer().unwrap(), dn.to_name().unwrap());
        assert_eq!(crl.this_update(), Time::utc(2026, 1, 1, 0, 0, 0));
        assert_eq!(crl.next_update().unwrap(), Time::utc(2026, 12, 31, 0, 0, 0));
        crl.check_signature_algid_consistent().unwrap();

        // Entries decode the way we encoded.
        let entries = crl.entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].serial.magnitude(), &[0x01]);
        assert_eq!(entries[0].reason, Some(CrlReason::KeyCompromise));
        assert_eq!(entries[1].serial.magnitude(), &[0x02, 0x03]);
        assert_eq!(entries[1].reason, Some(CrlReason::Superseded));

        // Signature verifies against the issuer.
        let issuer_pub = signer.public_key();
        crl.verify_signature_with(&issuer_pub).unwrap();

        // Lookup matches on the magnitude.
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x01])));
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x02, 0x03])));
        // Fixed-width magnitudes can have multiple leading zeros.
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x00, 0x01])));
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x00, 0x00, 0x01])));
        // A different serial: not revoked.
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x07])));
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x02])));
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x02, 0x03, 0x00])));
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0, 0, 2, 3])));
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[3])));
    }

    /// An `id-RSASSA-PSS` CRL signature carries its `RSASSA-PSS-params`
    /// (RFC 4055 §3.1) in both `TBSCertList.signature` and the outer
    /// `signatureAlgorithm`; verification honours the digest they name
    /// under either form of the issuer key, and the two-phase path writes
    /// the same identifier.
    #[test]
    fn pss_signed_crl_verifies_under_its_parameters() {
        use crate::x509::SignatureAlgorithmIdentifier;
        use straumr_crypto::keys::{PssParams, PssRestriction};
        let key = rsa_a();
        let dn = issuer_dn();
        let build = || {
            let mut b = CrlBuilder::new(
                &dn,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2026, 12, 31, 0, 0, 0),
            )
            .unwrap();
            b.revoke(&[0x01], Time::utc(2026, 2, 1, 0, 0, 0), None);
            b
        };
        let rsa_form = AnyPublicKey::Rsa(key.public_key().clone());
        for (hash, alg_id) in [
            (
                straumr_crypto::hash::HashId::Sha256,
                SignatureAlgId::RsaPssSha256,
            ),
            (
                straumr_crypto::hash::HashId::Sha384,
                SignatureAlgId::RsaPssSha384,
            ),
            (
                straumr_crypto::hash::HashId::Sha512,
                SignatureAlgId::RsaPssSha512,
            ),
        ] {
            let signer = CertSigner::RsaPss(&key, hash);
            let crl = build().sign(&signer).unwrap();
            let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash));
            assert_eq!(crl.signature_algorithm().unwrap(), want);
            assert_eq!(
                crl.signature_algorithm_oid().unwrap(),
                algorithm_oid::ID_RSASSA_PSS
            );
            crl.check_signature_algid_consistent().unwrap();
            // The PSS-restricted issuer key the signer certifies, and the
            // plain `rsaEncryption` form of the same key.
            crl.verify_signature_with(&signer.public_key()).unwrap();
            crl.verify_signature_with(&rsa_form).unwrap();
            crl.verify_signature_with(&AnyPublicKey::RsaPss(
                key.public_key().clone(),
                PssRestriction::Unrestricted,
            ))
            .unwrap();
            // A key restricted to another digest refuses it.
            let other = if hash == straumr_crypto::hash::HashId::Sha512 {
                straumr_crypto::hash::HashId::Sha256
            } else {
                straumr_crypto::hash::HashId::Sha512
            };
            assert_eq!(
                crl.verify_signature_with(&AnyPublicKey::RsaPss(
                    key.public_key().clone(),
                    PssRestriction::for_hash(other),
                ))
                .err(),
                Some(Error::UnsupportedAlgorithm)
            );
            assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x01])));
            // Two-phase: the same identifier, an external PSS signature.
            let prepared = build().prepare(alg_id).unwrap();
            let sig = signer.sign(prepared.tbs()).unwrap();
            let two_phase = prepared.finish(&sig).unwrap();
            assert_eq!(two_phase.to_der(), crl.to_der());
            two_phase.verify_signature_with(&rsa_form).unwrap();
            let mut der = crl.to_der().to_vec();
            let i = der.len() / 2;
            der[i] ^= 0x01;
            if let Ok(bad) = CertificateRevocationList::from_der(der) {
                assert!(bad.verify_signature_with(&rsa_form).is_err());
            }
        }
    }

    #[test]
    fn two_phase_external_signing_matches_one_shot() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let build = || {
            let mut b = CrlBuilder::new(
                &dn,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2026, 12, 31, 0, 0, 0),
            )
            .unwrap();
            b.revoke(
                &[0x01],
                Time::utc(2026, 2, 1, 0, 0, 0),
                Some(CrlReason::KeyCompromise),
            );
            b
        };

        // One-shot, in-process signing.
        let one_shot = build().sign(&signer).unwrap();

        // Two-phase: the "HSM" is the same in-process key, but invoked only on
        // the prepared TBS bytes - no key was handed to the builder.
        let prepared = build().prepare(SignatureAlgId::RsaPkcs1Sha256).unwrap();
        let sig = signer.sign(prepared.tbs()).unwrap();
        let two_phase = prepared.finish(&sig).unwrap();

        // RSA PKCS#1 v1.5 is deterministic, so the two paths are byte-identical.
        assert_eq!(one_shot.to_der(), two_phase.to_der());
        // And the externally assembled CRL verifies against the issuer key.
        two_phase
            .verify_signature_with(&signer.public_key())
            .unwrap();
    }

    #[test]
    fn verify_signature_rejects_wrong_key() {
        let key_a = rsa_a();
        let key_b = rsa_b();
        let signer = CertSigner::Rsa(&key_a);
        let dn = issuer_dn();
        let b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        let crl = b.sign(&signer).unwrap();

        // Signed by A; verifies under A, rejects under B.
        crl.verify_signature_with(&CertSigner::Rsa(&key_a).public_key())
            .unwrap();
        assert!(
            crl.verify_signature_with(&CertSigner::Rsa(&key_b).public_key())
                .is_err()
        );
    }

    #[test]
    fn verify_signature_rejects_tampered_byte() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let mut b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(&[0x05], Time::utc(2026, 1, 2, 0, 0, 0), None);
        let crl = b.sign(&signer).unwrap();

        let mut der = crl.to_der().to_vec();
        // Flip a byte of the issuer name's text inside the TBS.
        let name = dn.to_der();
        let start = der
            .windows(name.len())
            .position(|w| w == name.as_slice())
            .unwrap();
        der[start + name.len() - 1] ^= 1;
        let bad = CertificateRevocationList::from_der(der).unwrap();
        assert!(bad.verify_signature_with(&signer.public_key()).is_err());

        // The unmodified CRL still verifies.
        crl.verify_signature_with(&signer.public_key()).unwrap();
        let _ = validity(); // keep the helper used.
    }

    #[test]
    fn rejects_inner_outer_algid_mismatch() {
        // Construct a CRL whose outer signatureAlgorithm differs from the
        // inner one (RFC 5280 §5.1.1.2 forbids this). The signature itself
        // is over the TBS bytes (with the inner algid), so the *signature*
        // would technically verify - but the consistency check refuses the
        // CRL before that.
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();

        // Build a TBS with inner = ECDSA-SHA256 (any non-RSA algid will do).
        // We can't actually *sign* with ECDSA-SHA256 using an RSA key, so we
        // sign with the matching RSA algid for the wire encoding and then
        // splice the outer to a different OID.
        let inner_algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let tbs = encode_tbs_cert_list(
            &dn.to_der(),
            &Time::utc(2026, 1, 1, 0, 0, 0),
            None,
            &[],
            None,
            &inner_algid,
        )
        .unwrap();
        let sig = signer.sign(&tbs).unwrap();
        // Outer = sha1WithRSAEncryption (different OID than inner).
        let outer_algid = algorithm_identifier(algorithm_oid::SHA1_WITH_RSA, true);
        let der = encode_sequence(&[tbs, outer_algid, encode_bit_string(&sig)].concat());
        let mismatched = CertificateRevocationList::from_der(der).unwrap();
        assert!(matches!(
            mismatched.check_signature_algid_consistent(),
            Err(Error::Malformed)
        ));
        // The public verify entry point must also refuse the mismatch
        // (RFC 5280 §5.1.1.2), even though the raw signature is valid over the
        // TBS. The algid-consistency check is enforced inside
        // verify_signature_with, not just the standalone comparator.
        assert!(matches!(
            mismatched.verify_signature_with(&signer.public_key()),
            Err(Error::Malformed)
        ));
    }

    /// The builder cannot make the CRL the parser refuses: a serial listed
    /// twice, also when only its magnitude repeats, fails before signing.
    #[test]
    fn builder_refuses_a_serial_listed_twice() {
        let key = rsa_a();
        let at = Time::utc(2026, 1, 2, 0, 0, 0);
        for second in [&[0x05][..], &[0x00, 0x05]] {
            let mut b = CrlBuilder::new(
                &issuer_dn(),
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2099, 1, 1, 0, 0, 0),
            )
            .unwrap();
            b.revoke(&[0x05], at.clone(), None)
                .revoke(second, at.clone(), None);
            assert!(matches!(
                b.sign(&CertSigner::Rsa(&key)),
                Err(CrlError::Invalid(Error::Malformed))
            ));
        }
        let mut b = CrlBuilder::new(
            &issuer_dn(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(&[0x05], at.clone(), None)
            .revoke(&[0x00, 0x05], at, None);
        assert!(matches!(
            b.prepare(SignatureAlgId::RsaPkcs1Sha256).map(drop),
            Err(Error::Malformed)
        ));
    }

    /// A CRL as a peer may send it, unsigned (nothing here verifies), with
    /// these INTEGER bodies as its serials, in this order.
    fn wire_crl(serials: &[&[u8]]) -> Vec<u8> {
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let rdate = Time::utc(2026, 1, 2, 0, 0, 0).to_der_choice().unwrap();
        let mut list = Vec::new();
        for body in serials {
            let entry = [encode_tlv(0x02, body), rdate.clone()].concat();
            list.extend_from_slice(&encode_sequence(&entry));
        }
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&encode_integer(&[1]));
        tbs.extend_from_slice(&algid);
        tbs.extend_from_slice(&issuer_dn().to_der());
        tbs.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice().unwrap());
        tbs.extend_from_slice(&encode_sequence(&list));
        let tbs = encode_sequence(&tbs);
        encode_sequence(&[tbs, algid, encode_bit_string(&[0])].concat())
    }

    /// Lookups against a list of mixed widths in no particular order, zero
    /// and a sign-padded serial among them: magnitude normalization, and the wire order `entries` keeps.
    #[test]
    fn lookups_over_an_unsorted_list() {
        let wire: [&[u8]; 6] = [
            &[0x00, 0x80],
            &[0x05],
            &[0x00],
            &[0x01, 0x00],
            &[0x7f],
            &[0x04, 0xff],
        ];
        let crl = CertificateRevocationList::from_der(wire_crl(&wire)).unwrap();
        let order: Vec<_> = crl
            .entries()
            .unwrap()
            .iter()
            .map(|e| e.serial.magnitude().to_vec())
            .collect();
        let magnitudes: [&[u8]; 6] = [
            &[0x80],
            &[0x05],
            &[0x00],
            &[0x01, 0x00],
            &[0x7f],
            &[0x04, 0xff],
        ];
        assert_eq!(order, magnitudes.map(<[u8]>::to_vec));
        for (query, listed) in [
            (&[][..], true),
            (&[0x00], true),
            (&[0x00, 0x00], true),
            (&[0x00, 0x00, 0x00], true),
            (&[0x80], true),
            (&[0x00, 0x80], true),
            (&[0x00, 0x00, 0x80], true),
            (&[0x7f], true),
            (&[0x00, 0x7f], true),
            (&[0x01], false),
            (&[0x01, 0x00], true),
            (&[0x01, 0x00, 0x00], false),
            (&[0x04], false),
            (&[0x04, 0xff], true),
            (&[0x06], false),
            (&[0xff], false),
        ] {
            assert_eq!(
                crl.contains_serial(&SerialNumber::from_magnitude(query)),
                listed,
                "{query:02x?}"
            );
        }
        for magnitude in magnitudes {
            assert!(crl.contains_serial(&SerialNumber::from_magnitude(magnitude)));
        }
        for absent in [&[0x01][..], &[0x81], &[0x01, 0x01], &[0x04, 0xfe]] {
            assert!(!crl.contains_serial(&SerialNumber::from_magnitude(absent)));
        }
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[])));
    }

    /// The same serial in two rows apart, as received: refused when made.
    #[test]
    fn a_received_serial_listed_twice_is_refused() {
        let wire: [&[u8]; 4] = [&[0x05], &[0x01], &[0x00, 0x90], &[0x05]];
        assert!(matches!(
            CertificateRevocationList::from_der(wire_crl(&wire)),
            Err(CrlError::Invalid(Error::Malformed))
        ));
        let unique: [&[u8]; 3] = [&[0x05], &[0x01], &[0x00, 0x90]];
        assert!(CertificateRevocationList::from_der(wire_crl(&unique)).is_ok());
    }

    #[test]
    fn rejects_unknown_version() {
        // Forge a TBSCertList carrying version=99. RFC 5280 §5.1 only
        // defines v1 (absent) and v2 (1); anything else is malformed.
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);

        let mut body = Vec::new();
        body.extend_from_slice(&encode_integer(&[99])); // bogus version
        body.extend_from_slice(&algid);
        body.extend_from_slice(&dn.to_der());
        body.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice().unwrap());
        let tbs = encode_sequence(&body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // `from_der` now validates the (absent) crlExtensions field, which
        // walks the version and surfaces the malformed value at construction
        // time - fail closed at the boundary.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed))
        ));
    }

    #[test]
    fn rejects_unknown_revocation_reason() {
        // Forge a CRL entry with reason ENUMERATED = 255 - outside the
        // {0..=6, 8..=10} set defined by RFC 5280 §5.3.1.
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);

        // Build a revoked-cert entry by hand.
        let serial = encode_integer(&[0x07]);
        let rdate = Time::utc(2026, 1, 2, 0, 0, 0).to_der_choice().unwrap();
        let enumerated = encode_tlv(0x0a, &[0xff]);
        let mut ext_body = encode_oid(oid::CRL_REASON_CODE);
        ext_body.extend_from_slice(&encode_octet_string(&enumerated));
        let ext = encode_sequence(&ext_body);
        let exts = encode_sequence(&ext);
        let mut entry = Vec::new();
        entry.extend_from_slice(&serial);
        entry.extend_from_slice(&rdate);
        entry.extend_from_slice(&exts);
        let revoked = encode_sequence(&entry);
        let revoked_seq = encode_sequence(&revoked);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&encode_integer(&[1]));
        tbs_body.extend_from_slice(&algid);
        tbs_body.extend_from_slice(&dn.to_der());
        tbs_body.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice().unwrap());
        tbs_body.extend_from_slice(&revoked_seq);
        let tbs = encode_sequence(&tbs_body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // Refused when the CRL is made: the entries are checked there.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed))
        ));
    }

    /// `entries()` used to be last-write-wins on a repeated `cRLReason`
    /// and never called `finish()` on the entry or extension SEQUENCEs - a
    /// parser differential on a *signed* object, and inconsistent with the
    /// strict duplicate rejection `validate_extensions` applies to the
    /// top-level block. Two implementations must not disagree on the
    /// revocation reason carried by the same DER.
    #[test]
    fn rejects_duplicate_crl_entry_extension() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);

        // One entry carrying cRLReason TWICE: keyCompromise then unspecified.
        let reason_ext = |code: u8| {
            let mut body = encode_oid(oid::CRL_REASON_CODE);
            body.extend_from_slice(&encode_octet_string(&encode_tlv(0x0a, &[code])));
            encode_sequence(&body)
        };
        let exts = encode_sequence(&[reason_ext(1), reason_ext(0)].concat());
        let mut entry = encode_integer(&[0x07]);
        entry.extend_from_slice(&Time::utc(2026, 1, 2, 0, 0, 0).to_der_choice().unwrap());
        entry.extend_from_slice(&exts);
        let revoked_seq = encode_sequence(&encode_sequence(&entry));

        let mut tbs_body = encode_integer(&[1]);
        tbs_body.extend_from_slice(&algid);
        tbs_body.extend_from_slice(&dn.to_der());
        tbs_body.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice().unwrap());
        tbs_body.extend_from_slice(&revoked_seq);
        let tbs = encode_sequence(&tbs_body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // Refused when the CRL is made: the entries are checked there.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed))
        ));
    }

    /// Encodes one `Extension ::= SEQUENCE { OID, critical?, OCTET STRING }`.
    fn ext(oid_arcs: Oid<'_>, critical: bool, value: &[u8]) -> Vec<u8> {
        let mut body = encode_oid(oid_arcs);
        if critical {
            body.extend_from_slice(&encode_tlv(0x01, &[0xff])); // BOOLEAN TRUE
        }
        body.extend_from_slice(&encode_octet_string(value));
        encode_sequence(&body)
    }

    /// Signs a `TBSCertList` carrying a top-level `crlExtensions [0]` built from
    /// the concatenated `exts`, returning the full CRL DER (unparsed).
    fn crl_der_with_extensions(exts: &[u8]) -> Vec<u8> {
        crl_der_with_splices(&[], exts, &[])
    }

    /// [`crl_der_with_extensions`] with `before` spliced in after
    /// `thisUpdate` (ahead of `crlExtensions`) and `after` appended at the
    /// end of the `TBSCertList`. An empty `exts` omits `crlExtensions`.
    fn crl_der_with_splices(before: &[u8], exts: &[u8], after: &[u8]) -> Vec<u8> {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&encode_integer(&[1]));
        tbs_body.extend_from_slice(&algid);
        tbs_body.extend_from_slice(&dn.to_der());
        tbs_body.extend_from_slice(&Time::utc(2026, 1, 1, 0, 0, 0).to_der_choice().unwrap());
        tbs_body.extend_from_slice(before);
        if !exts.is_empty() {
            // crlExtensions [0] EXPLICIT Extensions.
            let extensions = encode_sequence(exts);
            tbs_body.extend_from_slice(&encode_tlv(tag::context(0), &extensions));
        }
        tbs_body.extend_from_slice(after);
        let tbs = encode_sequence(&tbs_body);
        let sig = signer.sign(&tbs).unwrap();
        encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat())
    }

    /// Regression: `validate_extensions` treated any tag other than `[0]`
    /// after the revoked list as "no extensions" and never checked that
    /// TBSCertList ended. A `[4] NULL` spliced in before `[0]` hid every CRL
    /// extension - here an unrecognized *critical* one, which must fail
    /// closed - and junk after `[0]` was accepted. Both must be rejected.
    #[test]
    fn tbs_cert_list_is_parsed_to_the_end() {
        let critical_unknown = ext(straumr_crypto::oid!(2, 5, 29, 99), true, &[0x05, 0x00]);
        let benign = ext(straumr_crypto::oid!(2, 5, 29, 98), false, &[0x05, 0x00]);
        let stray = [0xA4u8, 0x02, 0x05, 0x00];
        let junk = [0x05u8, 0x00];

        // Baselines: the splice helper itself produces acceptable CRLs.
        CertificateRevocationList::from_der(crl_der_with_splices(&[], &benign, &[])).unwrap();
        CertificateRevocationList::from_der(crl_der_with_splices(&[], &[], &[])).unwrap();
        assert_eq!(
            CertificateRevocationList::from_der(crl_der_with_splices(&[], &critical_unknown, &[])),
            Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                straumr_crypto::oid!(2, 5, 29, 99).into()
            )))
        );

        for (before, exts, after, what) in [
            (
                &stray[..],
                &critical_unknown[..],
                &[][..],
                "[4] hiding a critical ext",
            ),
            (&stray[..], &benign[..], &[][..], "[4] before [0]"),
            (&[][..], &benign[..], &junk[..], "junk after [0]"),
            (&[][..], &benign[..], &stray[..], "[4] after [0]"),
            (&stray[..], &[][..], &[][..], "[4] with no [0]"),
            (&junk[..], &[][..], &[][..], "junk with no [0]"),
        ] {
            // `Malformed` for an unexpected element where `[0]` belongs, the
            // DER layer's `TrailingData` for bytes after it.
            assert!(
                matches!(
                    CertificateRevocationList::from_der(crl_der_with_splices(before, exts, after)),
                    Err(CrlError::Invalid(
                        Error::Malformed | Error::Der(straumr_crypto::der::Error::TrailingData)
                    ))
                ),
                "{what}"
            );
        }
    }

    #[test]
    fn rejects_unknown_critical_crl_extension() {
        // A bogus critical top-level extension (OID 2.5.29.99) must cause the
        // CRL to be rejected at parse time (RFC 5280 §5.2 fail-closed).
        let der = crl_der_with_extensions(&ext(
            straumr_crypto::oid!(2, 5, 29, 99),
            true,
            &[0x05, 0x00],
        ));
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                straumr_crypto::oid!(2, 5, 29, 99).into()
            )))
        );
    }

    #[test]
    fn rejects_delta_crl_indicator() {
        // deltaCRLIndicator (2.5.29.27) marks an unsupported delta CRL.
        let base_crl_number = encode_integer(&[0x01]);
        let der = crl_der_with_extensions(&ext(
            straumr_crypto::oid!(2, 5, 29, 27),
            true,
            &base_crl_number,
        ));
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                oid::DELTA_CRL_INDICATOR.into()
            )))
        );
    }

    #[test]
    fn rejects_critical_issuing_distribution_point() {
        // A critical IDP narrows scope in ways we don't evaluate → fail closed.
        let idp = encode_sequence(&[]); // empty IssuingDistributionPoint SEQUENCE
        let der = crl_der_with_extensions(&ext(straumr_crypto::oid!(2, 5, 29, 28), true, &idp));
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                oid::ISSUING_DISTRIBUTION_POINT.into()
            )))
        );
    }

    /// A **non-critical** IDP is just as scope-narrowing as a critical
    /// one. A CRL scoped `onlyContainsCACerts` legitimately omits revoked
    /// end-entity serials; treating it as authoritative for everything its
    /// issuer signed turns that absence into "not revoked" - an
    /// under-revocation the operator believed they had covered.
    #[test]
    fn rejects_noncritical_issuing_distribution_point() {
        // IssuingDistributionPoint { onlyContainsCACerts [2] BOOLEAN TRUE }.
        let idp = encode_sequence(&encode_tlv(tag::context(2), &[0xff]));
        let der = crl_der_with_extensions(&ext(straumr_crypto::oid!(2, 5, 29, 28), false, &idp));
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::UnsupportedExtension(UnsupportedExtension(
                oid::ISSUING_DISTRIBUTION_POINT.into()
            )))
        );
    }

    fn with_entry_extension(ext: &[u8]) -> Result<CertificateRevocationList, CrlError> {
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let date = |month| Time::utc(2026, month, 1, 0, 0, 0).to_der_choice().unwrap();
        let entry = [encode_integer(&[7]), date(2), encode_sequence(ext)].concat();
        let tbs = [
            encode_integer(&[1]),
            algid.clone(),
            issuer_dn().to_der(),
            date(1),
            encode_sequence(&encode_sequence(&entry)),
        ]
        .concat();
        let crl = [encode_sequence(&tbs), algid, encode_bit_string(&[0])].concat();
        CertificateRevocationList::from_der(encode_sequence(&crl))
    }

    #[test]
    fn removal_belongs_only_in_a_delta_crl() {
        let removal = CrlReason::RemoveFromCRL;
        assert_eq!(
            with_entry_extension(&crl_reason_extension(removal).to_der()),
            Err(CrlError::Invalid(Error::Malformed))
        );
        let hold = CrlReason::CertificateHold;
        let crl = with_entry_extension(&crl_reason_extension(hold).to_der()).unwrap();
        assert_eq!(crl.entries().unwrap()[0].reason, Some(hold));

        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let mut builder =
            CrlBuilder::new(&issuer_dn(), at.clone(), Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        builder.revoke(&[7], at, Some(removal));
        assert!(matches!(
            builder.prepare(SignatureAlgId::RsaPkcs1Sha256),
            Err(Error::Malformed)
        ));
    }

    /// An entry's extension is refused as an entry's, with its identifier,
    /// and the reason never speaks of an algorithm.
    #[test]
    fn unsupported_entry_extensions_say_where_and_which() {
        for (id, critical) in [
            (straumr_crypto::oid!(2, 5, 29, 99), true),
            (oid::CERTIFICATE_ISSUER, true),
            (oid::CERTIFICATE_ISSUER, false),
        ] {
            let error = with_entry_extension(&ext(id, critical, &[0x05, 0x00])).unwrap_err();
            let CrlError::UnsupportedEntryExtension(extension) = &error else {
                panic!("{error:?}");
            };
            assert_eq!(extension.oid(), id);
            assert_eq!(alloc::format!("{error}"), "unsupported CRL entry extension");
        }
        for ignored in [straumr_crypto::oid!(2, 5, 29, 99), oid::INVALIDITY_DATE] {
            with_entry_extension(&ext(ignored, false, &[0x05, 0x00])).unwrap();
        }
    }

    #[test]
    fn extensions_with_identifiers_of_any_size() {
        for id in oid::of_any_size() {
            let of = |critical| ext(id.as_oid(), critical, &[0x05, 0x00]);
            CertificateRevocationList::from_der(crl_der_with_extensions(&of(false))).unwrap();
            with_entry_extension(&of(false)).unwrap();
            let refused = UnsupportedExtension(id.clone());
            assert_eq!(
                CertificateRevocationList::from_der(crl_der_with_extensions(&of(true))),
                Err(CrlError::UnsupportedExtension(refused.clone()))
            );
            assert_eq!(
                with_entry_extension(&of(true)),
                Err(CrlError::UnsupportedEntryExtension(refused))
            );
            let twice = [of(false), of(false)].concat();
            assert!(CertificateRevocationList::from_der(crl_der_with_extensions(&twice)).is_err());
        }
    }

    /// The top-level extension block is walked (with a quadratic
    /// duplicate scan) before any signature is checked, from bytes a TLS peer
    /// can staple. Cap the count.
    #[test]
    fn rejects_absurd_top_level_extension_count() {
        let mut exts = Vec::new();
        // Distinct, non-critical, unrecognized OIDs - individually harmless.
        for i in 0..(MAX_CRL_EXTENSIONS as u128 + 1) {
            exts.extend_from_slice(&ext(
                OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, i])
                    .unwrap()
                    .as_oid(),
                false,
                &[0x05, 0x00],
            ));
        }
        let too_many = CrlError::Invalid(Error::LimitExceeded(ParseLimit::Extensions));
        let der = crl_der_with_extensions(&exts);
        assert_eq!(
            CertificateRevocationList::from_der(der).err(),
            Some(too_many.clone())
        );
        assert_eq!(with_entry_extension(&exts).err(), Some(too_many));
    }

    #[test]
    fn accepts_known_noncritical_crl_extensions() {
        // cRLNumber (2.5.29.20) + authorityKeyIdentifier (2.5.29.35), both
        // non-critical, are recognized and accepted.
        let crl_number = ext(
            straumr_crypto::oid!(2, 5, 29, 20),
            false,
            &encode_integer(&[0x2a]),
        );
        let aki = ext(
            straumr_crypto::oid!(2, 5, 29, 35),
            false,
            &encode_sequence(&[]),
        );
        let der = crl_der_with_extensions(&[crl_number, aki].concat());
        let crl = CertificateRevocationList::from_der(der).expect("known exts accepted");
        // And the parsed CRL still behaves normally.
        assert!(crl.entries().unwrap().is_empty());
        assert_eq!(crl.crl_number().unwrap(), Some(alloc::vec![0x2a]));
    }

    /// `CrlBuilder::crl_number` emits a non-critical `cRLNumber`
    /// (RFC 5280 §5.2.3) that survives sign → parse → verify, alongside the
    /// revoked entries; a CRL built without a call carries 1.
    #[test]
    fn builder_emits_crl_number() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        for (number, magnitude) in [
            (0u64, alloc::vec![0x00u8]),
            (0x2a, alloc::vec![0x2a]),
            (0x80, alloc::vec![0x80]),
            (0x1_0000, alloc::vec![0x01, 0x00, 0x00]),
            (u64::MAX, alloc::vec![0xff; 8]),
        ] {
            let mut b = CrlBuilder::new(
                &dn,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2026, 12, 31, 0, 0, 0),
            )
            .unwrap();
            b.crl_number(number);
            b.revoke(&[0x07], Time::utc(2026, 2, 1, 0, 0, 0), None);
            let crl = b.sign(&signer).unwrap();
            // Re-parse from DER (runs `validate_extensions`) and verify.
            let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
            parsed.verify_signature_with(&signer.public_key()).unwrap();
            assert_eq!(parsed.crl_number().unwrap(), Some(magnitude));
            assert!(parsed.contains_serial(&SerialNumber::from_magnitude(&[0x07])));
            assert_eq!(parsed.entries().unwrap().len(), 1);
        }

        // The two-phase path carries it too, and a later call replaces the
        // earlier value.
        let mut b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.crl_number(1).crl_number(5);
        let prepared = b.prepare(SignatureAlgId::RsaPkcs1Sha256).unwrap();
        let sig = signer.sign(prepared.tbs()).unwrap();
        let crl = prepared.finish(&sig).unwrap();
        let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
        assert_eq!(parsed.crl_number().unwrap(), Some(alloc::vec![0x05]));

        // No number set → the builder's conformant default of 1.
        let crl = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        assert_eq!(crl.crl_number().unwrap(), Some(alloc::vec![0x01]));
    }

    #[test]
    fn rejects_critical_crl_number() {
        // cRLNumber MUST be non-critical (RFC 5280 §5.2.3): a critical instance
        // is malformed.
        let der = crl_der_with_extensions(&ext(
            straumr_crypto::oid!(2, 5, 29, 20),
            true,
            &encode_integer(&[0x01]),
        ));
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed))
        ));
    }

    #[test]
    fn empty_crl_has_no_entries() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let until = Time::utc(2099, 1, 1, 0, 0, 0);
        let b = || CrlBuilder::new(&dn, Time::utc(2026, 1, 1, 0, 0, 0), until.clone()).unwrap();
        for (b, next) in [(b(), Some(until.clone())), (b().undated(), None)] {
            let crl = b.sign(&signer).unwrap();
            assert!(crl.entries().unwrap().is_empty());
            assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x42])));
            assert_eq!(crl.next_update(), next);
        }
    }

    /// A list that ends before it begins is never current, so it says nothing. One that
    /// ends as it begins is, once.
    #[test]
    fn a_crl_does_not_end_before_it_begins() {
        let begins = Time::utc(2026, 1, 1, 0, 0, 0);
        for (ends, expected) in [
            (Time::utc(2025, 12, 31, 23, 59, 59), Err(Error::Malformed)),
            (begins.clone(), Ok(())),
        ] {
            let built = CrlBuilder::new(&issuer_dn(), begins.clone(), ends.clone());
            assert_eq!(built.map(drop), expected);
            let next = ends.to_der_choice().unwrap();
            let read = CertificateRevocationList::from_der(crl_der_with_splices(&next, &[], &[]));
            assert_eq!(read.map(drop), expected.map_err(CrlError::Invalid));
        }
    }

    #[test]
    fn a_crl_is_signed() {
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let prepared = CrlBuilder::new(&issuer_dn(), from.clone(), from)
            .unwrap()
            .prepare(SignatureAlgId::RsaPkcs1Sha256)
            .unwrap();
        let (tbs, algorithm) = (prepared.tbs.clone(), prepared.algid.clone());
        assert!(prepared.finish(&[]).is_err());
        let unsigned = encode_sequence(&[tbs, algorithm, encode_bit_string(&[])].concat());
        assert_eq!(
            CertificateRevocationList::from_der(unsigned),
            Err(CrlError::Invalid(Error::Malformed))
        );
    }

    /// A list that nobody could read, or that is nobody's, is not begun.
    #[test]
    fn a_crl_has_an_issuer_that_can_be_read() {
        let new = |issuer: &dyn ToName| {
            CrlBuilder::new(
                issuer,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Time::utc(2099, 1, 1, 0, 0, 0),
            )
            .map(drop)
        };
        assert_eq!(new(&issuer_dn()), Ok(()));
        assert_eq!(new(&issuer_dn().to_name().unwrap()), Ok(()));
        assert_eq!(new(&DistinguishedName::new()), Err(Error::Malformed));
        assert_eq!(
            new(&DistinguishedName::common_name("two\nlines")),
            Err(Error::Malformed)
        );
        let blank = DistinguishedName::common_name(" ").to_der();
        let blank = Name::from_der(&blank).unwrap();
        assert_eq!(new(&blank), Err(Error::Malformed));
    }
}
