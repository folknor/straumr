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

use super::extension::{ExtensionRef, Extensions};
use super::fault::{ExtensionsField, NameField, NameRule, TimeField};
use super::signed::{Envelope, KeptSignature, Signed, place};
use super::time::read_time;
use super::{
    CertSigner, CrlNumber, Error, Fault, Name, SerialNumber, SignatureAlgId, Time, ToName,
    UnsupportedExtension, oid,
};
use crate::signature_registry::SignaturePolicy;
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, encode_bit_string, encode_context,
    encode_integer, encode_sequence, pem_decode, pem_encode, tag,
};
use straumr_crypto::keys::AnyPublicKey;

const PEM_LABEL: PemLabel = PemLabel::X509Crl;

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
    /// `None` for values outside the set defined in
    /// RFC 5280 §5.3.1 (value 7 is reserved; values ≥ 11 are unassigned).
    /// Callers that want a permissive mapping can `.unwrap_or(Unspecified)`
    /// explicitly.
    pub fn from_u8
}

impl CrlReason {
    /// Reads the ENUMERATED that comes next in `reader`.
    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_u8(reader.read_enumerated()?).ok_or(Error::Malformed(Fault::RevocationReason))
    }

    /// RFC 5280 §5.3.1 reserves removeFromCRL for a change to a base CRL.
    fn in_complete_crl(self) -> Result<Self, Error> {
        match self {
            Self::RemoveFromCRL => Err(Error::Malformed(Fault::RemoveFromCrl)),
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
    /// The signature's algorithm is not the same inside what is signed and beside it (RFC
    /// 5280 §5.1.1.2).
    AlgorithmMismatch,
    /// The name of its issuer is empty or cannot be read, so nobody can tell which
    /// certificates it is about.
    Issuer(Error),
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
            Self::AlgorithmMismatch => {
                f.write_str("the CRL names two different signature algorithms")
            }
            Self::Issuer(_) => f.write_str("the CRL has no issuer that can be read"),
            Self::UnsupportedExtension(_) => f.write_str("unsupported CRL extension"),
            Self::UnsupportedEntryExtension(_) => f.write_str("unsupported CRL entry extension"),
        }
    }
}

impl core::error::Error for CrlError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(e) | Self::Issuer(e) => Some(e),
            Self::AlgorithmMismatch
            | Self::UnsupportedExtension(_)
            | Self::UnsupportedEntryExtension(_) => None,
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

/// A signed, DER-encoded X.509 v2 CRL. All of it is parsed and checked
/// once, when the value is made: a CRL with a part that cannot be read, or that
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
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    signed: KeptSignature,
    number: Result<Option<CrlNumber>, Error>,
    der: Vec<u8>,
    /// Where in `der` the contents of `revokedCertificates` lie.
    entries: Range<usize>,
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
    crl_number: Option<CrlNumber>,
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
        let issuer = issuer.to_field(NameField::Issuer)?;
        if issuer.is_empty() {
            return Err(NameField::Issuer.breaks(NameRule::Empty));
        }
        issuer.check_for_signing(NameField::Issuer)?;
        check_window(&this_update, Some(&next_update))?;
        Ok(CrlBuilder {
            issuer,
            this_update,
            next_update: Some(next_update),
            entries: Vec::new(),
            crl_number: Some(1.into()),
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
    /// Signing and preparation refuse numbers wider than 159 bits.
    pub fn crl_number(&mut self, number: CrlNumber) -> &mut Self {
        self.crl_number = Some(number);
        self
    }

    /// Lists an existing serial, even one too wide to issue here.
    /// Signing and preparation reject [`CrlReason::RemoveFromCRL`]
    /// because the builder produces complete CRLs.
    pub fn revoke(
        &mut self,
        serial: SerialNumber,
        revocation_date: Time,
        reason: Option<CrlReason>,
    ) -> &mut Self {
        self.entries.push(RevokedCertificate {
            serial,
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
            self.crl_number.as_ref(),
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
            self.crl_number.as_ref(),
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
        Err(Error::Malformed(Fault::CrlWindow))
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
    let rdate = entry
        .revocation_date
        .to_der_choice(TimeField::RevocationDate)?;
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
    crl_number: Option<&CrlNumber>,
    algid: &[u8],
) -> Result<Vec<u8>, Error> {
    // A serial listed twice makes a CRL no parser here accepts: refused
    // before anything is signed.
    let mut serials: Vec<&[u8]> = entries.iter().map(|e| e.serial.magnitude()).collect();
    serials.sort_unstable();
    if serials.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Malformed(Fault::CrlDuplicateSerial));
    }
    let mut body = Vec::new();
    // version = v2 (1) - required when extensions or v2 fields are present.
    body.extend_from_slice(&encode_integer(&[1]));
    body.extend_from_slice(algid);
    body.extend_from_slice(issuer_der);
    body.extend_from_slice(&this_update.to_der_choice(TimeField::ThisUpdate)?);
    if let Some(n) = next_update {
        body.extend_from_slice(&n.to_der_choice(TimeField::NextUpdate)?);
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
        if !number.issuable() {
            return Err(Error::Malformed(Fault::CrlNumberTooWide));
        }
        let exts = super::extension::encode_extensions(&[crl_number_extension(number.magnitude())]);
        body.extend_from_slice(&encode_context(0, &exts));
    }
    Ok(encode_sequence(&body))
}

/// All of a CRL, read in one pass. There is no other reader of one.
struct Frame<'a> {
    signed: Signed<'a>,
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    /// The contents of `revokedCertificates`, empty if there is none.
    entries: &'a [u8],
    /// The magnitudes of the serial numbers in the entries, in their order.
    serials: Vec<&'a [u8]>,
    number: Result<Option<CrlNumber>, Error>,
}

impl<'a> Frame<'a> {
    fn read(der: &'a [u8]) -> Result<Self, CrlError> {
        let signed = Envelope::from_der(der)?.signed()?;
        let mut seq = Reader::only_sequence(signed.tbs())?;
        // RFC 5280 §5.1.2.1: absent, or v2 (1). There is no encoding of v1.
        let has_version = seq.peek_tag() == Some(tag::INTEGER);
        if has_version && seq.read_integer_bytes()? != [1] {
            return Err(Error::Malformed(Fault::CrlVersion).into());
        }
        // RFC 5280 §5.1.1.2: both MUST be the same, parameters included. Which of them is
        // weak would otherwise be up to whoever changed the one that is not signed.
        if AlgorithmIdentifier::read(&mut seq)? != signed.raw_algorithm() {
            return Err(CrlError::AlgorithmMismatch);
        }
        // Whoever has the list goes by its issuer to say which certificates it is about.
        let issuer = Name::decode(NameField::Issuer, &mut seq).map_err(CrlError::Issuer)?;
        if issuer.is_empty() {
            return Err(CrlError::Issuer(NameField::Issuer.breaks(NameRule::Empty)));
        }
        let this_update = read_time(TimeField::ThisUpdate, &mut seq)?;
        let next_update = match seq.peek_tag() {
            Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => {
                Some(read_time(TimeField::NextUpdate, &mut seq)?)
            }
            _ => None,
        };
        check_window(&this_update, next_update.as_ref())?;
        // Present and empty is read like absent, although RFC 5280 §5.1.2.6 says that the
        // field MUST be absent then. The ASN.1 has no lower bound on this list, unlike on
        // `Extensions`, so nobody can read anything else out of it, and there are issuers
        // that write it, such as those on `CreateCRL` of older releases of Go.
        let entries = if seq.peek_tag() == Some(tag::SEQUENCE) {
            seq.read_tlv(tag::SEQUENCE)?
        } else {
            &[]
        };
        let mut serials = Vec::new();
        let mut has_extensions = false;
        let mut rest = Reader::new(entries);
        while !rest.is_empty() {
            let entry = Entry::read(&mut rest)?;
            has_extensions |= entry.has_extensions;
            serials.push(entry.magnitude);
        }
        let extensions = Extensions::read_last_field(ExtensionsField::Crl, seq, 0)?;
        has_extensions |= !extensions.is_empty();
        // RFC 5280 §5.1.2.1: with extensions the version MUST be there. To a reader that
        // goes by the version there are none in this list, and a critical one is no matter.
        if has_extensions && !has_version {
            return Err(Error::Malformed(Fault::CrlExtensionsVersion).into());
        }
        Ok(Self {
            signed,
            issuer,
            this_update,
            next_update,
            entries,
            serials,
            number: read_crl_extensions(extensions)?,
        })
    }
}

/// One of the `revokedCertificates`.
struct Entry<'a> {
    /// Of the serial number, without a sign pad.
    magnitude: &'a [u8],
    revocation_date: Time,
    reason: Option<CrlReason>,
    has_extensions: bool,
}

impl<'a> Entry<'a> {
    fn read(list: &mut Reader<'a>) -> Result<Self, CrlError> {
        let mut entry = list.read_sequence()?;
        // Minimal DER, so one sign pad at most, as SerialNumber::read.
        let body = entry.read_unsigned_integer_bytes()?;
        let magnitude = SerialNumber::without_sign_pad(body);
        let revocation_date = read_time(TimeField::RevocationDate, &mut entry)?;
        let extensions = if entry.is_empty() {
            Extensions::default()
        } else {
            Extensions::read(ExtensionsField::CrlEntry, &mut entry)?
        };
        entry.finish()?;
        let mut reason = None;
        for ExtensionRef {
            id,
            critical,
            value,
            ..
        } in extensions.iter()
        {
            if id == oid::CERTIFICATE_ISSUER {
                // Indirect CRLs are not supported; refuse the entry
                // rather than mis-attribute it to the CRL issuer.
                return Err(CrlError::UnsupportedEntryExtension(id.into()));
            } else if id == oid::CRL_REASON_CODE || id == oid::INVALIDITY_DATE {
                // RFC 5280 §§5.3.1, 5.3.2: these are non-critical. The date is a hint.
                if critical {
                    let fault = if id == oid::CRL_REASON_CODE {
                        Fault::CriticalReason
                    } else {
                        Fault::CriticalInvalidityDate
                    };
                    return Err(Error::Malformed(fault).into());
                }
                if id == oid::CRL_REASON_CODE {
                    let mut value = Reader::new(value);
                    let code = CrlReason::read(&mut value)?;
                    value.finish()?;
                    reason = Some(code.in_complete_crl()?);
                }
            } else if critical {
                // RFC 5280 §5.3: an unrecognized *critical* entry
                // extension MUST cause rejection. Fail closed.
                return Err(CrlError::UnsupportedEntryExtension(id.into()));
            }
            // Unrecognized non-critical entry extensions: ignored.
        }
        Ok(Self {
            magnitude,
            revocation_date,
            reason,
            has_extensions: !extensions.is_empty(),
        })
    }

    fn read_again(list: &mut Reader<'a>) -> Self {
        Self::read(list).expect("every entry is read when the CRL is made")
    }
}

/// Vets the top-level `crlExtensions` (RFC 5280 §5.2), failing closed exactly as the
/// certificate parser does for certificate extensions, and gives the `cRLNumber`:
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
/// * `cRLNumber` (2.5.29.20) and `authorityKeyIdentifier` (2.5.29.35) are
///   recognized; per RFC 5280 they MUST be non-critical, so a critical
///   instance is rejected.
fn read_crl_extensions(
    extensions: Extensions<'_>,
) -> Result<Result<Option<CrlNumber>, Error>, CrlError> {
    let mut number = Ok(None);
    for ExtensionRef {
        id,
        critical,
        value,
        ..
    } in extensions.iter()
    {
        if id == oid::DELTA_CRL_INDICATOR || id == oid::ISSUING_DISTRIBUTION_POINT {
            // Delta CRLs are not supported; refuse regardless of the
            // critical flag (the RFC requires it to be critical anyway).
            //
            // We do not evaluate the IDP scoping fields (onlySomeReasons,
            // onlyContainsUserCerts / onlyContainsCACerts, indirectCRL),
            // so we cannot know what this CRL actually covers - yet the
            // validator treats a CRL as authoritative for everything its
            // issuer signed. A non-critical IDP is just as scope-narrowing
            // as a critical one: honouring a CRL scoped
            // `onlyContainsCACerts` as if it covered end-entity certs
            // turns a legitimately absent serial into "not revoked".
            return Err(CrlError::UnsupportedExtension(id.into()));
        } else if id == oid::CRL_NUMBER || id == oid::AUTHORITY_KEY_IDENTIFIER {
            // Recognized informational extensions. RFC 5280 mandates these
            // be non-critical; a critical instance is malformed.
            if critical {
                let fault = if id == oid::CRL_NUMBER {
                    Fault::CriticalCrlNumber
                } else {
                    Fault::CriticalAuthorityKeyIdentifier
                };
                return Err(Error::Malformed(fault).into());
            }
            if id == oid::CRL_NUMBER {
                // A bad number disqualifies the list at policy evaluation.
                // Keep checking all later extensions even in that case.
                number = read_number(value).map(Some);
            }
        } else if critical {
            // RFC 5280 §5.2: an unrecognized critical extension MUST cause
            // the CRL to be rejected.
            return Err(CrlError::UnsupportedExtension(id.into()));
        }
        // Unrecognized non-critical extensions are ignored.
    }
    Ok(number)
}

fn read_number(value: &[u8]) -> Result<CrlNumber, Error> {
    let mut r = Reader::new(value);
    let n = r.read_unsigned_integer_bytes()?;
    r.finish()?;
    Ok(CrlNumber::from_magnitude(n))
}

impl CertificateRevocationList {
    /// Reads all of a CRL. It is refused, as a certificate would be, for anything that is
    /// not strict DER or left over, for an extension that is there twice, and for more than
    /// 64 extensions in one list. So it is if
    ///
    /// * it is not signed, or the signature's algorithm is not the same inside and outside
    ///   ([`CrlError::AlgorithmMismatch`]). One that this crate does not know is no matter
    ///   before [`signature_algorithm`](Self::signature_algorithm) is asked for;
    /// * its issuer cannot be read or is empty ([`CrlError::Issuer`]);
    /// * `nextUpdate` is before `thisUpdate`;
    /// * it lists a serial number twice;
    /// * it has extensions, in an entry or for itself, and no version;
    /// * a `cRLNumber`, `authorityKeyIdentifier`, `cRLReason` or `invalidityDate` is critical;
    /// * another critical extension is there that this crate does not know, or, critical or
    ///   not, one that makes the list more or less than a complete CRL of its issuer
    ///   ([`CrlError::UnsupportedExtension`] and [`CrlError::UnsupportedEntryExtension`] say
    ///   which). Other extensions that are not critical are ignored.
    pub fn from_der(der: Vec<u8>) -> Result<Self, CrlError> {
        let Frame {
            signed,
            issuer,
            this_update,
            next_update,
            entries,
            mut serials,
            number,
        } = Frame::read(&der)?;
        // Compared by magnitude, as the lookups are. A serial listed twice
        // is malformed: the two entries can disagree on date and reason, a
        // differential on a signed object (CA/Browser Forum servercert issue
        // 589; rustls-webpki and x509-limbo reject it too).
        serials.sort_unstable();
        if serials.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Malformed(Fault::CrlDuplicateSerial).into());
        }
        let listed = Listed {
            issuer,
            this_update,
            next_update,
            signed: KeptSignature::of(&der, signed),
            number,
            entries: place(&der, entries),
            serials: serials.iter().map(|serial| place(&der, serial)).collect(),
            der,
        };
        Ok(CertificateRevocationList(Arc::new(listed)))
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

    /// The CRL issuer, which is not empty.
    pub fn issuer(&self) -> &Name {
        &self.0.issuer
    }

    /// `thisUpdate`.
    pub fn this_update(&self) -> Time {
        self.0.this_update
    }

    /// `nextUpdate`, if present. RFC 5280 §5.1.2.5 requires it. To the chain
    /// validator a list without one can revoke a certificate, and never says
    /// that one is not revoked.
    pub fn next_update(&self) -> Option<Time> {
        self.0.next_update
    }

    /// The OID of the CRL's outer `signatureAlgorithm` field,
    /// parameters ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.0.signed.algorithm_oid()
    }

    /// The CRL's outer `signatureAlgorithm` - OID plus the parameters that
    /// select the verifier (the `RSASSA-PSS-params` of an `id-RSASSA-PSS`
    /// signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> Result<super::SignatureAlgorithmIdentifier<'_>, Error> {
        self.0.signed.algorithm()
    }

    /// Verifies the CRL signature against `issuer_key`, dispatching on the
    /// CRL's `signatureAlgorithm` through the signature registry. It is the same as the one
    /// inside, or there would be no such CRL.
    ///
    /// This checks the signature without a strength policy. The registry
    /// includes RSA with SHA-1. Use
    /// [`verify_signature_with_policy`](Self::verify_signature_with_policy)
    /// or apply your own algorithm and key-size rules.
    pub fn verify_signature_with(&self, issuer_key: &AnyPublicKey) -> Result<(), Error> {
        self.0.signed.within(&self.0.der).verify(issuer_key)
    }

    /// [`verify_signature_with`](Self::verify_signature_with) for what `policy` permits. A
    /// signature or a key that it does not permit is [`Error::DisallowedAlgorithm`] or
    /// [`Error::DisallowedKey`], and is not checked. This is about the signature alone: whether
    /// the list is current and its issuer may sign one is for the caller, or for a
    /// [`CrlStore`](crate::tls::CrlStore) in a verification.
    pub fn verify_signature_with_policy(
        &self,
        issuer_key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), Error> {
        let signature = self.0.signed.within(&self.0.der);
        Ok(signature.verify_with_policy(issuer_key, policy)?)
    }

    /// The unsigned list number, including values wider than this crate issues.
    /// An absent extension gives `None` and a malformed number gives an error.
    pub fn crl_number(&self) -> Result<Option<&CrlNumber>, Error> {
        self.0.number.as_ref().map(Option::as_ref).map_err(|e| *e)
    }

    /// The `revokedCertificates` entries, in the order the CRL lists them;
    /// empty if the field is absent. This decodes them all, and
    /// [`contains_serial`](Self::contains_serial) does without.
    pub fn entries(&self) -> Vec<RevokedCertificate> {
        let mut out = Vec::with_capacity(self.0.serials.len());
        let mut rest = Reader::new(&self.0.der[self.0.entries.clone()]);
        while !rest.is_empty() {
            let entry = Entry::read_again(&mut rest);
            out.push(RevokedCertificate {
                serial: SerialNumber::from_magnitude(entry.magnitude),
                revocation_date: entry.revocation_date,
                reason: entry.reason,
            });
        }
        out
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
    use crate::x509::fault::{ExtensionsRule, TimeRule};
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
            SerialNumber::from_magnitude(&[0x01]),
            Time::utc(2026, 2, 1, 0, 0, 0),
            Some(CrlReason::KeyCompromise),
        );
        b.revoke(
            SerialNumber::from_magnitude(&[0x02, 0x03]),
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

        // Issuer / dates.
        assert_eq!(*crl.issuer(), dn.to_name().unwrap());
        assert_eq!(crl.this_update(), Time::utc(2026, 1, 1, 0, 0, 0));
        assert_eq!(crl.next_update().unwrap(), Time::utc(2026, 12, 31, 0, 0, 0));

        // Entries decode the way we encoded.
        let entries = crl.entries();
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
            b.revoke(
                SerialNumber::from_magnitude(&[0x01]),
                Time::utc(2026, 2, 1, 0, 0, 0),
                None,
            );
            b
        };
        let rsa_form = AnyPublicKey::Rsa(key.public_key().clone());
        for (hash, alg_id) in [
            (
                straumr_crypto::hash::HashId::Sha256,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha256),
            ),
            (
                straumr_crypto::hash::HashId::Sha384,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha384),
            ),
            (
                straumr_crypto::hash::HashId::Sha512,
                SignatureAlgId::RsaPss(straumr_crypto::hash::HashId::Sha512),
            ),
        ] {
            let signer = CertSigner::RsaPss(&key, hash);
            let crl = build().sign(&signer).unwrap();
            let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash));
            assert_eq!(crl.signature_algorithm().unwrap(), want);
            assert_eq!(crl.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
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
                SerialNumber::from_magnitude(&[0x01]),
                Time::utc(2026, 2, 1, 0, 0, 0),
                Some(CrlReason::KeyCompromise),
            );
            b
        };

        // One-shot, in-process signing.
        let one_shot = build().sign(&signer).unwrap();

        // Two-phase: the "HSM" is the same in-process key, but invoked only on
        // the prepared TBS bytes - no key was handed to the builder.
        let prepared = build()
            .prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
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

    /// What the policy does not permit is not checked, and says so. Whoever signed is another
    /// question.
    #[test]
    fn a_policy_refuses_before_the_signature_is_checked() {
        use crate::signature_registry::AlgorithmId;
        let (key_a, key_b) = (rsa_a(), rsa_b());
        let keys = [&key_a, &key_b].map(|key| CertSigner::Rsa(key).public_key());
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let crl = CrlBuilder::new(&issuer_dn(), from, Time::utc(2099, 1, 1, 0, 0, 0))
            .unwrap()
            .sign(&CertSigner::Rsa(&key_a))
            .unwrap();
        let modern = SignaturePolicy::modern();
        crl.verify_signature_with_policy(&keys[0], &modern).unwrap();
        let not_by_it = crl.verify_signature_with_policy(&keys[1], &modern);
        assert!(matches!(not_by_it, Err(Error::Rsa(_))), "{not_by_it:?}");
        for (policy, refusal) in [
            (
                SignaturePolicy::empty().permit(AlgorithmId::EcdsaP384Sha384),
                Error::DisallowedAlgorithm,
            ),
            (modern.with_min_rsa_bits(4096), Error::DisallowedKey),
        ] {
            for key in &keys {
                assert_eq!(crl.verify_signature_with_policy(key, &policy), Err(refusal));
            }
        }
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
        b.revoke(
            SerialNumber::from_magnitude(&[0x05]),
            Time::utc(2026, 1, 2, 0, 0, 0),
            None,
        );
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
        // would technically verify - but there never is such a CRL.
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
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::AlgorithmMismatch)
        );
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
            b.revoke(SerialNumber::from_magnitude(&[0x05]), at, None)
                .revoke(SerialNumber::from_magnitude(second), at, None);
            assert!(matches!(
                b.sign(&CertSigner::Rsa(&key)),
                Err(CrlError::Invalid(Error::Malformed(
                    Fault::CrlDuplicateSerial
                )))
            ));
        }
        let mut b = CrlBuilder::new(
            &issuer_dn(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(SerialNumber::from_magnitude(&[0x05]), at, None)
            .revoke(SerialNumber::from_magnitude(&[0x00, 0x05]), at, None);
        assert!(matches!(
            b.prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256
            ))
            .map(drop),
            Err(Error::Malformed(Fault::CrlDuplicateSerial))
        ));
    }

    /// A CRL as a peer may send it, unsigned (nothing here verifies), with
    /// these INTEGER bodies as its serials, in this order.
    fn wire_crl(serials: &[&[u8]]) -> Vec<u8> {
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let rdate = Time::utc(2026, 1, 2, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap();
        let mut list = Vec::new();
        for body in serials {
            let entry = [encode_tlv(0x02, body), rdate.clone()].concat();
            list.extend_from_slice(&encode_sequence(&entry));
        }
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&encode_integer(&[1]));
        tbs.extend_from_slice(&algid);
        tbs.extend_from_slice(&issuer_dn().to_der());
        tbs.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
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

    /// A serial number is the shortest INTEGER for it and not negative, however wide.
    #[test]
    fn a_received_serial_is_minimal_and_unsigned() {
        let read = |body: &[u8]| CertificateRevocationList::from_der(wire_crl(&[body]));
        let malformed = Error::Der(straumr_crypto::der::Error::Malformed);
        for body in [&[][..], &[0x80], &[0xff, 0x7f], &[0, 0x7f], &[0, 0]] {
            assert_eq!(read(body), Err(CrlError::Invalid(malformed)), "{body:02x?}");
        }
        for body in [&[0][..], &[0x7f], &[0, 0x80], &[0x7f; 40]] {
            let serial = SerialNumber::from_magnitude(body);
            assert!(read(body).unwrap().contains_serial(&serial), "{body:02x?}");
        }
    }

    /// The same serial in two rows apart, as received: refused when made.
    #[test]
    fn a_received_serial_listed_twice_is_refused() {
        let wire: [&[u8]; 4] = [&[0x05], &[0x01], &[0x00, 0x90], &[0x05]];
        assert!(matches!(
            CertificateRevocationList::from_der(wire_crl(&wire)),
            Err(CrlError::Invalid(Error::Malformed(
                Fault::CrlDuplicateSerial
            )))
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
        body.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
        let tbs = encode_sequence(&body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // Fail closed at the boundary.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed(Fault::CrlVersion)))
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
        let rdate = Time::utc(2026, 1, 2, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap();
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
        tbs_body.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
        tbs_body.extend_from_slice(&revoked_seq);
        let tbs = encode_sequence(&tbs_body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // Refused when the CRL is made: the entries are checked there.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed(Fault::RevocationReason)))
        ));
    }

    /// `entries()` used to be last-write-wins on a repeated `cRLReason`
    /// and never called `finish()` on the entry or extension SEQUENCEs - a
    /// parser differential on a *signed* object, and inconsistent with the
    /// strict duplicate rejection in the top-level block. Two implementations
    /// must not disagree on the revocation reason carried by the same DER.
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
        entry.extend_from_slice(
            &Time::utc(2026, 1, 2, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
        entry.extend_from_slice(&exts);
        let revoked_seq = encode_sequence(&encode_sequence(&entry));

        let mut tbs_body = encode_integer(&[1]);
        tbs_body.extend_from_slice(&algid);
        tbs_body.extend_from_slice(&dn.to_der());
        tbs_body.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
        tbs_body.extend_from_slice(&revoked_seq);
        let tbs = encode_sequence(&tbs_body);
        let sig = signer.sign(&tbs).unwrap();
        let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

        // Refused when the CRL is made: the entries are checked there.
        assert!(matches!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::Invalid(Error::Malformed(Fault::Extensions(
                ExtensionsField::CrlEntry,
                ExtensionsRule::Duplicate
            ))))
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
        tbs_body.extend_from_slice(
            &Time::utc(2026, 1, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap(),
        );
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

    /// Regression: the reader treated any tag other than `[0]`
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
            Err(CrlError::UnsupportedExtension(
                straumr_crypto::oid!(2, 5, 29, 99).into()
            ))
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
                        Error::Malformed(Fault::Extensions(
                            ExtensionsField::Crl,
                            ExtensionsRule::Unexpected
                        )) | Error::Der(straumr_crypto::der::Error::TrailingData)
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
            Err(CrlError::UnsupportedExtension(
                straumr_crypto::oid!(2, 5, 29, 99).into()
            ))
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
            Err(CrlError::UnsupportedExtension(
                oid::DELTA_CRL_INDICATOR.into()
            ))
        );
    }

    #[test]
    fn rejects_critical_issuing_distribution_point() {
        // A critical IDP narrows scope in ways we don't evaluate → fail closed.
        let idp = encode_sequence(&[]); // empty IssuingDistributionPoint SEQUENCE
        let der = crl_der_with_extensions(&ext(straumr_crypto::oid!(2, 5, 29, 28), true, &idp));
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::UnsupportedExtension(
                oid::ISSUING_DISTRIBUTION_POINT.into()
            ))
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
            Err(CrlError::UnsupportedExtension(
                oid::ISSUING_DISTRIBUTION_POINT.into()
            ))
        );
    }

    fn with_entry_extension(ext: &[u8]) -> Result<CertificateRevocationList, CrlError> {
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let date = |month| {
            Time::utc(2026, month, 1, 0, 0, 0)
                .to_der_choice(TimeField::Time)
                .unwrap()
        };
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

    /// Each date and the issuer by its own name, in what is read and in what is written.
    #[test]
    fn a_broken_field_of_a_crl_is_named() {
        use TimeField::{NextUpdate, RevocationDate, ThisUpdate};
        let algid = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let good = Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap();
        let bad = encode_tlv(tag::UTC_TIME, b"261301000000Z");
        let read = |issuer: &DistinguishedName, broken: Option<TimeField>| {
            let date = |field| if broken == Some(field) { &bad } else { &good };
            let entry = [encode_integer(&[7]), date(RevocationDate).clone()].concat();
            let tbs = [
                encode_integer(&[1]),
                algid.clone(),
                issuer.to_der(),
                date(ThisUpdate).clone(),
                date(NextUpdate).clone(),
                encode_sequence(&encode_sequence(&entry)),
            ];
            let tbs = encode_sequence(&tbs.concat());
            let crl = [tbs, algid.clone(), encode_bit_string(&[0])].concat();
            CertificateRevocationList::from_der(encode_sequence(&crl)).map(drop)
        };
        assert_eq!(read(&issuer_dn(), None), Ok(()));
        for (issuer, rule) in [
            (DistinguishedName::new(), NameRule::Empty),
            (DistinguishedName::common_name("\n"), NameRule::Control),
        ] {
            let refused = CrlError::Issuer(NameField::Issuer.breaks(rule));
            assert_eq!(read(&issuer, None), Err(refused));
        }

        let from = Time::from_unix(0);
        let late = Time::from_unix(Time::LAST_UTC_SECOND + 1);
        let write = |this_update, next_update, date| {
            let mut list = CrlBuilder::new(&issuer_dn(), this_update, next_update).unwrap();
            list.revoke(SerialNumber::from_magnitude(&[7]), date, None);
            list.prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .err()
        };
        assert_eq!(write(from, from, from), None);
        for (field, written) in [
            (ThisUpdate, write(late, late, from)),
            (NextUpdate, write(from, late, from)),
            (RevocationDate, write(from, from, late)),
        ] {
            let month = field.breaks(TimeRule::Month);
            assert_eq!(
                read(&issuer_dn(), Some(field)),
                Err(CrlError::Invalid(month))
            );
            assert_eq!(written, Some(field.breaks(TimeRule::Year)));
        }
    }

    #[test]
    fn removal_belongs_only_in_a_delta_crl() {
        let removal = CrlReason::RemoveFromCRL;
        assert_eq!(
            with_entry_extension(&crl_reason_extension(removal).to_der()),
            Err(CrlError::Invalid(Error::Malformed(Fault::RemoveFromCrl)))
        );
        let hold = CrlReason::CertificateHold;
        let crl = with_entry_extension(&crl_reason_extension(hold).to_der()).unwrap();
        assert_eq!(crl.entries()[0].reason, Some(hold));

        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let mut builder =
            CrlBuilder::new(&issuer_dn(), at, Time::utc(2099, 1, 1, 0, 0, 0)).unwrap();
        builder.revoke(SerialNumber::from_magnitude(&[7]), at, Some(removal));
        assert!(matches!(
            builder.prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256
            )),
            Err(Error::Malformed(Fault::RemoveFromCrl))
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

    /// RFC 5280 §§5.3.1 and 5.3.2 have both as non-critical, as §5.2 has the number of the
    /// list and the identifier of its key.
    #[test]
    fn what_is_known_and_never_critical_is_refused_as_critical() {
        let reason = crl_reason_extension(CrlReason::KeyCompromise).value;
        let date = Time::utc(2026, 1, 1, 0, 0, 0)
            .to_generalized_time(TimeField::Time)
            .unwrap();
        for (id, value, fault) in [
            (oid::CRL_REASON_CODE, reason, Fault::CriticalReason),
            (oid::INVALIDITY_DATE, date, Fault::CriticalInvalidityDate),
        ] {
            with_entry_extension(&ext(id, false, &value)).unwrap();
            assert_eq!(
                with_entry_extension(&ext(id, true, &value)),
                Err(CrlError::Invalid(Error::Malformed(fault)))
            );
        }
        let key = encode_sequence(&[]);
        let of = |critical| {
            let extension = ext(oid::AUTHORITY_KEY_IDENTIFIER, critical, &key);
            CertificateRevocationList::from_der(crl_der_with_extensions(&extension))
        };
        of(false).unwrap();
        assert_eq!(
            of(true),
            Err(CrlError::Invalid(Error::Malformed(
                Fault::CriticalAuthorityKeyIdentifier
            )))
        );
    }

    #[test]
    fn extensions_with_identifiers_of_any_size() {
        for id in oid::of_any_size() {
            let of = |critical| ext(id.as_oid(), critical, &[0x05, 0x00]);
            CertificateRevocationList::from_der(crl_der_with_extensions(&of(false))).unwrap();
            with_entry_extension(&of(false)).unwrap();
            let refused = UnsupportedExtension::from(id.as_oid());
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
        assert!(crl.entries().is_empty());
        assert_eq!(crl.crl_number().unwrap(), Some(&CrlNumber::from(0x2a)));
    }

    #[test]
    fn wide_numbers_and_external_serials() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let make =
            || CrlBuilder::new(&issuer_dn(), Time::from_unix(1), Time::from_unix(100)).unwrap();
        let number = CrlNumber::from_magnitude(&[0xff; 19]);
        let next = number.successor();
        assert!(next > number);
        assert_eq!(next.magnitude(), &[&[1][..], &[0; 19]].concat());
        let serial = SerialNumber::from_magnitude(&[0xff; 21]);
        let mut builder = make();
        builder
            .crl_number(next.clone())
            .revoke(serial.clone(), Time::from_unix(1), None);
        let list = builder.sign(&signer).unwrap();
        assert_eq!(list.crl_number(), Ok(Some(&next)));
        assert!(list.contains_serial(&serial));
        assert_eq!(list.entries()[0].serial, serial);
        let wide = CrlNumber::from_magnitude(&[0xff; 20]).successor();
        assert_eq!(wide.magnitude(), &[&[1][..], &[0; 20]].concat());
        assert_eq!(
            read_number(&encode_integer(wide.magnitude())),
            Ok(wide.clone())
        );
        for n in [CrlNumber::from_magnitude(&[0x80; 20]), wide] {
            let mut b = make();
            b.crl_number(n);
            assert!(matches!(
                b.prepare(SignatureAlgId::RsaPkcs1(
                    straumr_crypto::hash::HashId::Sha256
                )),
                Err(Error::Malformed(Fault::CrlNumberTooWide))
            ));
        }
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
            b.crl_number(number.into());
            b.revoke(
                SerialNumber::from_magnitude(&[0x07]),
                Time::utc(2026, 2, 1, 0, 0, 0),
                None,
            );
            let crl = b.sign(&signer).unwrap();
            // Re-parse from DER and verify.
            let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
            parsed.verify_signature_with(&signer.public_key()).unwrap();
            assert_eq!(parsed.crl_number().unwrap().unwrap().magnitude(), magnitude);
            assert!(parsed.contains_serial(&SerialNumber::from_magnitude(&[0x07])));
            assert_eq!(parsed.entries().len(), 1);
        }

        // The two-phase path carries it too, and a later call replaces the
        // earlier value.
        let mut b = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.crl_number(1.into()).crl_number(5.into());
        let prepared = b
            .prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
        let sig = signer.sign(prepared.tbs()).unwrap();
        let crl = prepared.finish(&sig).unwrap();
        let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
        assert_eq!(parsed.crl_number().unwrap(), Some(&CrlNumber::from(0x05)));

        // No number set → the builder's conformant default of 1.
        let crl = CrlBuilder::new(
            &dn,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        assert_eq!(crl.crl_number().unwrap(), Some(&CrlNumber::from(0x01)));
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
            Err(CrlError::Invalid(Error::Malformed(
                Fault::CriticalCrlNumber
            )))
        ));
    }

    #[test]
    fn empty_crl_has_no_entries() {
        let key = rsa_a();
        let signer = CertSigner::Rsa(&key);
        let dn = issuer_dn();
        let until = Time::utc(2099, 1, 1, 0, 0, 0);
        let b = || CrlBuilder::new(&dn, Time::utc(2026, 1, 1, 0, 0, 0), until).unwrap();
        for (b, next) in [(b(), Some(until)), (b().undated(), None)] {
            let crl = b.sign(&signer).unwrap();
            assert!(crl.entries().is_empty());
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
            (
                Time::utc(2025, 12, 31, 23, 59, 59),
                Err(Error::Malformed(Fault::CrlWindow)),
            ),
            (begins, Ok(())),
        ] {
            let built = CrlBuilder::new(&issuer_dn(), begins, ends);
            assert_eq!(built.map(drop), expected);
            let next = ends.to_der_choice(TimeField::Time).unwrap();
            let read = CertificateRevocationList::from_der(crl_der_with_splices(&next, &[], &[]));
            assert_eq!(read.map(drop), expected.map_err(CrlError::Invalid));
        }
    }

    #[test]
    fn a_crl_is_signed() {
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let prepared = CrlBuilder::new(&issuer_dn(), from, from)
            .unwrap()
            .prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
        let (tbs, algorithm) = (prepared.tbs.clone(), prepared.algid.clone());
        assert!(prepared.finish(&[]).is_err());
        let unsigned = encode_sequence(&[tbs, algorithm, encode_bit_string(&[])].concat());
        assert_eq!(
            CertificateRevocationList::from_der(unsigned),
            Err(CrlError::Invalid(Error::Malformed(Fault::EmptySignature)))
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
        assert_eq!(
            new(&DistinguishedName::new()),
            Err(Error::Malformed(Fault::Name(
                NameField::Issuer,
                NameRule::Empty
            )))
        );
        assert_eq!(
            new(&DistinguishedName::common_name("two\nlines")),
            Err(Error::Malformed(Fault::Name(
                NameField::Issuer,
                NameRule::Control
            )))
        );
        let blank = DistinguishedName::common_name(" ").to_der();
        let blank = Name::from_der(&blank).unwrap();
        assert_eq!(
            new(&blank),
            Err(Error::Malformed(Fault::Name(
                NameField::Issuer,
                NameRule::Blank
            )))
        );
    }
}
