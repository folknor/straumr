//! X.509 v2 Certificate Revocation Lists (RFC 5280 §5).
//!
//! A CRL is a signed list of revoked certificate serials, scoped to one
//! issuer. The signer is the same authority that issued the certificates
//! being revoked. Path validation in `tls::pki` looks a certificate up in the lists of a
//! [`crate::tls::pki::CrlStore`] wherever it checks that an issuer signed it, whether that is an
//! anchor or an intermediate. The store says which lists count, and that a path fails if
//! there are lists of an issuer and none of them can be used. An exact pin that is not self-issued relies on
//! no issuer, and no list is asked.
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
#[cfg(test)]
use straumr_crypto::der::encode_bit_string;
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, encode_context, encode_integer,
    encode_sequence, pem_decode, pem_encode, tag,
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
    /// A list admitted for revocation checking must have a number.
    MissingNumber,
    /// The encoded number cannot be read.
    InvalidNumber(Error),
    /// The signature identifier cannot be decoded for verification.
    InvalidAlgorithm(Error),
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
            Self::MissingNumber => f.write_str("the CRL has no number"),
            Self::InvalidNumber(_) => f.write_str("the CRL number is invalid"),
            Self::InvalidAlgorithm(_) => f.write_str("the CRL signature algorithm is invalid"),
            Self::AlgorithmMismatch => {
                f.write_str("the CRL names two different signature algorithms")
            }
            Self::Issuer(_) => f.write_str("the CRL has no issuer that can be read"),
            Self::UnsupportedExtension(_) => f.write_str("unsupported CRL extension"),
            Self::UnsupportedEntryExtension(_) => f.write_str("unsupported CRL entry extension"),
        }
    }
}

impl core::error::Error for CrlError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(e)
            | Self::Issuer(e)
            | Self::InvalidNumber(e)
            | Self::InvalidAlgorithm(e) => Some(e),
            Self::MissingNumber => None,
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

/// A signed DER list with checked structure and unique revoked serials.
/// Inspection preserves absent or invalid numbers and defers decoding the
/// signature parameters. Use [Self::check_admission] before configuration.
/// Cloning shares the DER.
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
    /// The number allocated by the issuer.
    crl_number: CrlNumber,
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
    /// one. Allocate the next number from the issuer's persistent sequence
    /// before construction. Signing and preparation refuse numbers wider
    /// than 159 bits. The issuer coordinates allocation across processes.
    ///
    /// §5.1.2.5 requires a `nextUpdate` as well: by then there is a newer
    /// list, and after it this one counts for nothing any more.
    pub fn new(
        issuer: &dyn ToName,
        crl_number: CrlNumber,
        this_update: Time,
        next_update: Time,
    ) -> Result<Self, Error> {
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
            crl_number,
        })
    }

    /// Leaves `nextUpdate` out, as no CA may.
    #[cfg(test)]
    pub(crate) fn undated(mut self) -> Self {
        self.next_update = None;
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
        // system source: `sign_with_rng` takes another
        self.sign_with_rng(signer, &mut straumr_crypto::rng::OsRng)
    }

    /// Signs the list with a caller-supplied source for signing and blinding.
    pub fn sign_with_rng(
        self,
        signer: &CertSigner<'_>,
        rng: &mut (impl straumr_crypto::rng::RngCore + straumr_crypto::rng::CryptoRng),
    ) -> Result<CertificateRevocationList, CrlError> {
        let prepared = self.prepare(signer.algorithm())?;
        prepared.sign_with_rng(signer, rng)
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
            Some(&self.crl_number),
            &algid,
        )?;
        Ok(PreparedCrl {
            tbs,
            algorithm: sig_alg,
        })
    }
}

/// A `TBSCertList` awaiting an externally produced signature.
///
/// Returned by [`CrlBuilder::prepare`]. Sign [`tbs`](Self::tbs) with the CA's
/// out-of-process key, then call [`finish`](Self::finish) with the resulting
/// signature to obtain the complete [`CertificateRevocationList`].
pub struct PreparedCrl {
    tbs: Vec<u8>,
    algorithm: SignatureAlgId,
}

impl PreparedCrl {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut (impl straumr_crypto::rng::RngCore + straumr_crypto::rng::CryptoRng),
    ) -> Result<CertificateRevocationList, CrlError> {
        let signature = self.algorithm.sign(signer, self.tbs(), rng)?;
        self.finish(&signature)
    }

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
    /// which checks structure. It does not verify the signature.
    pub fn finish(self, signature: &[u8]) -> Result<CertificateRevocationList, CrlError> {
        let der = encode_sequence(&crate::x509::signed::signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ));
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

/// A serial number's magnitude with a key to sort it by. The order is that of the bytes of
/// the magnitudes, which is the order the lookups search in.
///
/// Zeros behind a magnitude never put it after one that it comes before, so where the heads
/// differ they decide, and where they are equal the whole magnitudes do. Random numbers
/// nearly always differ in the head, and a sort then has no need to follow the slices.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SortedSerial<'a> {
    // The derived order is that of the fields, so this one stays first.
    /// The first eight octets, big-endian, with zeros behind a shorter magnitude.
    head: u64,
    magnitude: &'a [u8],
}

impl<'a> SortedSerial<'a> {
    fn new(magnitude: &'a [u8]) -> Self {
        let head = magnitude.first_chunk().copied().unwrap_or_else(|| {
            let mut head = [0; 8];
            head[..magnitude.len()].copy_from_slice(magnitude);
            head
        });
        Self {
            head: u64::from_be_bytes(head),
            magnitude,
        }
    }
}

/// Sorts the serial numbers of a list, and refuses one that is there twice.
///
/// Such a list is malformed: the two entries can disagree on date and reason, a differential
/// on a signed object (CA/Browser Forum servercert issue 589; rustls-webpki and x509-limbo
/// reject it too).
fn sort_distinct(mut serials: Vec<SortedSerial<'_>>) -> Result<Vec<SortedSerial<'_>>, Error> {
    serials.sort_unstable();
    if serials.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::Malformed(Fault::CrlDuplicateSerial));
    }
    Ok(serials)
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
    let serials = entries.iter().map(|e| e.serial.magnitude());
    sort_distinct(serials.map(SortedSerial::new).collect())?;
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
    /// The serial numbers of the entries, in their order.
    serials: Vec<SortedSerial<'a>>,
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
            serials.push(SortedSerial::new(entry.magnitude));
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
            number: read_crl_extensions(&extensions)?,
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
        let mut reason = None;
        // Most entries of most lists have none, and there are many entries.
        let has_extensions = !entry.is_empty();
        if has_extensions {
            let extensions = Extensions::read(ExtensionsField::CrlEntry, &mut entry)?;
            entry.finish()?;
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
        }
        Ok(Self {
            magnitude,
            revocation_date,
            reason,
            has_extensions,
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
    extensions: &Extensions<'_>,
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
    /// not strict DER or left over, for an extension that is there twice, and for more extensions than
    /// [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows in one list. So it is if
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
    ///
    /// The list number and signature parameters may still fail
    /// [Self::check_admission].
    pub fn from_der(der: Vec<u8>) -> Result<Self, CrlError> {
        let Frame {
            signed,
            issuer,
            this_update,
            next_update,
            entries,
            serials,
            number,
        } = Frame::read(&der)?;
        let serials = sort_distinct(serials)?;
        let listed = Listed {
            issuer,
            this_update,
            next_update,
            signed: KeptSignature::of(&der, signed),
            number,
            entries: place(&der, entries),
            serials: serials
                .iter()
                .map(|serial| place(&der, serial.magnitude))
                .collect(),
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

    pub(crate) fn admit_signature<'a>(
        &'a self,
        key: &'a AnyPublicKey,
        policy: &crate::signature_registry::SignaturePolicy,
    ) -> Result<super::Admitted<'a>, super::AdmissionFailure> {
        self.0.signed.within(&self.0.der).admit(key, policy)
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
    ) -> Result<(), super::Unverified> {
        self.admit_signature(issuer_key, policy)?
            .verify()
            .map_err(super::Unverified::Failed)
    }

    /// Require readable signature parameters and a valid list number.
    /// This does not authenticate the list or check its dates. An undated
    /// list can still revoke certificates.
    pub fn check_admission(&self) -> Result<(), CrlError> {
        self.signature_algorithm()
            .map_err(CrlError::InvalidAlgorithm)?;
        self.required_number().map(|_| ())
    }

    pub(crate) fn required_number(&self) -> Result<&CrlNumber, CrlError> {
        self.crl_number()
            .map_err(CrlError::InvalidNumber)?
            .ok_or(CrlError::MissingNumber)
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
mod tests;
