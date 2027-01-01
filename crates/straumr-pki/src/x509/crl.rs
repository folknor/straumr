//! X.509 v2 Certificate Revocation Lists (RFC 5280 §5).
//!
//! A CRL is a signed list of revoked certificate serials, scoped to one
//! issuer. The signer is the same authority that issued the certificates
//! being revoked. Path validation in `pki` looks a certificate up in the lists of a
//! [`crate::pki::CrlStore`] wherever it checks that an issuer signed it, whether that is an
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
//! See [`CertificateRevocationList`] and [`Crl`] for the read/write APIs.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::extension::{ExtensionRef, Extensions};
use super::fault::{ExtensionsField, NameField, NameRule, TimeField};
use super::signed::{Envelope, KeptEnvelope, Signed};
use super::time::read_time;
#[cfg(any(test, feature = "test-support"))]
use super::{CertSigner, SignatureAlgorithm, ToName};
use super::{CrlNumber, Error, Fault, Name, SerialNumber, Time, UnsupportedExtension, oid};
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
    /// A reason for revocation in a complete CRL or OCSP status (RFC 5280 §5.3.1).
    /// An absent or `unspecified` reason is `None`. Writers omit it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RevocationReason {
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
        /// `privilegeWithdrawn` (9).
        PrivilegeWithdrawn = 9,
        /// `aACompromise` (10).
        AaCompromise = 10,
    }

    fn from_u8
}

impl RevocationReason {
    // Both formats use CRLReason. Only a delta CRL can undo an earlier entry.
    pub(super) fn from_der(der: &[u8]) -> Result<Option<Self>, Error> {
        let mut reader = Reader::new(der);
        let code = reader.read_enumerated_octet()?;
        reader.finish()?;
        match code {
            0 => Ok(None),
            8 => Err(Error::Malformed(Fault::RemoveFromCrl)),
            code => Self::from_u8(code)
                .map(Some)
                .ok_or(Error::Malformed(Fault::RevocationReason)),
        }
    }

    pub(super) fn to_der(self) -> Vec<u8> {
        use straumr_crypto::der::{SmallCode, encode_enumerated};
        encode_enumerated(SmallCode::new(self as u8).expect("one-octet revocation reason"))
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
    UnsupportedEntryExtension(usize, UnsupportedExtension),
    /// Zero-based entry and the original decoding failure.
    Entry(usize, Error),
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
            Self::UnsupportedEntryExtension(index, _) => {
                write!(f, "unsupported extension in CRL entry {index}")
            }
            Self::Entry(index, _) => write!(f, "cannot read CRL entry {index}"),
        }
    }
}

impl core::error::Error for CrlError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(e)
            | Self::Issuer(e)
            | Self::InvalidNumber(e)
            | Self::InvalidAlgorithm(e) => Some(e),
            Self::MissingNumber => None,
            Self::AlgorithmMismatch
            | Self::UnsupportedExtension(_)
            | Self::UnsupportedEntryExtension(..) => None,
            Self::Entry(_, cause) => Some(cause),
        }
    }
}
impl straumr_base::QuotesNobody for CrlError {}

/// One row in the CRL's `revokedCertificates` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertificate {
    /// Serial number of the revoked certificate.
    pub serial: SerialNumber,
    /// Time at which the certificate was revoked.
    pub revocation_date: Time,
    /// Optional reason code from the `cRLReason` entry extension.
    pub reason: Option<RevocationReason>,
}

/// A signed DER list with checked structure and unique revoked serials.
/// Signature parameters and any number are decoded at construction.
/// Configuration also requires a number, checked by [Self::check_admission].
/// Cloning shares the DER.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateRevocationList {
    inspection: CrlInspection,
    algorithm: super::KeptAlgorithm,
    number: Option<CrlNumber>,
}

/// A peer staple requests coverage even when unusable. Its refusal must
/// survive until the path is known, without making it a usable list.
#[derive(Clone, PartialEq, Eq)]
pub struct CrlInspection(Arc<Listed>);

impl core::fmt::Debug for CertificateRevocationList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.inspection.fmt(f)
    }
}

impl core::fmt::Debug for CrlInspection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificateRevocationList")
            .field("der_len", &self.0.signed.der().len())
            .field("entries", &self.0.serials.len())
            .finish()
    }
}

#[derive(PartialEq, Eq)]
struct Listed {
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    signed: KeptEnvelope,
    number: Result<Option<CrlNumber>, Error>,
    entries: Vec<RevokedCertificate>,
    /// Positions in `entries`, sorted by the bytes of the magnitude of the serial,
    /// so a lookup is a binary search.
    serials: SerialIndex,
}

mod build;
pub use build::Crl;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use build::fixtures::CrlFixture;
#[cfg(test)]
use build::{crl_reason_extension, encode_tbs_cert_list};

/// A list that ends before it begins is never current, so it could neither revoke
/// anything nor say that something is not revoked.
fn check_window(this_update: &Time, next_update: Option<&Time>) -> Result<(), Error> {
    if super::time::Window::crl(this_update, next_update)
        .check(&this_update.unix_seconds())
        .is_ok()
    {
        Ok(())
    } else {
        Err(Error::Malformed(Fault::CrlWindow))
    }
}

/// Positions in wire order, sorted by serial for binary search.
#[derive(PartialEq, Eq)]
struct SerialIndex(Vec<usize>);
impl SerialIndex {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn new(entries: &[RevokedCertificate]) -> Result<Self, Error> {
        let serials = entries.iter().enumerate();
        let serials = serials.map(|(i, entry)| (SortedSerial::new(entry.serial.magnitude()), i));
        let sorted = sort_distinct(serials.collect())?;
        Ok(Self(sorted.into_iter().map(|(_, i)| i).collect()))
    }
    fn contains(&self, entries: &[RevokedCertificate], serial: &SerialNumber) -> bool {
        self.0
            .binary_search_by(|&i| entries[i].serial.magnitude().cmp(serial.magnitude()))
            .is_ok()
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

/// Sorts the serial numbers of a list, each with what goes with it, and refuses one that is
/// there twice.
///
/// Such a list is malformed: the two entries can disagree on date and reason, a differential
/// on a signed object (CA/Browser Forum servercert issue 589; rustls-webpki and x509-limbo
/// reject it too).
fn sort_distinct<T: Ord>(
    mut serials: Vec<(SortedSerial<'_>, T)>,
) -> Result<Vec<(SortedSerial<'_>, T)>, Error> {
    serials.sort_unstable();
    if serials.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::Malformed(Fault::CrlDuplicateSerial));
    }
    Ok(serials)
}

/// All of a CRL, read in one pass. There is no other reader of one.
struct Frame<'a> {
    signed: Signed<'a>,
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    entries: Vec<RevokedCertificate>,
    number: Result<Option<CrlNumber>, Error>,
}

impl<'a> Frame<'a> {
    fn read(der: &'a [u8], budget: super::ParseBudget) -> Result<Self, CrlError> {
        let signed = Envelope::from_der(der)?.signed()?;
        let mut seq = Reader::only_sequence(signed.tbs())?;
        // RFC 5280 §5.1.2.1: absent, or v2 (1). There is no encoding of v1.
        let has_version = seq.peek_tag() == Some(tag::INTEGER);
        if has_version && seq.read_integer_body()? != [1] {
            return Err(Error::Malformed(Fault::CrlVersion).into());
        }
        // RFC 5280 §5.1.1.2: both MUST be the same, parameters included. Which of them is
        // weak would otherwise be up to whoever changed the one that is not signed.
        if !Envelope::agrees(AlgorithmIdentifier::read(&mut seq)?, signed.raw_algorithm()) {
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

        let mut has_extensions = false;
        let mut rest = Reader::new(entries);
        let mut entries = Vec::new();
        while !rest.is_empty() {
            let index = entries.len();
            budget.admit(0, index + 1)?;
            let entry = Entry::read(&mut rest, index).map_err(|e| match e {
                CrlError::Invalid(cause) => CrlError::Entry(index, cause),
                other => other,
            })?;
            has_extensions |= entry.has_extensions;
            entries.push(RevokedCertificate {
                serial: SerialNumber::from_der_integer(entry.serial),
                revocation_date: entry.revocation_date,
                reason: entry.reason,
            });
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
            number: read_crl_extensions(&extensions)?,
        })
    }
}

/// One of the `revokedCertificates`.
struct Entry<'a> {
    serial: straumr_crypto::der::UnsignedInteger<'a>,
    revocation_date: Time,
    reason: Option<RevocationReason>,
    has_extensions: bool,
}

impl<'a> Entry<'a> {
    fn read(list: &mut Reader<'a>, index: usize) -> Result<Self, CrlError> {
        let mut entry = list.read_sequence()?;
        let serial = entry.read_unsigned_integer()?;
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
                    return Err(CrlError::UnsupportedEntryExtension(index, id.into()));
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
                        reason = RevocationReason::from_der(value)?;
                    }
                } else if critical {
                    // RFC 5280 §5.3: an unrecognized *critical* entry
                    // extension MUST cause rejection. Fail closed.
                    return Err(CrlError::UnsupportedEntryExtension(index, id.into()));
                }
                // Unrecognized non-critical entry extensions: ignored.
            }
        }
        Ok(Self {
            serial,
            revocation_date,
            reason,
            has_extensions,
        })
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
                // A bad number disqualifies the list at admission.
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
    let n = r.read_unsigned_integer()?;
    r.finish()?;
    Ok(CrlNumber::from_der_integer(n))
}

impl CrlInspection {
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
        Self::from_der_with_budget(der, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_der_with_budget(
        der: Vec<u8>,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, CrlError> {
        budget.admit(der.len(), 0)?;
        let der = alloc::sync::Arc::new(der);
        let Frame {
            signed,
            issuer,
            this_update,
            next_update,
            entries,
            number,
        } = Frame::read(&der, budget)?;
        let serials = SerialIndex::new(&entries)?;
        let listed = Listed {
            issuer,
            this_update,
            next_update,
            signed: KeptEnvelope::of(&der, signed.envelope()),
            number,
            entries,
            serials,
        };
        Ok(Self(Arc::new(listed)))
    }

    /// Parses a PEM `X509 CRL` document (RFC 7468 label). The decoded body
    /// goes through exactly the checks of [`from_der`](Self::from_der).
    pub fn from_pem(pem: &str) -> Result<Self, CrlError> {
        Self::from_pem_with_budget(pem, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_pem_with_budget(
        pem: &str,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, CrlError> {
        budget.pem(pem)?;
        Self::from_der_with_budget(pem_decode(pem, PEM_LABEL)?, budget)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        self.0.signed.der()
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, self.0.signed.der())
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
        self.0.signed.evidence().verify(issuer_key)
    }

    pub(crate) fn admit_signature<'a>(
        &'a self,
        key: &'a AnyPublicKey,
        policy: &crate::signature_registry::SignaturePolicy,
    ) -> Result<super::Admitted<'a>, super::AdmissionFailure> {
        self.0.signed.evidence().admit(key, policy)
    }

    /// [`verify_signature_with`](Self::verify_signature_with) for what `policy` permits. A
    /// signature or a key that it does not permit is [`Error::DisallowedAlgorithm`] or
    /// [`Error::DisallowedKey`], and is not checked. This is about the signature alone: whether
    /// the list is current and its issuer may sign one is for the caller, or for a
    /// [`CrlStore`](crate::CrlStore) in a verification.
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
        self.crl_number()
            .map_err(CrlError::InvalidNumber)?
            .ok_or(CrlError::MissingNumber)
            .map(|_| ())
    }

    /// The unsigned list number, including values wider than this crate issues.
    /// An absent extension gives `None` and a malformed number gives an error.
    pub fn crl_number(&self) -> Result<Option<&CrlNumber>, Error> {
        self.0.number.as_ref().map(Option::as_ref).map_err(|e| *e)
    }

    pub fn entries(&self) -> &[RevokedCertificate] {
        &self.0.entries
    }

    /// Checks whether the CRL lists this serial number.
    pub fn contains_serial(&self, serial: &SerialNumber) -> bool {
        self.0.serials.contains(&self.0.entries, serial)
    }
}

#[cfg(test)]
mod tests;

impl CrlInspection {
    pub fn into_list(self) -> Result<CertificateRevocationList, CrlError> {
        let algorithm = self
            .signature_algorithm()
            .map_err(CrlError::InvalidAlgorithm)?
            .keep();
        let number = self.0.number.clone().map_err(CrlError::InvalidNumber)?;
        Ok(CertificateRevocationList {
            inspection: self,
            algorithm,
            number,
        })
    }
}

impl CertificateRevocationList {
    pub fn from_der(der: Vec<u8>) -> Result<Self, CrlError> {
        CrlInspection::from_der(der)?.into_list()
    }
    pub fn from_der_with_budget(
        der: Vec<u8>,
        budget: super::ParseBudget,
    ) -> Result<Self, CrlError> {
        CrlInspection::from_der_with_budget(der, budget)?.into_list()
    }
    pub fn from_pem(pem: &str) -> Result<Self, CrlError> {
        CrlInspection::from_pem(pem)?.into_list()
    }
    pub fn from_pem_with_budget(pem: &str, budget: super::ParseBudget) -> Result<Self, CrlError> {
        CrlInspection::from_pem_with_budget(pem, budget)?.into_list()
    }
    pub(crate) fn inspected(&self) -> &CrlInspection {
        &self.inspection
    }
    pub fn to_der(&self) -> &[u8] {
        self.inspection.to_der()
    }
    pub fn to_pem(&self) -> String {
        self.inspection.to_pem()
    }
    pub fn issuer(&self) -> &Name {
        self.inspection.issuer()
    }
    pub fn this_update(&self) -> Time {
        self.inspection.this_update()
    }
    pub fn next_update(&self) -> Option<Time> {
        self.inspection.next_update()
    }
    pub fn signature_algorithm(&self) -> super::SignatureAlgorithmIdentifier<'_> {
        self.algorithm.get()
    }
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.signature_algorithm().oid()
    }
    pub fn verify_signature_with(&self, key: &AnyPublicKey) -> Result<(), Error> {
        self.inspection.verify_signature_with(key)
    }
    pub fn verify_signature_with_policy(
        &self,
        key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), super::Unverified> {
        self.inspection.verify_signature_with_policy(key, policy)
    }
    pub fn check_admission(&self) -> Result<(), CrlError> {
        self.crl_number().ok_or(CrlError::MissingNumber).map(drop)
    }
    pub fn crl_number(&self) -> Option<&CrlNumber> {
        self.number.as_ref()
    }
    pub fn entries(&self) -> &[RevokedCertificate] {
        self.inspection.entries()
    }
    pub fn contains_serial(&self, serial: &SerialNumber) -> bool {
        self.inspection.contains_serial(serial)
    }
}
