//! RFC 6960 Online Certificate Status Protocol responses.
//!
//! This module encodes requests and responses and implements response inspection.
//!   - Parses an `OCSPResponse` (the outer envelope with `responseStatus`
//!     and an optional `responseBytes` carrying a `BasicOCSPResponse`).
//!   - Parses the inner `BasicOCSPResponse` → `ResponseData` →
//!     `SingleResponse` rows, mapping `CertStatus` into a Rust enum.
//!   - Verifies the BasicOCSPResponse signature under a supplied key.
//!     The PKI layer authorizes the signer in [`OcspResponse::check_for_cert_with_options`].
//!   - Locates the `SingleResponse` matching a `(leaf, issuer)` pair by
//!     computing `issuerNameHash` / `issuerKeyHash` / `serialNumber` and
//!     comparing byte-for-byte.
//!
//! ASN.1 module wire format (RFC 6960 §4.2.1, simplified):
//!
//! ```text
//! OCSPResponse ::= SEQUENCE {
//!     responseStatus      OCSPResponseStatus,            -- ENUMERATED
//!     responseBytes   [0] EXPLICIT ResponseBytes OPTIONAL }
//!
//! ResponseBytes ::= SEQUENCE {
//!     responseType   OBJECT IDENTIFIER,                 -- id-pkix-ocsp-basic
//!     response       OCTET STRING }                     -- BasicOCSPResponse DER
//!
//! BasicOCSPResponse ::= SEQUENCE {
//!     tbsResponseData      ResponseData,
//!     signatureAlgorithm   AlgorithmIdentifier,
//!     signature            BIT STRING,
//!     certs            [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
//!
//! ResponseData ::= SEQUENCE {
//!     version              [0] EXPLICIT Version DEFAULT v1,
//!     responderID              ResponderID,
//!     producedAt               GeneralizedTime,
//!     responses                SEQUENCE OF SingleResponse,
//!     responseExtensions   [1] EXPLICIT Extensions OPTIONAL }
//!
//! ResponderID ::= CHOICE {
//!     byName  [1] EXPLICIT Name,
//!     byKey   [2] EXPLICIT KeyHash }                    -- SHA-1 of the signer's key bits
//!
//! SingleResponse ::= SEQUENCE {
//!     certID                       CertID,
//!     certStatus                   CertStatus,
//!     thisUpdate                   GeneralizedTime,
//!     nextUpdate         [0]       EXPLICIT GeneralizedTime OPTIONAL,
//!     singleExtensions   [1]       EXPLICIT Extensions OPTIONAL }
//!
//! CertID ::= SEQUENCE {
//!     hashAlgorithm   AlgorithmIdentifier,              -- usually SHA-1
//!     issuerNameHash  OCTET STRING,                     -- hash of the cert's issuer DN
//!     issuerKeyHash   OCTET STRING,                     -- hash of issuer SPKI bits
//!     serialNumber    CertificateSerialNumber }         -- INTEGER
//!
//! CertStatus ::= CHOICE {
//!     good     [0] IMPLICIT NULL,                       -- wire tag 0x80
//!     revoked  [1] IMPLICIT RevokedInfo,                -- wire tag 0xA1 (SEQUENCE)
//!     unknown  [2] IMPLICIT UnknownInfo }               -- wire tag 0x82 (NULL)
//!
//! RevokedInfo ::= SEQUENCE {
//!     revocationTime              GeneralizedTime,
//!     revocationReason    [0]     EXPLICIT CRLReason OPTIONAL }
//! ```
//!
//! See [`OcspResponse`] for the read API and [`OcspResponseBuilder`] for the
//! builder for a single certificate status.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Bound, Range};
use straumr_crypto::algorithm_oid;

use super::extension::Extensions;
use super::fault::{ExtensionsField, NameField, TimeField, TimeRule};
use super::signed::{Envelope, KeptSignature, Signed, Unverified, place};
use super::time::Window;
use super::{
    CertSigner, Certificate, CrlReason, Error, Extension, Fault, Name, SerialNumber,
    SignatureAlgId, SignatureAlgorithmIdentifier, Time, UnsupportedExtension, oid,
};
use crate::signature_registry::SignaturePolicy;
#[cfg(test)]
use straumr_crypto::der::encode_bit_string;
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, algorithm_identifier, encode_context,
    encode_integer, encode_octet_string, encode_oid, encode_sequence, encode_tlv, pem_decode,
    pem_encode, tag,
};
use straumr_crypto::hash::{Digest, HashId, sha1};
use straumr_crypto::keys::{AnyPublicKey, SubjectPublicKeyInfo};
use straumr_crypto::rng::{CryptoRng, RngCore};

const PEM_LABEL: PemLabel = PemLabel::OcspResponse;

byte_enum! {
    /// What a responder says that refused or could not produce a status: an
    /// `OCSPResponseStatus` (RFC 6960 §4.2.1) other than `successful` (0), which is the only
    /// one with a response beside it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OcspErrorStatus {
        /// `malformedRequest` (1).
        MalformedRequest = 1,
        /// `internalError` (2).
        InternalError = 2,
        /// `tryLater` (3).
        TryLater = 3,
        /// `sigRequired` (5) - value 4 is unassigned per the ASN.1 module.
        SigRequired = 5,
        /// `unauthorized` (6).
        Unauthorized = 6,
    }

    /// Rejects values outside `{1,2,3,5,6}` (4 is reserved).
    fn from_u8
}

/// The `OCSPResponseStatus` with which there is a response.
const SUCCESSFUL: u8 = 0;

/// The status the responder asserts for a single certificate.
///
/// `Good` is the only status under which a stapled response keeps the
/// handshake going; `Revoked` rejects with a final answer, and `Unknown`
/// rejects because the responder cannot speak for this certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OcspCertStatus {
    /// `good [0]` - the certificate is in scope and not revoked.
    Good,
    /// `revoked [1]` - carries the responder's `revocationTime` and the
    /// optional `revocationReason` extension.
    Revoked {
        /// `RevokedInfo.revocationTime`.
        revocation_time: Time,
        /// Optional reason carried in `[0] EXPLICIT CRLReason`.
        reason: Option<CrlReason>,
    },
    /// `unknown [2]` - the responder does not have status for this serial
    /// number under the queried issuer.
    Unknown,
}

/// The wire CertID. Unknown hash identifiers remain inspectable.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspCertId {
    /// OID of the `CertID.hashAlgorithm` (typically `id-sha1`).
    pub hash_alg_oid: OidBuf,
    /// Hash of the certificate's `issuer` **`Name` TLV** - tag and length octets
    /// included (RFC 6960 §4.1.1).
    ///
    /// Hash the complete DER `Name` element, including its tag and length.
    ///
    /// Note that no round-trip test can catch a "fix" in the other direction:
    /// this crate's own [`OcspResponseBuilder`] would simply hash the shorter
    /// input too and still match itself, while every real responder's
    /// `CertID` would stop matching. Changing the hashed bytes here is an
    /// interop break, not a bug fix.
    pub issuer_name_hash: Vec<u8>,
    /// Hash of the issuer's `subjectPublicKey` BIT STRING value (raw key bits,
    /// no unused-bits octet).
    pub issuer_key_hash: Vec<u8>,
    /// Serial number from the response CertID.
    pub serial: SerialNumber,
}

/// One row of the BasicOCSPResponse `responses` list.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspSingleResponse {
    /// The certificate identified by this row.
    pub id: OcspCertId,
    /// `CertStatus` mapped to a Rust enum.
    pub status: OcspCertStatus,
    /// `thisUpdate` - the time at which this status is asserted to be
    /// authoritative.
    pub this_update: Time,
    /// Optional `nextUpdate` - the time after which the status may not be
    /// authoritative any longer.
    pub next_update: Option<Time>,
}

impl core::fmt::Debug for OcspSingleResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspSingleResponse")
            .field("hash", &self.id.hash_alg_oid)
            .field("serial", &self.id.serial)
            .field("status", &self.status)
            .finish()
    }
}

/// A signed, DER-encoded RFC 6960 `OCSPResponse`, always a successful one. Its structure is
/// read once, all of it, when the value is made: with a fault in that, or an error of the
/// responder in place of a response, there is none, and [`OcspError`] says why. So nobody
/// gets a status out of a response that another reader refuses.
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponse {
    der: Vec<u8>,
    signed: KeptSignature,
    /// Where in `der` each of the certificates lies that came with it.
    certs: Vec<Range<usize>>,
    /// Whom the response says signed it.
    responder: ResponderId<Range<usize>>,
    produced_at: Time,
    rows: Vec<OcspSingleResponse>,
    /// Where the bytes in the nonce lie, or why one that is not critical cannot be read.
    nonce: Result<Option<Range<usize>>, Error>,
}

impl core::fmt::Debug for OcspResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspResponse")
            .field("der_len", &self.der.len())
            .finish()
    }
}

/// The key that authenticated a response. An embedded certificate by
/// itself says nothing about which key signed it.
#[derive(Debug, PartialEq, Eq)]
pub enum OcspSigner {
    Issuer,
    Delegated(Certificate),
}

/// Outcome of a successful OCSP check. The relying party still applies
/// its local distrust and revocation policy to a delegated responder.
#[derive(Debug)]
pub struct VerifiedStaple {
    status: OcspCertStatus,
    signer: OcspSigner,
}

impl VerifiedStaple {
    pub(crate) fn authenticated(status: OcspCertStatus, signer: OcspSigner) -> Self {
        Self { status, signer }
    }

    /// Status across all matching rows. Among equally ranked results the
    /// first supplies the details, including any revocation time and reason.
    pub fn status(&self) -> &OcspCertStatus {
        &self.status
    }

    /// The signer whose signature and authority were checked.
    pub fn signer(&self) -> &OcspSigner {
        &self.signer
    }

    pub(crate) fn into_status(self) -> OcspCertStatus {
        self.status
    }
}

/// Whom a response names as its signer. The name says where to look and proves
/// nothing. `T` is a part of the DER, or where that lies.
#[derive(Clone, PartialEq, Eq)]
enum ResponderId<T> {
    /// The whole `Name` element.
    Name(T),
    /// SHA-1 of the `subjectPublicKey` bits, as the certificate has them.
    Key(T),
}

impl<'a> ResponderId<&'a [u8]> {
    fn read(data: &mut Reader<'a>) -> Result<Self, Error> {
        let (choice, value) = data.read_any()?;
        let mut value = Reader::new(value);
        let id = if choice == tag::context(1) {
            let name = value.read_element()?;
            // It is compared as it is encoded, so a value in it of a type that is not read
            // here is no matter. Everything else that is wrong with a name is.
            match Name::skip(NameField::Responder, &mut Reader::new(name)) {
                Ok(()) | Err(Error::UnsupportedName) => Self::Name(name),
                Err(error) => return Err(error),
            }
        } else if choice == tag::context(2) {
            Self::Key(value.read_octet_string()?)
        } else {
            return Err(Error::Malformed(Fault::ResponderChoice));
        };
        value.finish()?;
        Ok(id)
    }

    fn place(&self, whole: &[u8]) -> ResponderId<Range<usize>> {
        match self {
            Self::Name(name) => ResponderId::Name(place(whole, name)),
            Self::Key(hash) => ResponderId::Key(place(whole, hash)),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CandidateSigner<'a> {
    Issuer,
    Delegate(Embedded<'a>),
}

/// A certificate that came with a response.
#[derive(Clone, Copy)]
pub(crate) struct Embedded<'a> {
    /// Among all that came, whether they can be read or not.
    pub(crate) index: usize,
    pub(crate) der: &'a [u8],
}

/// The `BasicOCSPResponse` in the outermost structure, `OCSPResponse`.
fn read_answer(der: &[u8]) -> Result<&[u8], OcspError> {
    let mut fields = Reader::only_sequence(der)?;
    let status = fields.read_enumerated()?;
    if status != SUCCESSFUL {
        let status =
            OcspErrorStatus::from_u8(status).ok_or(Error::Malformed(Fault::OcspResponseStatus))?;
        // RFC 6960 §4.2.1: with an error the `responseBytes` are not set.
        fields.finish()?;
        return Err(OcspError::Unsuccessful(status));
    }
    if fields.is_empty() {
        return Err(Error::Malformed(Fault::OcspNoResponse).into());
    }
    let mut wrapper = Reader::new(fields.read_tlv(tag::context(0))?);
    fields.finish()?;
    let mut bytes = wrapper.read_sequence()?;
    wrapper.finish()?;
    let response_type = bytes.read_oid()?;
    let response = bytes.read_octet_string()?;
    bytes.finish()?;
    if response_type != oid::ID_PKIX_OCSP_BASIC {
        // It is in order as far as anybody here can tell.
        return Err(OcspError::UnsupportedType(OcspResponseType(Arc::new(
            response_type.into(),
        ))));
    }
    Ok(response)
}

/// All of a `BasicOCSPResponse`, read in one pass. There is no other reader of one.
///
/// The certificates in it are only told from each other, each a SEQUENCE. Which of them matters is for
/// [`OcspResponse::named`] to say, and a damaged one beside it is no fault of the response.
struct Basic<'a> {
    /// There is no RFC 6960 §4 mandate that the algorithm identifier
    /// match anything inside `tbsResponseData` (unlike RFC 5280
    /// §4.1.1.2's inner/outer requirement).
    signed: Signed<'a>,
    certs: Vec<&'a [u8]>,
    responder: ResponderId<&'a [u8]>,
    produced_at: Time,
    rows: Vec<OcspSingleResponse>,
    /// One that is not critical can be damaged, which is only of interest to whoever goes
    /// by it.
    nonce: Result<Option<&'a [u8]>, Error>,
}

impl<'a> Basic<'a> {
    fn read(der: &'a [u8]) -> Result<Self, OcspError> {
        let mut fields = Reader::only_sequence(der)?;
        let signed = Envelope::read(&mut fields)?.signed()?;
        let mut certs = Vec::new();
        if fields.peek_tag() == Some(tag::context(0)) {
            let mut list = Reader::only_sequence(fields.read_tlv(tag::context(0))?)?;
            while !list.is_empty() {
                let cert = list.read_element()?;
                Reader::only_sequence(cert)?;
                certs.push(cert);
            }
        }
        fields.finish()?;

        let mut data = Reader::only_sequence(signed.tbs())?;
        // Nobody knows what a version other than v1 would mean by the fields after it, so
        // that is refused, as it is in a certificate and a CRL. DER leaves v1 out, since it
        // is the default, and still it passes here when it is spelled out: there are
        // responders that do, the signature is over the bytes as they came, and it has no
        // second meaning.
        if data.peek_tag() == Some(tag::context(0)) {
            let mut version = Reader::new(data.read_tlv(tag::context(0))?);
            if version.read_integer_bytes()? != [0] {
                return Err(Error::Malformed(Fault::OcspVersion).into());
            }
            version.finish()?;
        }
        let responder = ResponderId::read(&mut data)?;
        let produced_at = read_generalized_time(TimeField::ProducedAt, &mut data)?;
        let mut list = data.read_sequence()?;
        let mut rows = Vec::new();
        while !list.is_empty() {
            rows.push(read_single_response(&mut list)?);
        }
        let extensions = Extensions::read_last_field(ExtensionsField::OcspResponse, data, 1)?;
        let mut nonce = Ok(None);
        for extension in extensions.iter() {
            if extension.id == oid::ID_PKIX_OCSP_NONCE {
                nonce = read_nonce(extension.value).map(Some);
                if extension.critical {
                    nonce?;
                }
            } else if extension.critical {
                // RFC 5280 §4.2, which RFC 6960 inherits: who cannot process a critical
                // extension has to refuse. The nonce (§4.4.1) can be processed if it can be
                // read. Whether one was asked for is another matter.
                return Err(OcspError::UnsupportedExtension(extension.id.into()));
            }
        }
        Ok(Self {
            signed,
            certs,
            responder,
            produced_at,
            rows,
            nonce,
        })
    }
}

fn key_bits(spki_der: &[u8]) -> Result<&[u8], Error> {
    Ok(SubjectPublicKeyInfo::from_der(spki_der)?.key)
}

/// The nonce in the value of its extension. RFC 9654 §2.1 wraps it in an OCTET STRING of
/// its own and gives it 1 to 128 octets. Any other shape is refused, so that a
/// responder cannot smuggle arbitrary DER through the nonce slot.
fn read_nonce(value: &[u8]) -> Result<&[u8], Error> {
    let mut value = Reader::new(value);
    let nonce = value.read_octet_string()?;
    value.finish()?;
    Ok(ResponseNonce::new(nonce)?.0)
}

const MIN_RESPONSE_NONCE: usize = 1;
const MIN_REQUEST_NONCE: usize = 32;
const MAX_NONCE: usize = 128;
// Only the requester minimum lies in the mandatory responder acceptance band.
const RANDOM_NONCE_LEN: usize = MIN_REQUEST_NONCE;

/// The `responseType` of a response that is no `BasicOCSPResponse`. Inspect its identifier
/// explicitly: it is the responder's choice, so diagnostic formatting leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponseType(Arc<OidBuf>);

impl OcspResponseType {
    /// Its object identifier.
    pub fn oid(&self) -> Oid<'_> {
        self.0.as_oid()
    }
}

impl core::fmt::Debug for OcspResponseType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OcspResponseType")
    }
}

/// Why there is no [`OcspResponse`] to be had from what a responder sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspError {
    /// It is malformed, or has more than this crate reads.
    Invalid(Error),
    /// The responder gave this error in place of a status. Nobody signs such an
    /// answer.
    Unsuccessful(OcspErrorStatus),
    /// It is a response of another type than `id-pkix-ocsp-basic`, the only one there is in
    /// RFC 6960.
    UnsupportedType(OcspResponseType),
    /// The response has a critical extension that this crate does not know.
    UnsupportedExtension(UnsupportedExtension),
    /// One of its rows has a critical extension. Any would qualify the status there, and this
    /// crate acts on none. That goes for a nonce as well, which belongs to the response.
    UnsupportedSingleExtension(UnsupportedExtension),
}

impl From<Error> for OcspError {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<straumr_crypto::der::Error> for OcspError {
    fn from(error: straumr_crypto::der::Error) -> Self {
        Self::Invalid(error.into())
    }
}

impl core::fmt::Display for OcspError {
    /// Nobody has signed what an unsuccessful answer says, and the identifiers are the
    /// responder's own choice, so they are left out.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Invalid(_) => "the OCSP response cannot be read",
            Self::Unsuccessful(status) => match status {
                OcspErrorStatus::MalformedRequest => {
                    "the OCSP responder reports a malformed request"
                }
                OcspErrorStatus::InternalError => "the OCSP responder reports an internal error",
                OcspErrorStatus::TryLater => "the OCSP responder asks to try again later",
                OcspErrorStatus::SigRequired => "the OCSP responder asks for a signed request",
                OcspErrorStatus::Unauthorized => {
                    "the OCSP responder reports that the request is not authorized"
                }
            },
            Self::UnsupportedType(_) => "unsupported type of OCSP response",
            Self::UnsupportedExtension(_) => "unsupported critical extension in the OCSP response",
            Self::UnsupportedSingleExtension(_) => {
                "unsupported critical extension beside a status in the OCSP response"
            }
        })
    }
}

impl core::error::Error for OcspError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a response could not establish certificate status. A verified
/// revoked or unknown status is an [`OcspCertStatus`], not a check error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspCheckError {
    /// A certificate, a key or a signature algorithm that the check needs cannot be read or
    /// is not supported.
    X509(Error),
    /// The signature policy does not permit the key of the issuer, or a signature of the
    /// response or of the responder's certificate. Nothing was verified with it.
    SignaturePolicy,
    /// The key is outside the signature policy.
    KeyPolicy,
    /// The signature verification budget ran out.
    SignatureLimit,
    /// The signature of the response does not verify with the key of the signer that was tried.
    InvalidSignature(Error),
    /// The response names a signer that is neither the issuer nor among the
    /// certificates it came with.
    ResponderId,
    ResponderIssuer,
    ResponderKeyUsage,
    ResponderCa,
    /// The signature on the certificate of the responder does not verify with the key of the
    /// issuer.
    ResponderSignature(Error),
    ResponderPurpose,
    ResponderCriticalExtension(UnsupportedExtension),
    ResponderValidity,
    NoMatchingResponse,
    InvalidTime,
    FutureThisUpdate,
    Stale,
    MaxAgeExceeded,
    NonceMissing,
    /// The response has a nonce that cannot be read, where one was asked for.
    InvalidNonce(Error),
    NonceMismatch,
}

impl From<Error> for OcspCheckError {
    /// The one place that tells a refusal by the policy from what cannot be used by anybody.
    fn from(error: Error) -> Self {
        match error {
            Error::DisallowedAlgorithm => Self::SignaturePolicy,
            Error::DisallowedKey => Self::KeyPolicy,
            error => Self::X509(error),
        }
    }
}

impl From<Unverified> for OcspCheckError {
    fn from(error: Unverified) -> Self {
        match error {
            Unverified::Unchecked(error) => error.into(),
            Unverified::Failed(cause) => Self::InvalidSignature(cause),
        }
    }
}

impl core::fmt::Display for OcspCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::X509(_) => "a certificate, key or algorithm for the OCSP check cannot be used",
            Self::KeyPolicy => "OCSP key outside policy",
            Self::SignaturePolicy => "OCSP signature outside policy",
            Self::SignatureLimit => "OCSP signature verification limit exceeded",
            Self::InvalidSignature(_) => "the signature of the OCSP response does not verify",
            Self::ResponderId => "nobody known has the name the OCSP response gives its signer",
            Self::ResponderIssuer => "wrong OCSP responder issuer",
            Self::ResponderKeyUsage => "invalid OCSP responder key usage",
            Self::ResponderCa => "OCSP responder has CA authority",
            Self::ResponderSignature(_) => {
                "the signature on the certificate of the OCSP responder does not verify"
            }
            Self::ResponderPurpose => "missing OCSP signing purpose",
            Self::ResponderCriticalExtension(_) => "unsupported critical responder extension",
            Self::ResponderValidity => "responder outside validity period",
            Self::NoMatchingResponse => "no OCSP status for this certificate",
            Self::InvalidTime => "invalid OCSP time",
            Self::FutureThisUpdate => "OCSP thisUpdate is in the future",
            Self::Stale => "OCSP nextUpdate has passed",
            Self::MaxAgeExceeded => "OCSP status exceeds maximum age",
            Self::NonceMissing => "missing OCSP nonce",
            Self::InvalidNonce(_) => "the OCSP nonce cannot be read",
            Self::NonceMismatch => "OCSP nonce mismatch",
        })
    }
}

impl core::error::Error for OcspCheckError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::X509(error)
            | Self::InvalidSignature(error)
            | Self::ResponderSignature(error)
            | Self::InvalidNonce(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum MissingNextUpdate {
    AtMostSeconds(u64),
    Unbounded,
}

#[derive(Clone, Copy)]
enum ResponderNaming {
    Key,
    Name,
}

#[derive(Clone)]
struct RequestNonce(Vec<u8>);

impl RequestNonce {
    fn new(bytes: &[u8]) -> Result<Self, Error> {
        if !(MIN_REQUEST_NONCE..=MAX_NONCE).contains(&bytes.len()) {
            return Err(Error::Malformed(Fault::RequestNonceLength));
        }
        Ok(Self(bytes.to_vec()))
    }
}

#[derive(Clone, Copy)]
struct ResponseNonce<T>(T);

impl<'a> ResponseNonce<&'a [u8]> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(MIN_RESPONSE_NONCE..=MAX_NONCE).contains(&bytes.len()) {
            return Err(Error::Malformed(Fault::ResponseNonceLength));
        }
        Ok(Self(bytes))
    }
}

/// Options for [`OcspResponse::check_for_cert_with_options`].
///
/// Provide a verification time for both response freshness and delegated
/// responder validity.
/// The nonce is optional. The maximum age has a default.
///
/// ```no_run
/// use straumr_tls::signature_registry::SignaturePolicy;
/// use straumr_tls::x509::{Certificate, OcspCheckOptions, OcspResponse, Time};
///
/// # fn check(resp: &OcspResponse, leaf: &Certificate, issuer: &Certificate,
/// #          policy: &SignaturePolicy, now: &Time, nonce: &[u8]) {
/// let opts = OcspCheckOptions::new(policy, now).with_nonce(nonce).unwrap();
/// let _status = resp.check_for_cert_with_options(leaf, issuer, &opts).unwrap();
/// # }
/// ```
#[derive(Clone)]
pub struct OcspCheckOptions<'a> {
    pub(crate) policy: &'a SignaturePolicy,
    pub(crate) now: &'a Time,
    nonce: Option<ResponseNonce<&'a [u8]>>,
    max_age: MissingNextUpdate,
}

impl<'a> OcspCheckOptions<'a> {
    /// How long after its `thisUpdate` a response counts that names no
    /// `nextUpdate`, in seconds, unless [`with_max_age`](Self::with_max_age) says
    /// otherwise. The handshake holds stapled responses to the same.
    ///
    /// Such a response says that newer information is always to be had (RFC 6960
    /// section 4.2.2.1), so whoever hands over an old one keeps something back.
    /// Firefox allows the same day. A revocation ages like the rest, since a hold
    /// can be lifted.
    pub const DEFAULT_MAX_AGE: u64 = super::limits::OCSP_MAX_AGE;

    /// New options gating every verified signature - the BasicOCSPResponse
    /// signature and any delegated-responder cert signature - by `policy`.
    /// The same instant governs response freshness and responder validity. A
    /// response without `nextUpdate` counts for [`DEFAULT_MAX_AGE`](Self::DEFAULT_MAX_AGE).
    ///
    /// ```compile_fail
    /// use straumr_tls::{signature_registry::SignaturePolicy, x509::OcspCheckOptions};
    /// let policy = SignaturePolicy::modern();
    /// let options = OcspCheckOptions::new(&policy);
    /// ```
    pub fn new(policy: &'a SignaturePolicy, now: &'a Time) -> Self {
        Self {
            policy,
            now,
            nonce: None,
            max_age: MissingNextUpdate::AtMostSeconds(Self::DEFAULT_MAX_AGE),
        }
    }

    /// Requires the response to echo `nonce` byte-for-byte (RFC 6960 §4.4.1).
    /// Use when a fresh `OCSPRequest` is dispatched over a network; a missing
    /// or mismatched nonce fails closed. Stapled-OCSP callers leave this unset.
    pub fn with_nonce(mut self, nonce: &'a [u8]) -> Result<Self, OcspCheckError> {
        self.nonce = Some(ResponseNonce::new(nonce).map_err(OcspCheckError::InvalidNonce)?);
        Ok(self)
    }

    /// Bind to the nonce actually sent. A request without one cannot establish freshness this way.
    pub fn with_request(self, request: &'a OcspRequest) -> Result<Self, OcspCheckError> {
        self.with_nonce(request.nonce().ok_or(OcspCheckError::NonceMissing)?)
    }

    /// Caps how old a response with **no `nextUpdate`** may be, in seconds, in
    /// place of [`DEFAULT_MAX_AGE`](Self::DEFAULT_MAX_AGE).
    ///
    /// RFC 6960 §4.2.2.1 makes `nextUpdate` optional, and its absence means
    /// "newer status information is always available" - a responder saying
    /// the answer has no stated expiry. Without an upper bound such a
    /// response never goes stale, so a single captured `good` staple stays
    /// replayable for the life of the certificate. With `max_age` set, a
    /// response whose `nextUpdate` is absent is rejected once
    /// `now - thisUpdate` exceeds it.
    ///
    /// This only affects responses lacking `nextUpdate`: when the field is
    /// present it remains the responder-stated bound.
    pub fn with_max_age(mut self, max_age: u64) -> Self {
        self.max_age = MissingNextUpdate::AtMostSeconds(max_age);
        self
    }

    /// Lets a response without `nextUpdate` count for ever. A captured `good` can
    /// then be replayed for the life of the certificate, see
    /// [`with_max_age`](Self::with_max_age).
    pub fn without_max_age(mut self) -> Self {
        self.max_age = MissingNextUpdate::Unbounded;
        self
    }
}

impl OcspResponse {
    /// Reads all of a successful `BasicOCSPResponse`, the only type of response there is in
    /// RFC 6960. It is refused for anything that is not strict DER or left over, but for a
    /// version 1 that is spelled out, for an extension that is there twice, and for more extensions than
    /// [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows in one list. So it is if
    ///
    /// * the responder gave an error in place of a status ([`OcspError::Unsuccessful`]);
    /// * it is of another type ([`OcspError::UnsupportedType`]);
    /// * it is not signed, or has a version other than 1. A signature's algorithm that this
    ///   crate does not know is no matter before
    ///   [`signature_algorithm`](Self::signature_algorithm) is asked for;
    /// * a critical extension is there that this crate does not know, or any critical one
    ///   beside a single status ([`OcspError::UnsupportedExtension`] and
    ///   [`OcspError::UnsupportedSingleExtension`] say which);
    /// * a critical nonce cannot be read. One that is not critical only fails
    ///   [`nonce`](Self::nonce), and a check that asks for one.
    ///
    /// Each certificate in it has to be a SEQUENCE, and is not looked into further. Nor is
    /// what this crate has no reader for, which is only framed: the parameters of an
    /// algorithm that it does not know, the value of an extension, and one of another type
    /// than it reads in the name of the responder. Nothing in it is authentic before it is
    /// checked, see [`check_for_cert`](Self::check_for_cert).
    pub fn from_der(der: Vec<u8>) -> Result<Self, OcspError> {
        let Basic {
            signed,
            certs,
            responder,
            produced_at,
            rows,
            nonce,
        } = Basic::read(read_answer(&der)?)?;
        Ok(Self {
            signed: KeptSignature::of(&der, signed),
            certs: certs.into_iter().map(|cert| place(&der, cert)).collect(),
            responder: responder.place(&der),
            produced_at,
            rows,
            nonce: nonce.map(|nonce| nonce.map(|nonce| place(&der, nonce))),
            der,
        })
    }

    /// Parses a PEM `OCSP RESPONSE` document. The decoded body goes through
    /// exactly the checks of [`from_der`](Self::from_der).
    pub fn from_pem(pem: &str) -> Result<Self, OcspError> {
        Self::from_der(pem_decode(pem, PEM_LABEL)?)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Recover the original bytes after checking the response for stapling.
    pub(crate) fn into_der(self) -> Vec<u8> {
        self.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.der)
    }

    /// The OID of the inner BasicOCSPResponse `signatureAlgorithm`,
    /// parameters ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.signed.algorithm_oid()
    }

    /// The inner BasicOCSPResponse `signatureAlgorithm` - OID plus the
    /// parameters that select the verifier (the `RSASSA-PSS-params` of an
    /// `id-RSASSA-PSS` signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> Result<SignatureAlgorithmIdentifier<'_>, Error> {
        self.signed.algorithm()
    }

    /// Verifies the BasicOCSPResponse signature over `tbsResponseData`
    /// against `key`, dispatching through the signature-algorithm registry.
    ///
    /// Unlike certificates and CRLs, an OCSP `BasicOCSPResponse` has a single
    /// `signatureAlgorithm` field with no inner counterpart, so there is no
    /// RFC 5280 §4.1.1.2-style inner/outer consistency requirement to enforce.
    ///
    /// This checks the signature without a strength policy. The registry
    /// includes RSA with SHA-1. Use
    /// [`verify_signature_with_policy`](Self::verify_signature_with_policy)
    /// or apply your own algorithm and key-size rules.
    pub fn verify_signature_with(&self, key: &AnyPublicKey) -> Result<(), Error> {
        self.signed.within(&self.der).verify(key)
    }

    /// Verify the response signature under the given key and signature policy.
    /// This alone does not establish that the signer is authorized.
    pub fn verify_signature_with_policy(
        &self,
        key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), OcspCheckError> {
        let signature = self.signed.within(&self.der);
        Ok(signature.verify_with_policy(key, policy)?)
    }

    /// `producedAt` - when the responder generated the response.
    pub fn produced_at(&self) -> Time {
        self.produced_at
    }

    /// The first certificate that came with the response and that it names as its
    /// signer. Nothing about it is checked here, not even that it signed: see
    /// [`VerifiedStaple::signer`] for that. It fails if none is named and one cannot be
    /// read, since that may be the one.
    pub fn delegated_responder_cert(&self) -> Result<Option<Certificate>, Error> {
        self.named(false)?
            .first()
            .map(|cert| Certificate::from_der(cert.der.to_vec()))
            .transpose()
    }

    /// Every `SingleResponse`, in the order of the response.
    pub fn responses(&self) -> &[OcspSingleResponse] {
        &self.rows
    }

    /// Returns the value of the `id-pkix-ocsp-nonce` extension (RFC 6960
    /// §4.4.1) carried in `ResponseData.responseExtensions`, if present. The
    /// returned bytes are the inner nonce - the OCTET STRING content nested
    /// inside the extension's `extnValue` OCTET STRING, matching the encoding
    /// emitted by [`OcspResponseBuilder::nonce`] and by RFC 9654-conformant
    /// CAs (OpenSSL, Let's Encrypt, ...).
    ///
    /// A response with no nonce extension returns `Ok(None)`. Callers that
    /// requested a nonce in their `OCSPRequest` MUST refuse such a response,
    /// see [`Self::check_for_cert_with_nonce`]. A nonce of another shape, or
    /// not of 1 to 128 octets, is [`Error::Malformed`] or an error of the DER.
    pub fn nonce(&self) -> Result<Option<&[u8]>, Error> {
        let nonce = self.nonce.as_ref().map_err(|error| *error)?;
        Ok(nonce.as_ref().map(|nonce| &self.der[nonce.clone()]))
    }

    /// Iterates over all matching rows in wire order for inspection.
    /// These rows have not been authenticated or checked for freshness.
    /// Use [Self::check_for_cert] for an authenticated decision.
    /// Compares
    /// `(issuerNameHash, issuerKeyHash, serial)` after recomputing the hashes
    /// under the responder's chosen algorithm - this lets a single OCSP
    /// response be matched regardless of whether the responder used SHA-1
    /// (the RFC 6960 §4.3 default) or SHA-256/384/512.
    ///
    /// It fails if one of the two certificates cannot be read.
    pub fn responses_for<'r, 'q>(
        &'r self,
        leaf: &'q Certificate,
        issuer: &'q Certificate,
    ) -> Result<impl Iterator<Item = &'r OcspSingleResponse> + use<'r, 'q>, Error> {
        Ok(self.rows_about(Target::from_certificates(leaf, issuer)?))
    }

    /// Whether the response names whoever has this name and key as its signer.
    fn names(&self, subject: &[u8], key_bits: &[u8]) -> bool {
        match &self.responder {
            ResponderId::Name(name) => self.der[name.clone()] == *subject,
            ResponderId::Key(hash) => self.der[hash.clone()] == sha1(key_bits),
        }
    }

    /// The certificates in `BasicOCSPResponse.certs` that the response names as its
    /// signer. There can be more than one: a renewed one keeps its name, or its key. They
    /// come in any order, with others among them. Report the first unreadable candidate
    /// only when neither the issuer nor any readable certificate matches.
    fn named(&self, issuer_matches: bool) -> Result<Vec<Embedded<'_>>, Error> {
        let mut found = Vec::new();
        let mut first_error = None;
        for (index, cert) in self.certs.iter().enumerate() {
            let der = &self.der[cert.clone()];
            let matches = Certificate::subject_and_key_bits(der)
                .map(|(subject, bits)| self.names(subject, bits));
            match matches {
                Ok(true) => found.push(Embedded { index, der }),
                Ok(false) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if !issuer_matches
            && found.is_empty()
            && let Some(error) = first_error
        {
            return Err(error);
        }
        Ok(found)
    }

    /// Who may have signed the response by what it says itself (RFC 6960
    /// §4.2.2.3): the issuer and then whoever it brought along. Each
    /// of `issuer_names` is a name of the issuer. The key that the hash of a
    /// `byKey` is compared with is the one in `issuer_spki_der`, as it is spelled
    /// there.
    pub(crate) fn signers(
        &self,
        issuer_names: &[&[u8]],
        issuer_spki_der: &[u8],
    ) -> Result<Vec<CandidateSigner<'_>>, OcspCheckError> {
        let bits = key_bits(issuer_spki_der)?;
        let issuer = issuer_names.iter().any(|name| self.names(name, bits));
        let signers: Vec<_> = issuer
            .then_some(CandidateSigner::Issuer)
            .into_iter()
            .chain(
                self.named(issuer)?
                    .into_iter()
                    .map(CandidateSigner::Delegate),
            )
            .collect();
        if signers.is_empty() {
            return Err(OcspCheckError::ResponderId);
        }
        Ok(signers)
    }

    /// The status of a certificate once the response's signer is authenticated:
    /// the rows about it, their freshness and the request binding.
    /// `issuer_name_der` is the name the certificate gives its issuer, which is
    /// what a `CertID` hashes (RFC 6960 §4.1.1).
    ///
    /// Several rows can be about one certificate, under different hashes for
    /// instance, and all of them count, in whatever order: a current revocation
    /// wins, then a row that is not current, then an unknown status.
    pub(crate) fn checked_status(
        &self,
        serial: &SerialNumber,
        issuer_name_der: &[u8],
        issuer_spki_der: &[u8],
        opts: &OcspCheckOptions<'_>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        fn weight(status: &Result<OcspCertStatus, OcspCheckError>) -> u8 {
            match status {
                Ok(OcspCertStatus::Good) => 0,
                Ok(OcspCertStatus::Unknown) => 1,
                Err(_) => 2,
                Ok(OcspCertStatus::Revoked { .. }) => 3,
            }
        }
        let status = self
            .rows_about(Target {
                serial: serial.clone(),
                issuer: IssuerName(issuer_name_der),
                key: KeyBits(key_bits(issuer_spki_der)?),
            })
            .map(|row| {
                let window = (&row.this_update, row.next_update.as_ref());
                check_current(window, opts.max_age, opts.now).map(|()| row.status.clone())
            })
            .reduce(|kept, next| {
                if weight(&next) > weight(&kept) {
                    next
                } else {
                    kept
                }
            })
            .ok_or(OcspCheckError::NoMatchingResponse)??;

        // Optional nonce binding (RFC 6960 §4.4.1). When the caller set a
        //    nonce via `OcspCheckOptions::with_nonce`, the response MUST echo
        //    it byte-for-byte: a missing nonce is as much a replay-window hole
        //    as a mismatched one (the responder can ignore the request nonce
        //    and return a fresh-looking cached staple), so both fail closed.
        if let Some(expected_nonce) = opts.nonce {
            match self.nonce().map_err(OcspCheckError::InvalidNonce)? {
                Some(got) if got == expected_nonce.0 => {}
                Some(_) => return Err(OcspCheckError::NonceMismatch),
                None => return Err(OcspCheckError::NonceMissing),
            }
        }

        Ok(status)
    }

    /// Every `SingleResponse` about the certificate with this serial number,
    /// issuer `Name` TLV and issuer `subjectPublicKey` BIT STRING content, the
    /// inputs of an RFC 6960 §4.1.1 `CertID`.
    fn rows_about<'r, 'q>(
        &'r self,
        target: Target<&'q [u8]>,
    ) -> impl Iterator<Item = &'r OcspSingleResponse> + use<'r, 'q> {
        // Rows mostly share an algorithm, so each pair is hashed once.
        let mut hashed = alloc::collections::BTreeMap::new();
        self.rows.iter().filter(move |row| {
            if row.id.serial != target.serial {
                return false;
            }
            // Unknown wire algorithms cannot match this certificate.
            let Some(hash) = OcspHash::from_oid(row.id.hash_alg_oid.as_oid()) else {
                return false;
            };
            let digests = hashed.entry(hash).or_insert_with(|| target.digests(hash));
            row.id.issuer_name_hash == digests.name && row.id.issuer_key_hash == digests.key
        })
    }
}

/// Whether a row speaks about the time of the check, by its `thisUpdate` and
/// `nextUpdate`.
///
/// RFC 6960 §3.2 requires a stated nextUpdate to be later than now. The
/// caller's max_age supplies an inclusive ceiling only when the response omits
/// nextUpdate. Dates are validated during decoding. Pre-epoch dates are refused
/// here since the age policy uses unsigned seconds.
fn check_current(
    (this_update, next_update): (&Time, Option<&Time>),
    max_age: MissingNextUpdate,
    now: &Time,
) -> Result<(), OcspCheckError> {
    let seconds = |time: &Time| time.to_unix_checked().ok_or(OcspCheckError::InvalidTime);
    let now = seconds(now)?;
    let start = seconds(this_update)?;
    let end = match (next_update, max_age) {
        (Some(next), _) => Bound::Excluded(seconds(next)?),
        (None, MissingNextUpdate::AtMostSeconds(max_age)) => {
            Bound::Included(start.saturating_add(max_age))
        }
        (None, MissingNextUpdate::Unbounded) => Bound::Unbounded,
    };
    if (Window { start, end }).contains(&now) {
        Ok(())
    } else if now < start {
        Err(OcspCheckError::FutureThisUpdate)
    } else if next_update.is_some() {
        Err(OcspCheckError::Stale)
    } else {
        Err(OcspCheckError::MaxAgeExceeded)
    }
}

/// RFC 6960 requires GeneralizedTime even for years representable by UTCTime.
fn read_generalized_time(field: TimeField, r: &mut Reader<'_>) -> Result<Time, Error> {
    super::time::read_time_as(field, r, tag::GENERALIZED_TIME)
}

/// Reads one `SingleResponse` row.
fn read_single_response(reader: &mut Reader<'_>) -> Result<OcspSingleResponse, OcspError> {
    let mut s = reader.read_sequence()?;

    // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
    let mut cert_id = s.read_sequence()?;
    let hash_alg = AlgorithmIdentifier::read(&mut cert_id)?;
    // Tolerate either no parameters or a NULL parameter - RFC 6960 §4.3 picks
    // SHA-1 by default and RFC 5754 §2 says the parameters field MUST be
    // absent for SHA-2 family OIDs but historical responders emit NULL. We
    // accept either form. An algorithm that is not known here can have others. Its row is
    // about no certificate that anybody here asks for, and no fault of the rows beside it.
    if OcspHash::from_oid(hash_alg.oid()).is_some() {
        hash_alg.null_or_nothing()?;
    }
    let issuer_name_hash = cert_id.read_octet_string()?.to_vec();
    let issuer_key_hash = cert_id.read_octet_string()?.to_vec();
    let serial = SerialNumber::read(&mut cert_id)?;
    cert_id.finish()?;

    // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo,
    //                         unknown [2] IMPLICIT NULL }
    let (status_tag, status_body) = s.read_any()?;
    let status = match status_tag {
        // [0] IMPLICIT NULL - primitive, empty body.
        t if t == tag::context_primitive(0) => {
            if !status_body.is_empty() {
                return Err(Error::Malformed(Fault::OcspGoodContents).into());
            }
            OcspCertStatus::Good
        }
        // [1] IMPLICIT SEQUENCE - RevokedInfo (constructed).
        t if t == tag::context(1) => {
            let mut ri = Reader::new(status_body);
            let revocation_time = read_generalized_time(TimeField::RevocationTime, &mut ri)?;
            let mut reason = None;
            if !ri.is_empty() && ri.peek_tag() == Some(tag::context(0)) {
                // [0] EXPLICIT CRLReason ::= ENUMERATED
                let body = ri.read_tlv(tag::context(0))?;
                let mut br = Reader::new(body);
                reason = Some(CrlReason::read(&mut br)?);
                br.finish()?;
            }
            // No trailing bytes inside RevokedInfo after the optional reason.
            ri.finish()?;
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            }
        }
        // [2] IMPLICIT NULL - primitive, empty body.
        t if t == tag::context_primitive(2) => {
            if !status_body.is_empty() {
                return Err(Error::Malformed(Fault::OcspUnknownContents).into());
            }
            OcspCertStatus::Unknown
        }
        _ => return Err(Error::Malformed(Fault::OcspCertStatus).into()),
    };

    // thisUpdate (GeneralizedTime).
    let this_update = read_generalized_time(TimeField::ThisUpdate, &mut s)?;

    let mut next_update = None;
    if !s.is_empty() && s.peek_tag() == Some(tag::context(0)) {
        // [0] EXPLICIT GeneralizedTime
        let body = s.read_tlv(tag::context(0))?;
        let mut nr = Reader::new(body);
        next_update = Some(read_generalized_time(TimeField::NextUpdate, &mut nr)?);
        nr.finish()?;
    }
    // singleExtensions [1] EXPLICIT Extensions OPTIONAL. The values are not
    // surfaced, but a critical extension here qualifies the very status this
    // SingleResponse asserts (id-pkix-ocsp-archive-cutoff scopes a `good` to
    // archived information; id-pkix-ocsp-extended-revoke redefines
    // `unknown`), so any critical one must reject rather than be
    // laundered into an unqualified answer. That goes for a nonce as well:
    // it belongs to the response (§4.4.1), and nobody compares one that is here.
    let extensions = Extensions::read_last_field(ExtensionsField::OcspSingleResponse, s, 1)?;
    if let Some(extension) = extensions.iter().find(|extension| extension.critical) {
        return Err(OcspError::UnsupportedSingleExtension(extension.id.into()));
    }

    Ok(OcspSingleResponse {
        id: OcspCertId {
            hash_alg_oid: hash_alg.oid().into(),
            issuer_name_hash,
            issuer_key_hash,
            serial,
        },
        status,
        this_update,
        next_update,
    })
}

/// Digest for the two issuer hashes in an OCSP CertID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OcspHash {
    /// The default for interoperability: RFC 6960 §4.3 has every client support it, whatever
    /// newer responders prefer.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl OcspHash {
    fn sha2(self) -> Option<HashId> {
        match self {
            Self::Sha1 => None,
            Self::Sha256 => Some(HashId::Sha256),
            Self::Sha384 => Some(HashId::Sha384),
            Self::Sha512 => Some(HashId::Sha512),
        }
    }

    fn oid(self) -> Oid<'static> {
        self.sha2().map_or(algorithm_oid::ID_SHA1, HashId::oid)
    }

    fn from_oid(oid: Oid<'_>) -> Option<Self> {
        if oid == algorithm_oid::ID_SHA1 {
            return Some(Self::Sha1);
        }
        Some(match HashId::from_oid(oid)? {
            HashId::Sha256 => Self::Sha256,
            HashId::Sha384 => Self::Sha384,
            HashId::Sha512 => Self::Sha512,
        })
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self.sha2() {
            None => sha1(bytes).to_vec(),
            Some(id) => straumr_crypto::with_digest!(id, D => D::digest(bytes).to_vec()),
        }
    }
}

// RFC 6960 §4.1.1 hashes the leaf's complete issuer Name TLV and the
// original subjectPublicKey bits of the issuer, excluding the unused count.
#[derive(Clone, Debug)]
struct IssuerName<T>(T);
#[derive(Clone, Debug)]
struct KeyBits<T>(T);

#[derive(Clone, Debug)]
struct Target<T> {
    issuer: IssuerName<T>,
    key: KeyBits<T>,
    serial: SerialNumber,
}

struct IssuerDigests {
    name: Vec<u8>,
    key: Vec<u8>,
}

impl<'a> Target<&'a [u8]> {
    fn from_certificates(leaf: &'a Certificate, issuer: &'a Certificate) -> Result<Self, Error> {
        Ok(Self {
            issuer: IssuerName(leaf.issuer_der()?),
            key: KeyBits(issuer.subject_public_key_bits()?),
            serial: leaf.serial_number()?,
        })
    }

    fn into_owned(self) -> Target<Vec<u8>> {
        Target {
            issuer: IssuerName(self.issuer.0.to_vec()),
            key: KeyBits(self.key.0.to_vec()),
            serial: self.serial,
        }
    }
}

impl<T: AsRef<[u8]>> Target<T> {
    fn digests(&self, hash: OcspHash) -> IssuerDigests {
        IssuerDigests {
            name: hash.digest(self.issuer.0.as_ref()),
            key: hash.digest(self.key.0.as_ref()),
        }
    }
}

#[derive(Clone, Debug)]
struct CertId {
    target: Target<Vec<u8>>,
    hash: OcspHash,
}

impl CertId {
    fn new(leaf: &Certificate, issuer: &Certificate) -> Result<Self, Error> {
        Ok(Self {
            target: Target::from_certificates(leaf, issuer)?.into_owned(),
            hash: OcspHash::Sha1,
        })
    }

    fn to_der(&self) -> Vec<u8> {
        let digests = self.target.digests(self.hash);
        // With NULL, the form that historical responders emit.
        let mut body = algorithm_identifier(self.hash.oid(), true);
        body.extend_from_slice(&encode_octet_string(&digests.name));
        body.extend_from_slice(&encode_octet_string(&digests.key));
        body.extend_from_slice(&encode_integer(self.target.serial.magnitude()));
        encode_sequence(&body)
    }
}

fn nonce_extension(bytes: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::ID_PKIX_OCSP_NONCE),
        critical: false,
        value: encode_octet_string(bytes),
    }
}

// -- Builder ------------------------------------------------------------------

/// Builds a signed `OCSPResponse` carrying a single response for one
/// `(issuer, leaf)` pair. The response can be signed locally or with an external key.
#[derive(Clone)]
pub struct OcspResponseBuilder {
    id: CertId,
    status: OcspCertStatus,
    this_update: Time,
    next_update: Option<Time>,
    produced_at: Option<Time>,
    /// The issuer's own `Name` TLV, for a response signed by it.
    issuer_subject_tlv: Vec<u8>,
    naming: ResponderNaming,
    /// The certificate that is named as the signer in place of the issuer.
    responder: Option<Vec<u8>>,
    #[cfg(test)]
    extra_certs: Vec<Vec<u8>>,
    nonce: Option<ResponseNonce<Vec<u8>>>,
}

impl core::fmt::Debug for OcspResponseBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspResponseBuilder")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("hash", &self.id.hash)
            .field("delegated", &self.responder.is_some())
            .finish()
    }
}

impl OcspResponseBuilder {
    /// Starts a builder for a `(leaf, issuer)` pair with status `Good`.
    /// Defaults: SHA-1 CertID hashes, byKey responderID, `producedAt =
    /// this_update`.
    ///
    /// It is [`Error::Malformed`], here as in [`revoked`](Self::revoked), if
    /// `next_update` is not after `this_update` or that is before 1970: no check
    /// at any time would take such a status.
    pub fn good(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
    ) -> Result<Self, Error> {
        Self::with_status(leaf, issuer, this_update, next_update, OcspCertStatus::Good)
    }

    /// Starts a builder for a `(leaf, issuer)` pair with status `Revoked`.
    pub fn revoked(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
        revocation_time: Time,
        reason: Option<CrlReason>,
    ) -> Result<Self, Error> {
        Self::with_status(
            leaf,
            issuer,
            this_update,
            next_update,
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            },
        )
    }

    pub(crate) fn with_status(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
        status: OcspCertStatus,
    ) -> Result<Self, Error> {
        for (field, time) in [
            (TimeField::ThisUpdate, Some(&this_update)),
            (TimeField::NextUpdate, next_update.as_ref()),
        ] {
            if time.is_some_and(|time| time.to_unix_checked().is_none()) {
                return Err(field.breaks(TimeRule::BeforeEpoch));
            }
        }
        check_current(
            (&this_update, next_update.as_ref()),
            MissingNextUpdate::Unbounded,
            &this_update,
        )
        .map_err(|_| Error::Malformed(Fault::OcspWindow))?;
        Ok(OcspResponseBuilder {
            id: CertId::new(leaf, issuer)?,
            status,
            this_update,
            next_update,
            produced_at: None,
            issuer_subject_tlv: issuer.subject_der()?.to_vec(),
            naming: ResponderNaming::Key,
            responder: None,
            #[cfg(test)]
            extra_certs: Vec::new(),
            nonce: None,
        })
    }

    /// Overrides `producedAt` (default: equal to `thisUpdate`).
    pub fn produced_at(mut self, t: Time) -> Self {
        self.produced_at = Some(t);
        self
    }

    /// Selects SHA-1, SHA-256, SHA-384 or SHA-512 for the two CertID hashes.
    /// A byKey ResponderID always uses SHA-1.
    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.id.hash = hash;
        self
    }

    /// Names the signer by its subject (`byName`) in the ResponderID, instead of
    /// the default `byKey` (SHA-1 of its key bits). The signer is the issuer, or
    /// the responder of [`delegated_responder_cert`](Self::delegated_responder_cert).
    pub fn responder_id_by_name(mut self) -> Self {
        self.naming = ResponderNaming::Name;
        self
    }

    /// Embeds `responder_cert_der` as `BasicOCSPResponse.certs[0]`. The signer
    /// passed to [`sign`](Self::sign) is then interpreted as the delegated
    /// responder's key (not the issuer's), and the ResponderID names that
    /// certificate: the client validates the
    /// responder cert against the issuer and verifies the OCSP signature with
    /// the responder cert's public key. One that cannot be read fails at sign time.
    /// Calling again replaces the earlier certificate.
    pub fn delegated_responder_cert(mut self, responder_cert_der: Vec<u8>) -> Self {
        self.responder = Some(responder_cert_der);
        self
    }

    /// Embeds something that the ResponderID does not speak of, before all else.
    #[cfg(test)]
    pub(crate) fn embed(mut self, der: Vec<u8>) -> Self {
        self.extra_certs.insert(0, der);
        self
    }

    /// Echoes the client-supplied `nonce` back to the client via the
    /// `id-pkix-ocsp-nonce` extension in `ResponseData.responseExtensions`
    /// (RFC 6960 §4.4.1, RFC 9654 §2.1). `nonce` is the raw nonce body - the
    /// builder wraps it in the required inner-OCTET-STRING / outer-extnValue
    /// shape.
    ///
    /// Per RFC 9654 §2.1 the nonce body must be 1-128 octets; anything else is
    /// rejected by this setter.
    pub fn nonce(mut self, nonce: &[u8]) -> Result<Self, Error> {
        self.nonce = Some(ResponseNonce(ResponseNonce::new(nonce)?.0.to_vec()));
        Ok(self)
    }

    /// Signs the response, producing a complete RFC 6960 `OCSPResponse` with
    /// `responseStatus = successful` and the BasicOCSPResponse inside.
    pub fn sign(self, signer: &CertSigner<'_>) -> Result<OcspResponse, Error> {
        let prepared = self.prepare(signer.algorithm())?;
        // system source: prepared responses accept another RNG
        prepared.sign_with_rng(signer, &mut straumr_crypto::rng::OsRng)
    }

    /// Begins two-phase signing for a responder key held outside the process
    /// (TPM/HSM): builds the `tbsResponseData` and returns a [`PreparedOcsp`]
    /// exposing the bytes to sign. The caller signs [`PreparedOcsp::tbs`] with
    /// its external key and calls [`PreparedOcsp::finish`] to assemble the
    /// `OCSPResponse`.
    ///
    /// `sig_alg` must match the algorithm of the external signer; it is written
    /// into the `BasicOCSPResponse.signatureAlgorithm` field.
    pub fn prepare(self, sig_alg: SignatureAlgId) -> Result<PreparedOcsp, Error> {
        let tbs = self.build_tbs_response_data()?;
        let certs = self.responder.into_iter();
        #[cfg(test)]
        let certs = self.extra_certs.into_iter().chain(certs);
        Ok(PreparedOcsp {
            tbs,
            algorithm: sig_alg,
            certs: certs.collect(),
        })
    }

    /// Encodes the `tbsResponseData` (the signed-over portion of a
    /// `BasicOCSPResponse`). Shared by [`sign`](Self::sign) and
    /// [`prepare`](Self::prepare).
    fn build_tbs_response_data(&self) -> Result<Vec<u8>, Error> {
        // Compute CertID using the chosen hash algorithm.
        let cert_id = self.id.to_der();

        // CertStatus.
        let cert_status = match &self.status {
            // good [0] IMPLICIT NULL - primitive, empty body.
            OcspCertStatus::Good => encode_tlv(tag::context_primitive(0), &[]),
            // revoked [1] IMPLICIT RevokedInfo - constructed SEQUENCE body.
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            } => {
                let mut ri = Vec::new();
                ri.extend_from_slice(
                    &revocation_time.to_generalized_time(TimeField::RevocationTime)?,
                );
                if let Some(r) = reason {
                    let enumerated = straumr_crypto::der::encode_enumerated(*r as u8);
                    ri.extend_from_slice(&encode_context(0, &enumerated));
                }
                encode_tlv(tag::context(1), &ri)
            }
            // unknown [2] IMPLICIT NULL - primitive, empty body.
            OcspCertStatus::Unknown => encode_tlv(tag::context_primitive(2), &[]),
        };

        // SingleResponse body.
        let mut sr = Vec::new();
        sr.extend_from_slice(&cert_id);
        sr.extend_from_slice(&cert_status);
        sr.extend_from_slice(
            &self
                .this_update
                .to_generalized_time(TimeField::ThisUpdate)?,
        );
        if let Some(nu) = &self.next_update {
            let time = nu.to_generalized_time(TimeField::NextUpdate)?;
            sr.extend_from_slice(&encode_context(0, &time));
        }
        let single_response = encode_sequence(&sr);

        // responses SEQUENCE OF SingleResponse - exactly one row here.
        let responses = encode_sequence(&single_response);

        // ResponderID.
        let responder = self
            .responder
            .as_ref()
            .map(|der| Certificate::from_der(der.clone()))
            .transpose()?;
        let (name, key_bits) = match &responder {
            Some(cert) => (cert.subject_der()?, cert.subject_public_key_bits()?),
            None => (&self.issuer_subject_tlv[..], &self.id.target.key.0[..]),
        };
        let responder_id = match self.naming {
            ResponderNaming::Key => encode_context(2, &encode_octet_string(&sha1(key_bits))),
            ResponderNaming::Name => encode_context(1, name),
        };

        // ResponseData (omit version, accept the default v1).
        let produced_at = self.produced_at.as_ref().unwrap_or(&self.this_update);
        let mut td = Vec::new();
        td.extend_from_slice(&responder_id);
        td.extend_from_slice(&produced_at.to_generalized_time(TimeField::ProducedAt)?);
        td.extend_from_slice(&responses);
        if let Some(bytes) = &self.nonce {
            let extensions = super::extension::encode_extensions(&[nonce_extension(&bytes.0)]);
            td.extend_from_slice(&encode_context(1, &extensions));
        }
        Ok(encode_sequence(&td))
    }
}

/// A `tbsResponseData` awaiting an externally produced signature.
///
/// Returned by [`OcspResponseBuilder::prepare`]. Sign [`tbs`](Self::tbs) with
/// the responder's out-of-process key, then call [`finish`](Self::finish) with
/// the resulting signature to obtain the complete [`OcspResponse`].
pub struct PreparedOcsp {
    tbs: Vec<u8>,
    algorithm: SignatureAlgId,
    certs: Vec<Vec<u8>>,
}

impl PreparedOcsp {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut (impl straumr_crypto::rng::RngCore + straumr_crypto::rng::CryptoRng),
    ) -> Result<OcspResponse, Error> {
        let signature = self.algorithm.sign(signer, self.tbs(), rng)?;
        self.finish(&signature)
    }

    /// The DER `tbsResponseData` bytes the external signer must sign. The
    /// signer applies the hash/padding of the algorithm passed to
    /// [`OcspResponseBuilder::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `OCSPResponse` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgId`] variant). An empty one is [`Error::Malformed`].
    /// Reads back the structure without checking embedded certificates or verifying the signature.
    pub fn finish(self, signature: &[u8]) -> Result<OcspResponse, Error> {
        OcspResponse::from_der(self.assemble(signature)).map_err(|error| match error {
            OcspError::Invalid(error) => error,
            // `assemble` writes the status of success and the basic type, and the builder no
            // extension but a nonce, which is not critical.
            error => unreachable!("not written here: {error:?}"),
        })
    }

    fn assemble(self, signature: &[u8]) -> Vec<u8> {
        Self::encode(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            self.certs,
            signature,
        )
    }

    fn encode(tbs: Vec<u8>, algorithm: &[u8], certs: Vec<Vec<u8>>, signature: &[u8]) -> Vec<u8> {
        // BasicOCSPResponse SEQUENCE { tbs, sigAlg, signature, [0] certs OPTIONAL }.
        let mut bocsp = super::signed::signed_fields(tbs, algorithm, signature);
        if !certs.is_empty() {
            // certs [0] EXPLICIT SEQUENCE OF Certificate.
            let certs_seq = encode_sequence(&certs.concat());
            bocsp.extend_from_slice(&encode_context(0, &certs_seq));
        }
        let basic = encode_sequence(&bocsp);

        // ResponseBytes ::= SEQUENCE { responseType OID, response OCTET STRING }.
        let mut rb = Vec::new();
        rb.extend_from_slice(&encode_oid(oid::ID_PKIX_OCSP_BASIC));
        rb.extend_from_slice(&encode_octet_string(&basic));
        let response_bytes = encode_sequence(&rb);

        // OCSPResponse ::= SEQUENCE { responseStatus, [0] responseBytes }.
        let status = straumr_crypto::der::encode_enumerated(SUCCESSFUL);
        let mut out = Vec::new();
        out.extend_from_slice(&status);
        out.extend_from_slice(&encode_context(0, &response_bytes));
        encode_sequence(&out)
    }
}

// -- OCSP request -------------------------------------------------------------

/// An unsigned RFC 6960 §4.1 `OCSPRequest` covering a single
/// `(leaf, issuer)` pair, optionally carrying a client-chosen nonce.
///
/// Only the unsigned form (no `optionalSignature`) is emitted: it is what
/// the great majority of responders accept and what the OCSP-over-HTTP
/// profile (RFC 6960 §A.1) defines. Once built, the wire DER is exposed via
/// [`to_der`](Self::to_der) and the nonce, if any, via
/// [`nonce`](Self::nonce) so the caller can later pass it to
/// [`OcspResponse::check_for_cert_with_nonce`].
///
/// ASN.1 (RFC 6960 §4.1.1):
///
/// ```text
/// OCSPRequest ::= SEQUENCE {
///     tbsRequest                  TBSRequest,
///     optionalSignature   [0]     EXPLICIT Signature OPTIONAL }
///
/// TBSRequest ::= SEQUENCE {
///     version             [0]     EXPLICIT Version DEFAULT v1,
///     requestorName       [1]     EXPLICIT GeneralName OPTIONAL,
///     requestList                 SEQUENCE OF Request,
///     requestExtensions   [2]     EXPLICIT Extensions OPTIONAL }
///
/// Request ::= SEQUENCE {
///     reqCert                     CertID,
///     singleRequestExtensions [0] EXPLICIT Extensions OPTIONAL }
/// ```
#[derive(Clone)]
pub struct OcspRequest {
    der: Vec<u8>,
    nonce: Option<RequestNonce>,
}

impl core::fmt::Debug for OcspRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspRequest")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("der_bytes", &self.der.len())
            .finish()
    }
}

/// Builder for an [`OcspRequest`]. Configure the hash algorithm and the
/// nonce (if any), then call [`build`](Self::build).
#[derive(Clone)]
pub struct OcspRequestBuilder {
    id: CertId,
    nonce: Option<RequestNonce>,
}

impl core::fmt::Debug for OcspRequestBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspRequestBuilder")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("hash", &self.id.hash)
            .finish()
    }
}

impl OcspRequestBuilder {
    /// Starts a builder for a `(leaf, issuer)` pair. Defaults to SHA-1 for
    /// the CertID hash (the RFC 6960 §4.3 baseline; most responders accept
    /// SHA-256 too but SHA-1 maximises interop).
    pub fn new(leaf: &Certificate, issuer: &Certificate) -> Result<Self, Error> {
        Ok(OcspRequestBuilder {
            id: CertId::new(leaf, issuer)?,
            nonce: None,
        })
    }

    /// Switches the CertID hash algorithm. Accepted: `id-sha1`, `id-sha256`,
    /// `id-sha384`, `id-sha512`.
    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.id.hash = hash;
        self
    }

    /// Embeds `nonce` verbatim as the `id-pkix-ocsp-nonce` extension
    /// (RFC 6960 §4.4.1, RFC 9654 §2.1). The nonce body must be 32-128 octets;
    /// other lengths are rejected by this setter.
    ///
    /// The same nonce is later passed to
    /// [`OcspResponse::check_for_cert_with_nonce`] to bind request and
    /// response, preventing replay of a stale-but-still-fresh-looking
    /// stapled response.
    pub fn nonce(mut self, nonce: &[u8]) -> Result<Self, Error> {
        self.nonce = Some(RequestNonce::new(nonce)?);
        Ok(self)
    }

    /// Generates a 32-byte nonce from `rng`. A failed draw returns
    /// [`Error::Entropy`] and discards any partially written bytes.
    pub fn random_nonce<R: RngCore + CryptoRng>(mut self, rng: &mut R) -> Result<Self, Error> {
        let mut buf = [0u8; RANDOM_NONCE_LEN];
        rng.try_fill_bytes(&mut buf).map_err(Error::Entropy)?;
        self.nonce = Some(RequestNonce::new(&buf)?);
        Ok(self)
    }

    /// Encodes the `OCSPRequest` DER. Performs no signature - the request
    /// is unsigned (RFC 6960 §4.1.2 leaves `optionalSignature` truly
    /// optional, and real-world responders accept the unsigned form).
    pub fn build(self) -> Result<OcspRequest, Error> {
        let cert_id = self.id.to_der();

        // Request ::= SEQUENCE { reqCert CertID, singleRequestExtensions? }
        let request_one = encode_sequence(&cert_id);
        // requestList SEQUENCE OF Request - exactly one entry here.
        let request_list = encode_sequence(&request_one);

        // requestExtensions [2] EXPLICIT Extensions OPTIONAL.
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&request_list);
        if let Some(bytes) = &self.nonce {
            let extensions = super::extension::encode_extensions(&[nonce_extension(&bytes.0)]);
            tbs.extend_from_slice(&encode_context(2, &extensions));
        }
        let tbs_request = encode_sequence(&tbs);

        // OCSPRequest ::= SEQUENCE { tbsRequest, optionalSignature? } - we
        // omit the signature.
        let der = encode_sequence(&tbs_request);
        Ok(OcspRequest {
            der,
            nonce: self.nonce,
        })
    }
}

impl OcspRequest {
    /// The DER encoding ready to POST to the responder
    /// (`application/ocsp-request`, RFC 6960 §A.1).
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the nonce body the builder embedded, if any. Pass this to
    /// [`OcspResponse::check_for_cert_with_nonce`] when validating the
    /// matching response.
    pub fn nonce(&self) -> Option<&[u8]> {
        self.nonce.as_ref().map(|nonce| nonce.0.as_slice())
    }
}

#[cfg(test)]
mod tests;

#[test]
fn debug_omits_payloads() {
    let request = OcspRequest {
        der: alloc::vec![219;4096],
        nonce: Some(RequestNonce::new(&[219; 32]).unwrap()),
    };
    let text = alloc::format!("{request:?} {request:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
