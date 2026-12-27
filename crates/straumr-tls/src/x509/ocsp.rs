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
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, PemLabel, Reader, algorithm_identifier, encode_bit_string,
    encode_context, encode_integer, encode_octet_string, encode_oid, encode_sequence, encode_tlv,
    pem_decode, pem_encode, tag,
};
use straumr_crypto::hash::{sha1, sha256, sha384, sha512};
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

/// One row of the BasicOCSPResponse `responses` list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspSingleResponse {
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
    /// `CertStatus` mapped to a Rust enum.
    pub status: OcspCertStatus,
    /// `thisUpdate` - the time at which this status is asserted to be
    /// authoritative.
    pub this_update: Time,
    /// Optional `nextUpdate` - the time after which the status may not be
    /// authoritative any longer.
    pub next_update: Option<Time>,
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
    pub status: OcspCertStatus,
    pub signer: OcspSigner,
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
    check_response_nonce(nonce)?;
    Ok(nonce)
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

impl core::error::Error for OcspError {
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
            Error::DisallowedAlgorithm | Error::DisallowedKey => Self::SignaturePolicy,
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

impl core::error::Error for OcspCheckError {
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
/// let opts = OcspCheckOptions::new(policy, now).with_nonce(nonce);
/// let _status = resp.check_for_cert_with_options(leaf, issuer, &opts).unwrap();
/// # }
/// ```
#[derive(Clone)]
pub struct OcspCheckOptions<'a> {
    pub(crate) policy: &'a SignaturePolicy,
    pub(crate) now: &'a Time,
    nonce: Option<&'a [u8]>,
    max_age: Option<u64>,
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
    pub const DEFAULT_MAX_AGE: u64 = 24 * 60 * 60;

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
            max_age: Some(Self::DEFAULT_MAX_AGE),
        }
    }

    /// Requires the response to echo `nonce` byte-for-byte (RFC 6960 §4.4.1).
    /// Use when a fresh `OCSPRequest` is dispatched over a network; a missing
    /// or mismatched nonce fails closed. Stapled-OCSP callers leave this unset.
    pub fn with_nonce(mut self, nonce: &'a [u8]) -> Self {
        self.nonce = Some(nonce);
        self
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
        self.max_age = Some(max_age);
        self
    }

    /// Lets a response without `nextUpdate` count for ever. A captured `good` can
    /// then be replayed for the life of the certificate, see
    /// [`with_max_age`](Self::with_max_age).
    pub fn without_max_age(mut self) -> Self {
        self.max_age = None;
        self
    }
}

impl OcspResponse {
    /// Reads all of a successful `BasicOCSPResponse`, the only type of response there is in
    /// RFC 6960. It is refused for anything that is not strict DER or left over, but for a
    /// version 1 that is spelled out, for an extension that is there twice, and for more than
    /// 64 extensions in one list. So it is if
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

    /// Finds the first `SingleResponse` that names `leaf` under `issuer`. A
    /// response can hold others: a check of the certificate counts them all.
    /// Compares
    /// `(issuerNameHash, issuerKeyHash, serial)` after recomputing the hashes
    /// under the responder's chosen algorithm - this lets a single OCSP
    /// response be matched regardless of whether the responder used SHA-1
    /// (the RFC 6960 §4.3 default) or SHA-256/384/512.
    ///
    /// It fails if one of the two certificates cannot be read.
    pub fn find_response_for(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
    ) -> Result<Option<&OcspSingleResponse>, Error> {
        // RFC 6960 §4.1.1: issuerNameHash is the hash of the *full* DER `Name`
        // TLV (tag + length + content) of the certificate's issuer field,
        // exactly as conformant responders (OpenSSL, Let's Encrypt) compute it.
        let bits = issuer.subject_public_key_bits()?;
        let serial = leaf.serial_number()?;
        Ok(self.rows_about(&serial, leaf.issuer_der()?, bits).next())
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
            let matches = Certificate::from_der(der.to_vec()).and_then(|cert| {
                let (subject, bits) = (cert.subject_der()?, cert.subject_public_key_bits()?);
                Ok(self.names(subject, bits))
            });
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
    /// §4.2.2.3): the issuer, as `None`, and then whoever it brought along. Each
    /// of `issuer_names` is a name of the issuer. The key that the hash of a
    /// `byKey` is compared with is the one in `issuer_spki_der`, as it is spelled
    /// there.
    pub(crate) fn signers(
        &self,
        issuer_names: &[&[u8]],
        issuer_spki_der: &[u8],
    ) -> Result<Vec<Option<Embedded<'_>>>, OcspCheckError> {
        let bits = key_bits(issuer_spki_der)?;
        let issuer = issuer_names.iter().any(|name| self.names(name, bits));
        let signers: Vec<_> = issuer
            .then_some(None)
            .into_iter()
            .chain(self.named(issuer)?.into_iter().map(Some))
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
            .rows_about(serial, issuer_name_der, key_bits(issuer_spki_der)?)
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
                Some(got) if got == expected_nonce => {}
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
        serial: &'q SerialNumber,
        issuer_name_tlv: &'q [u8],
        issuer_key_bits: &'q [u8],
    ) -> impl Iterator<Item = &'r OcspSingleResponse> + use<'r, 'q> {
        // Rows mostly share an algorithm, so each pair is hashed once.
        let mut hashed = alloc::collections::BTreeMap::new();
        self.rows.iter().filter(move |row| {
            if row.serial != *serial {
                return false;
            }
            // Unknown wire algorithms cannot match this certificate.
            let Some(hash) = OcspHash::from_oid(row.hash_alg_oid.as_oid()) else {
                return false;
            };
            let (name, key) = hashed
                .entry(hash)
                .or_insert_with(|| (hash.digest(issuer_name_tlv), hash.digest(issuer_key_bits)));
            row.issuer_name_hash == *name && row.issuer_key_hash == *key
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
    max_age: Option<u64>,
    now: &Time,
) -> Result<(), OcspCheckError> {
    let seconds = |time: &Time| time.to_unix_checked().ok_or(OcspCheckError::InvalidTime);
    let now = seconds(now)?;
    let start = seconds(this_update)?;
    let end = match (next_update, max_age) {
        (Some(next), _) => Bound::Excluded(seconds(next)?),
        (None, Some(max_age)) => Bound::Included(start.saturating_add(max_age)),
        (None, None) => Bound::Unbounded,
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
        hash_alg_oid: hash_alg.oid().into(),
        issuer_name_hash,
        issuer_key_hash,
        serial,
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
    fn oid(self) -> Oid<'static> {
        match self {
            Self::Sha1 => algorithm_oid::ID_SHA1,
            Self::Sha256 => algorithm_oid::ID_SHA256,
            Self::Sha384 => algorithm_oid::ID_SHA384,
            Self::Sha512 => algorithm_oid::ID_SHA512,
        }
    }

    fn from_oid(oid: Oid<'_>) -> Option<Self> {
        [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|hash| hash.oid() == oid)
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1(bytes).to_vec(),
            Self::Sha256 => sha256(bytes).to_vec(),
            Self::Sha384 => sha384(bytes).to_vec(),
            Self::Sha512 => sha512(bytes).to_vec(),
        }
    }
}

#[derive(Clone, Debug)]
struct CertId {
    // RFC 6960 §4.1.1 hashes the complete issuer Name TLV.
    issuer_name_tlv: Vec<u8>,
    issuer_key_bits: Vec<u8>,
    serial: SerialNumber,
    hash: OcspHash,
}

impl CertId {
    fn new(leaf: &Certificate, issuer: &Certificate) -> Result<Self, Error> {
        Ok(Self {
            issuer_name_tlv: leaf.issuer_der()?.to_vec(),
            issuer_key_bits: issuer.subject_public_key_bits()?.to_vec(),
            serial: leaf.serial_number()?,
            hash: OcspHash::Sha1,
        })
    }

    fn to_der(&self) -> Vec<u8> {
        // With NULL, the form that historical responders emit.
        let mut body = algorithm_identifier(self.hash.oid(), true);
        body.extend_from_slice(&encode_octet_string(
            &self.hash.digest(&self.issuer_name_tlv),
        ));
        body.extend_from_slice(&encode_octet_string(
            &self.hash.digest(&self.issuer_key_bits),
        ));
        body.extend_from_slice(&encode_integer(self.serial.magnitude()));
        encode_sequence(&body)
    }
}

fn check_response_nonce(bytes: &[u8]) -> Result<(), Error> {
    if !(MIN_RESPONSE_NONCE..=MAX_NONCE).contains(&bytes.len()) {
        return Err(Error::Malformed(Fault::ResponseNonceLength));
    }
    Ok(())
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
#[derive(Clone, Debug)]
pub struct OcspResponseBuilder {
    id: CertId,
    status: OcspCertStatus,
    this_update: Time,
    next_update: Option<Time>,
    produced_at: Option<Time>,
    /// The issuer's own `Name` TLV, for a response signed by it.
    issuer_subject_tlv: Vec<u8>,
    responder_id_by_key: bool,
    /// The certificate that is named as the signer in place of the issuer.
    responder: Option<Vec<u8>>,
    certs: Vec<Vec<u8>>,
    nonce: Option<Vec<u8>>,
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
        check_current((&this_update, next_update.as_ref()), None, &this_update)
            .map_err(|_| Error::Malformed(Fault::OcspWindow))?;
        Ok(OcspResponseBuilder {
            id: CertId::new(leaf, issuer)?,
            status,
            this_update,
            next_update,
            produced_at: None,
            issuer_subject_tlv: issuer.subject_der()?.to_vec(),
            responder_id_by_key: true,
            responder: None,
            certs: Vec::new(),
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
        self.responder_id_by_key = false;
        self
    }

    /// Embeds `responder_cert_der` as `BasicOCSPResponse.certs[0]`. The signer
    /// passed to [`sign`](Self::sign) is then interpreted as the delegated
    /// responder's key (not the issuer's), and the ResponderID names that
    /// certificate: the client validates the
    /// responder cert against the issuer and verifies the OCSP signature with
    /// the responder cert's public key. One that cannot be read fails at sign time.
    pub fn delegated_responder_cert(mut self, responder_cert_der: Vec<u8>) -> Self {
        self.certs.insert(0, responder_cert_der.clone());
        self.responder = Some(responder_cert_der);
        self
    }

    /// Embeds something that the ResponderID does not speak of, before all else.
    #[cfg(test)]
    pub(crate) fn embed(mut self, der: Vec<u8>) -> Self {
        self.certs.insert(0, der);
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
        check_response_nonce(nonce)?;
        self.nonce = Some(nonce.to_vec());
        Ok(self)
    }

    /// Signs the response, producing a complete RFC 6960 `OCSPResponse` with
    /// `responseStatus = successful` and the BasicOCSPResponse inside.
    pub fn sign(self, signer: &CertSigner<'_>) -> Result<OcspResponse, Error> {
        let tbs = self.build_tbs_response_data()?;
        let algid = signer.algorithm_identifier();
        let signature = signer.sign(&tbs)?;
        PreparedOcsp {
            tbs,
            algid,
            certs: self.certs,
        }
        .finish(&signature)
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
        Ok(PreparedOcsp {
            tbs,
            algid: sig_alg.algorithm_identifier(),
            certs: self.certs,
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
            None => (&self.issuer_subject_tlv[..], &self.id.issuer_key_bits[..]),
        };
        let responder_id = if self.responder_id_by_key {
            // byKey [2] EXPLICIT KeyHash - KeyHash ::= OCTET STRING (SHA-1).
            encode_context(2, &encode_octet_string(&sha1(key_bits)))
        } else {
            // byName [1] EXPLICIT Name - the full Name TLV.
            encode_context(1, name)
        };

        // ResponseData (omit version, accept the default v1).
        let produced_at = self.produced_at.as_ref().unwrap_or(&self.this_update);
        let mut td = Vec::new();
        td.extend_from_slice(&responder_id);
        td.extend_from_slice(&produced_at.to_generalized_time(TimeField::ProducedAt)?);
        td.extend_from_slice(&responses);
        if let Some(bytes) = &self.nonce {
            let extensions = super::extension::encode_extensions(&[nonce_extension(bytes)]);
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
    algid: Vec<u8>,
    certs: Vec<Vec<u8>>,
}

impl PreparedOcsp {
    /// The DER `tbsResponseData` bytes the external signer must sign. The
    /// signer applies the hash/padding of the algorithm passed to
    /// [`OcspResponseBuilder::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `OCSPResponse` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgId`] variant). An empty one is [`Error::Malformed`].
    /// All of it is read back before it is handed out, but for the certificates in it.
    pub fn finish(self, signature: &[u8]) -> Result<OcspResponse, Error> {
        OcspResponse::from_der(self.assemble(signature)).map_err(|error| match error {
            OcspError::Invalid(error) => error,
            // `assemble` writes the status of success and the basic type, and the builder no
            // extension but a nonce, which is not critical.
            error => unreachable!("not written here: {error:?}"),
        })
    }

    fn assemble(self, signature: &[u8]) -> Vec<u8> {
        // BasicOCSPResponse SEQUENCE { tbs, sigAlg, signature, [0] certs OPTIONAL }.
        let mut bocsp = Vec::new();
        bocsp.extend_from_slice(&self.tbs);
        bocsp.extend_from_slice(&self.algid);
        bocsp.extend_from_slice(&encode_bit_string(signature));
        if !self.certs.is_empty() {
            // certs [0] EXPLICIT SEQUENCE OF Certificate.
            let certs_seq = encode_sequence(&self.certs.concat());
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
#[derive(Clone, Debug)]
pub struct OcspRequest {
    der: Vec<u8>,
    nonce: Option<Vec<u8>>,
}

/// Builder for an [`OcspRequest`]. Configure the hash algorithm and the
/// nonce (if any), then call [`build`](Self::build).
#[derive(Clone, Debug)]
pub struct OcspRequestBuilder {
    id: CertId,
    nonce: Option<Vec<u8>>,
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
        if !(MIN_REQUEST_NONCE..=MAX_NONCE).contains(&nonce.len()) {
            return Err(Error::Malformed(Fault::RequestNonceLength));
        }
        self.nonce = Some(nonce.to_vec());
        Ok(self)
    }

    /// Generates a 32-byte nonce from `rng`. A failed draw returns
    /// [`Error::Entropy`] and discards any partially written bytes.
    pub fn random_nonce<R: RngCore + CryptoRng>(mut self, rng: &mut R) -> Result<Self, Error> {
        let mut buf = [0u8; RANDOM_NONCE_LEN];
        rng.try_fill_bytes(&mut buf).map_err(Error::Entropy)?;
        self.nonce = Some(buf.to_vec());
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
            let extensions = super::extension::encode_extensions(&[nonce_extension(bytes)]);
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
        self.nonce.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::fault::NameRule;
    use crate::x509::{
        CertSigner, Certificate, DistinguishedName, Extension, KeyPurpose, Time, Validity,
        extension,
    };
    use alloc::vec;
    use straumr_crypto::der::encode_null;
    use straumr_crypto::ec::BoxedEcdsaPrivateKey;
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

    fn responder() -> BoxedEcdsaPrivateKey {
        crate::test_util::p384_key(b"ocsp-responder")
    }

    /// Build a self-signed issuer + a leaf certificate it signed. The pair
    /// is the minimum substrate the OCSP code needs to compute CertID
    /// fields and route the verification.
    fn issuer_and_leaf() -> (Certificate, Certificate, BoxedRsaPrivateKey) {
        let issuer_key = rsa_a();
        let issuer_dn = DistinguishedName::common_name("OCSP test root");
        let issuer = Certificate::self_signed_general(
            &CertSigner::Rsa(&issuer_key),
            &issuer_dn,
            &validity(),
            1,
            true,
            &[],
        )
        .expect("self-sign issuer");

        let leaf_key = rsa_b();
        let leaf_dn = DistinguishedName::common_name("OCSP test leaf");
        let signer = CertSigner::Rsa(&issuer_key);
        let leaf_extensions = vec![extension::basic_constraints(false, None).unwrap()];
        let leaf = Certificate::issue_with_extensions(
            &signer,
            &issuer_dn,
            &leaf_dn,
            &AnyPublicKey::Rsa(leaf_key.public_key().clone()),
            &validity(),
            42,
            &leaf_extensions,
        )
        .expect("issue leaf");

        (issuer, leaf, issuer_key)
    }

    /// `from_pem` must apply the same trailing-bytes check as `from_der`.
    #[test]
    fn from_pem_rejects_trailing_bytes() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .sign(&CertSigner::Rsa(&issuer_key))
            .unwrap();
        let mut der = resp.to_der().to_vec();
        der.push(0x00);
        assert!(OcspResponse::from_der(der.clone()).is_err());
        assert!(OcspResponse::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
        OcspResponse::from_pem(&resp.to_pem()).unwrap();
    }

    /// A `BasicOCSPResponse` signed `id-RSASSA-PSS` by an issuer whose
    /// certificate carries a plain `rsaEncryption` key: the signature's
    /// `RSASSA-PSS-params` pick the digest (SHA-384 here, which used to be
    /// verified as SHA-256 and fail), the policy gate whitelists that entry,
    /// and the full `check_for_cert` path accepts the response.
    #[test]
    fn pss_signed_response_verifies_under_its_parameters() {
        use straumr_crypto::keys::PssParams;
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        for hash in [
            straumr_crypto::hash::HashId::Sha256,
            straumr_crypto::hash::HashId::Sha384,
            straumr_crypto::hash::HashId::Sha512,
        ] {
            let signer = CertSigner::RsaPss(&issuer_key, hash);
            let resp = OcspResponseBuilder::good(
                &leaf,
                &issuer,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Some(Time::utc(2026, 1, 8, 0, 0, 0)),
            )
            .unwrap()
            .sign(&signer)
            .unwrap();
            assert_eq!(resp.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
            assert_eq!(
                resp.signature_algorithm().unwrap().pss_params(),
                Some(&PssParams::for_hash(hash))
            );
            let issuer_pub = issuer.subject_public_key().unwrap();
            assert!(matches!(issuer_pub, AnyPublicKey::Rsa(_)));
            resp.verify_signature_with(&issuer_pub).unwrap();
            resp.verify_signature_with_policy(&issuer_pub, &SignaturePolicy::modern())
                .unwrap();
            let without = SignaturePolicy::empty()
                .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256);
            assert!(matches!(
                resp.verify_signature_with_policy(&issuer_pub, &without),
                Err(OcspCheckError::SignaturePolicy)
            ));
            assert_eq!(
                resp.check_for_cert(&leaf, &issuer, &now).unwrap(),
                OcspCertStatus::Good
            );
            let mut der = resp.to_der().to_vec();
            let i = der.len() * 2 / 3;
            der[i] ^= 0x01;
            if let Ok(bad) = OcspResponse::from_der(der) {
                assert!(bad.verify_signature_with(&issuer_pub).is_err());
            }
        }
    }

    #[test]
    fn good_roundtrip_and_verify() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();

        // Round-trip through DER + PEM.
        let from_der = OcspResponse::from_der(resp.to_der().to_vec()).unwrap();
        assert_eq!(from_der, resp);
        let pem = resp.to_pem();
        assert!(pem.contains("BEGIN OCSP RESPONSE"));
        let from_pem = OcspResponse::from_pem(&pem).unwrap();
        assert_eq!(from_pem, resp);

        // Locates the row + reports Good.
        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        assert_eq!(single.status, OcspCertStatus::Good);
        // OCSP carries GeneralizedTime (the 15-byte `YYYYMMDDHHMMSSZ` form);
        // `Time::utc` builds the 13-byte UTCTime repr. Same instant, different
        // string - compare on the underlying Unix epoch.
        assert_eq!(
            single.this_update.to_unix_checked().unwrap(),
            Time::utc(2026, 1, 1, 0, 0, 0).to_unix_checked().unwrap()
        );
        assert_eq!(
            single
                .next_update
                .as_ref()
                .map(|time| time.to_unix_checked().unwrap()),
            Some(Time::utc(2026, 1, 8, 0, 0, 0).to_unix_checked().unwrap())
        );

        // Signature verifies under the issuer key.
        resp.verify_signature_with(&signer.public_key()).unwrap();
    }

    // RFC 6960 §4.1.1: issuerNameHash must be the hash of the FULL
    // DER `Name` TLV (tag + length + content), matching what OpenSSL / Let's
    // Encrypt emit - NOT the hash of just the SEQUENCE content. This pins the
    // emitted hash to the conformant value so a regression back to hashing the
    // stripped body is caught.
    #[test]
    fn issuer_name_hash_is_over_full_name_tlv() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();

        // The full Name TLV (what subject_der returns) is the conformant input.
        let full_name_tlv = issuer.subject_der().unwrap();
        let expected = sha1(full_name_tlv).to_vec();
        assert_eq!(single.issuer_name_hash, expected);

        // And it must NOT equal the hash over the stripped SEQUENCE content -
        // the old (self-consistent but non-interoperable) behavior.
        let mut r = Reader::new(full_name_tlv);
        let content = r.read_tlv(tag::SEQUENCE).unwrap();
        assert_ne!(single.issuer_name_hash, sha1(content).to_vec());

        // Matching still works end-to-end with the corrected hashing.
        assert_eq!(single.status, OcspCertStatus::Good);
    }

    #[test]
    fn revoked_with_reason_roundtrip() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        let resp = OcspResponseBuilder::revoked(
            &leaf,
            &issuer,
            Time::utc(2026, 6, 1, 0, 0, 0),
            None,
            Time::utc(2026, 5, 1, 0, 0, 0),
            Some(CrlReason::KeyCompromise),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();

        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        match &single.status {
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            } => {
                // GeneralizedTime round-trip - compare on the instant.
                assert_eq!(
                    revocation_time.to_unix_checked().unwrap(),
                    Time::utc(2026, 5, 1, 0, 0, 0).to_unix_checked().unwrap()
                );
                assert_eq!(*reason, Some(CrlReason::KeyCompromise));
            }
            other => panic!("expected revoked, got {other:?}"),
        }
        resp.verify_signature_with(&signer.public_key()).unwrap();
    }

    #[test]
    fn unknown_status_decodes() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        // No builder shortcut for Unknown - exercise it by injecting the
        // status directly through the with_status seam.
        let resp = OcspResponseBuilder::with_status(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            None,
            OcspCertStatus::Unknown,
        )
        .unwrap()
        .sign(&signer)
        .unwrap();

        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        assert_eq!(single.status, OcspCertStatus::Unknown);
    }

    #[test]
    fn responder_id_by_name() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .responder_id_by_name()
            .sign(&signer)
            .unwrap();

        resp.verify_signature_with(&signer.public_key()).unwrap();
        // And the row matches the same way.
        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        assert_eq!(single.status, OcspCertStatus::Good);
    }

    #[test]
    fn delegated_responder_cert_extraction() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let issuer_signer = CertSigner::Rsa(&issuer_key);

        // Issue a delegated responder cert. It's signed by the issuer and
        // carries id-kp-OCSPSigning EKU + the id-pkix-ocsp-nocheck marker.
        let responder_key = responder();
        let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
        let responder_dn = DistinguishedName::common_name("OCSP delegated responder");
        let mut responder_extensions = vec![extension::basic_constraints(false, None).unwrap()];
        responder_extensions.push(Extension {
            oid: oid::EXT_KEY_USAGE.into(),
            critical: false,
            value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
        });
        responder_extensions.push(Extension {
            oid: oid::ID_PKIX_OCSP_NOCHECK.into(),
            critical: false,
            value: encode_null(),
        });
        let responder_cert = Certificate::issue_with_extensions(
            &issuer_signer,
            &issuer.subject().unwrap(),
            &responder_dn,
            &responder_pub,
            &validity(),
            99,
            &responder_extensions,
        )
        .expect("issue responder");

        // Keep the responder ID but supply only an unreadable certificate.
        let mut builder =
            OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
                .unwrap()
                .delegated_responder_cert(responder_cert.to_der().to_vec());
        builder.certs.clear();
        let bad = vec![0x30, 0];
        // A SEQUENCE is all that `from_der` asks for: the subject is what fails.
        let unreadable = Certificate::from_der(bad.clone()).unwrap();
        let expected = unreadable.subject_der().unwrap_err();
        let resp = builder
            .embed(bad)
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();
        assert_eq!(resp.delegated_responder_cert().err(), Some(expected));

        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .delegated_responder_cert(responder_cert.to_der().to_vec())
            .embed(vec![0x30, 0])
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();

        // Extract the embedded cert.
        let extracted = resp.delegated_responder_cert().unwrap().unwrap();
        assert_eq!(extracted.to_der(), responder_cert.to_der());

        // The OCSP signature verifies under the responder's public key, not
        // the issuer's.
        resp.verify_signature_with(&extracted.subject_public_key().unwrap())
            .unwrap();
        // It does NOT verify under the issuer's key - different signing key.
        assert!(
            resp.verify_signature_with(&issuer_signer.public_key())
                .is_err()
        );

        // The responder cert chain back to the issuer: signed by the issuer,
        // and carries id-kp-OCSPSigning in its EKU.
        let issuer_pub = issuer_signer.public_key();
        extracted.verify_signature_with(&issuer_pub).unwrap();
        let ekus = extracted.extended_key_usages().unwrap();
        assert!(ekus.contains(&KeyPurpose::OCSP_SIGNING));
    }

    /// Build a delegated OCSP responder cert (signed by `issuer_key`, carrying
    /// the `id-kp-OCSPSigning` EKU) whose own validity window is `validity`,
    /// plus a `good` OCSP response signed by that responder and embedding the
    /// cert in `BasicOCSPResponse.certs[0]`. It is of 2026-06-01 and names no
    /// `nextUpdate`.
    fn delegated_good_response(
        issuer: &Certificate,
        leaf: &Certificate,
        issuer_key: &BoxedRsaPrivateKey,
        responder_validity: &Validity,
    ) -> OcspResponse {
        let issuer_signer = CertSigner::Rsa(issuer_key);
        let responder_key = responder();
        let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
        let responder_dn = DistinguishedName::common_name("OCSP delegated responder");
        let responder_extensions = vec![
            extension::basic_constraints(false, None).unwrap(),
            Extension {
                oid: oid::EXT_KEY_USAGE.into(),
                critical: false,
                value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
            },
        ];
        let responder_cert = Certificate::issue_with_extensions(
            &issuer_signer,
            &issuer.subject().unwrap(),
            &responder_dn,
            &responder_pub,
            responder_validity,
            99,
            &responder_extensions,
        )
        .expect("issue responder");

        OcspResponseBuilder::good(leaf, issuer, Time::utc(2026, 6, 1, 0, 0, 0), None)
            .unwrap()
            .delegated_responder_cert(responder_cert.to_der().to_vec())
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap()
    }

    #[test]
    fn pki_delegation_requires_issuer_and_signing_usage() {
        use crate::x509::KeyUsageBits as Ku;
        use straumr_crypto::hash::Sha512;
        let (issuer, leaf, ca) = issuer_and_leaf();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let key = rsa_b();
        let good = || OcspResponseBuilder::good(&leaf, &issuer, now, None).unwrap();
        let direct = good()
            .embed(vec![0x30, 0])
            .sign(&CertSigner::Rsa(&ca))
            .unwrap();
        let policy = SignaturePolicy::modern();
        let check = |response: &OcspResponse| {
            response.check_for_cert_with_issuer_info(
                &leaf,
                issuer.subject_der().unwrap(),
                issuer.spki_der().unwrap(),
                &OcspCheckOptions::new(&policy, &now),
            )
        };
        assert!(direct.check_for_cert(&leaf, &issuer, &now).is_ok());
        assert_eq!(check(&direct).unwrap().signer, OcspSigner::Issuer);
        for (name, usage, accepted) in [
            (issuer.subject().unwrap(), Ku::NON_REPUDIATION, true),
            (issuer.subject().unwrap(), Ku::DIGITAL_SIGNATURE, true),
            (issuer.subject().unwrap(), Ku::KEY_ENCIPHERMENT, false),
            (
                DistinguishedName::common_name("another CA")
                    .to_name()
                    .unwrap(),
                Ku::DIGITAL_SIGNATURE,
                false,
            ),
        ] {
            let prepared = Certificate::prepare(
                SignatureAlgId::RsaPkcs1(straumr_crypto::hash::HashId::Sha512),
                &name,
                &DistinguishedName::common_name("responder"),
                &AnyPublicKey::Rsa(key.public_key().clone()),
                &validity(),
                12,
                &[
                    extension::key_usage(usage).unwrap(),
                    extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                ],
            )
            .unwrap();
            let signature = ca.sign_pkcs1v15::<Sha512>(prepared.tbs()).unwrap();
            let cert = prepared.finish(&signature).unwrap();
            let response = good()
                .delegated_responder_cert(cert.to_der().to_vec())
                .prepare(SignatureAlgId::RsaPkcs1(
                    straumr_crypto::hash::HashId::Sha512,
                ))
                .unwrap();
            let signature = key.sign_pkcs1v15::<Sha512>(response.tbs()).unwrap();
            let response = response.finish(&signature).unwrap();
            assert_eq!(
                response.check_for_cert(&leaf, &issuer, &now).is_ok(),
                accepted
            );
            if accepted {
                assert_eq!(
                    check(&response).unwrap().signer,
                    OcspSigner::Delegated(cert)
                );
            }
        }
    }

    // A delegated OCSP responder must be an end-entity, not a CA. A
    // cert with basicConstraints CA:TRUE that also carries id-kp-OCSPSigning
    // must be rejected as a delegated responder - a sub-CA must not double as a
    // status responder.
    #[test]
    fn check_for_cert_rejects_ca_true_delegated_responder() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let issuer_signer = CertSigner::Rsa(&issuer_key);
        let responder_key = responder();
        let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
        let responder_dn = DistinguishedName::common_name("OCSP CA responder");
        // CA:TRUE - the only difference from the accepted-responder shape - plus
        // the load-bearing id-kp-OCSPSigning EKU.
        let responder_extensions = vec![
            extension::basic_constraints(true, None).unwrap(),
            Extension {
                oid: oid::EXT_KEY_USAGE.into(),
                critical: false,
                value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
            },
        ];
        let responder_cert = Certificate::issue_with_extensions(
            &issuer_signer,
            &issuer.subject().unwrap(),
            &responder_dn,
            &responder_pub,
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            100,
            &responder_extensions,
        )
        .expect("issue responder");

        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .delegated_responder_cert(responder_cert.to_der().to_vec())
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();

        let now = Time::utc(2026, 6, 1, 0, 0, 0);
        assert!(matches!(
            resp.check_for_cert(&leaf, &issuer, &now),
            Err(OcspCheckError::ResponderCa)
        ));

        // Sanity: an otherwise-identical CA:FALSE responder IS accepted, so the
        // rejection above is attributable to basicConstraints alone.
        let ok = delegated_good_response(
            &issuer,
            &leaf,
            &issuer_key,
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
        );
        assert_eq!(
            ok.check_for_cert(&leaf, &issuer, &now).unwrap(),
            OcspCertStatus::Good
        );
    }

    // A delegated responder cert carrying a critical extension we don't
    // recognize must be rejected (RFC 5280 §4.2) - the responder never passes
    // through the chain validator's unknown-critical-extension screen, so the
    // OCSP path has to enforce it itself.
    #[test]
    fn check_for_cert_rejects_unknown_critical_extension_on_responder() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let issuer_signer = CertSigner::Rsa(&issuer_key);
        let responder_key = responder();
        let responder_pub = AnyPublicKey::Ecdsa(responder_key.public_key());
        let responder_dn = DistinguishedName::common_name("OCSP critical-ext responder");
        // Same accepted-responder shape as `delegated_good_response`, plus one
        // unknown critical extension (a made-up private-arc OID).
        let responder_extensions = vec![
            extension::basic_constraints(false, None).unwrap(),
            Extension {
                oid: oid::EXT_KEY_USAGE.into(),
                critical: false,
                value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
            },
            Extension {
                oid: straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1).into(),
                critical: true,
                value: encode_null(),
            },
        ];
        let responder_cert = Certificate::issue_with_extensions(
            &issuer_signer,
            &issuer.subject().unwrap(),
            &responder_dn,
            &responder_pub,
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            101,
            &responder_extensions,
        )
        .expect("issue responder");

        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .delegated_responder_cert(responder_cert.to_der().to_vec())
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();

        let now = Time::utc(2026, 6, 1, 0, 0, 0);
        assert!(matches!(
            resp.check_for_cert(&leaf, &issuer, &now),
            Err(OcspCheckError::ResponderCriticalExtension(oid)) if oid.oid() == straumr_crypto::oid!(1,3,6,1,4,1,99999,1)
        ));

        // Sanity: the same extension marked non-critical is tolerated (RFC
        // 5280 §4.2 lets a verifier ignore unrecognized non-critical
        // extensions), pinning the rejection above on the critical flag.
        let responder_extensions = vec![
            extension::basic_constraints(false, None).unwrap(),
            Extension {
                oid: oid::EXT_KEY_USAGE.into(),
                critical: false,
                value: encode_sequence(&encode_oid(oid::ID_KP_OCSP_SIGNING)),
            },
            Extension {
                oid: straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1).into(),
                critical: false,
                value: encode_null(),
            },
        ];
        let responder_cert = Certificate::issue_with_extensions(
            &issuer_signer,
            &issuer.subject().unwrap(),
            &responder_dn,
            &responder_pub,
            &Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            ),
            102,
            &responder_extensions,
        )
        .expect("issue responder");
        let resp = OcspResponseBuilder::good(&leaf, &issuer, now, None)
            .unwrap()
            .delegated_responder_cert(responder_cert.to_der().to_vec())
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &now).unwrap(),
            OcspCertStatus::Good
        );
    }

    // A delegated responder cert must be inside its own validity window at
    // `now`. An attacker holding the key of an expired-but-once-valid
    // OCSPSigning cert could otherwise mint a forged "good" status forever.
    #[test]
    fn check_for_cert_rejects_expired_delegated_responder() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();

        // Responder cert expired well before `now` (2026-06-01).
        let expired = Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        );
        let resp = delegated_good_response(&issuer, &leaf, &issuer_key, &expired);
        let now = Time::utc(2026, 6, 1, 0, 0, 0);
        assert!(matches!(
            resp.check_for_cert(&leaf, &issuer, &now),
            Err(OcspCheckError::ResponderValidity)
        ));

        // A responder cert valid at `now` is accepted through the same path.
        let valid = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let resp = delegated_good_response(&issuer, &leaf, &issuer_key, &valid);
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &now).unwrap(),
            OcspCertStatus::Good
        );

        let policy = SignaturePolicy::modern();
        let later = Time::utc(2035, 1, 1, 0, 0, 0);
        assert_eq!(
            resp.check_for_cert_with_options(
                &leaf,
                &issuer,
                &OcspCheckOptions::new(&policy, &later)
            ),
            Err(OcspCheckError::ResponderValidity)
        );
    }

    #[test]
    fn verify_rejects_wrong_key_or_tamper() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .sign(&signer)
            .unwrap();

        // Wrong key (rsa_b vs issuer's rsa_a).
        let wrong = AnyPublicKey::Rsa(rsa_b().public_key().clone());
        assert!(resp.verify_signature_with(&wrong).is_err());

        // Tamper a TBS byte, in a hash so that all of it can still be read → signature no
        // longer covers it.
        let hash = &resp.responses()[0].issuer_name_hash;
        let mut der = resp.to_der().to_vec();
        let idx = der.windows(hash.len()).position(|w| w == hash).unwrap();
        der[idx] ^= 0x01;
        let tampered = OcspResponse::from_der(der).unwrap();
        assert!(
            tampered
                .verify_signature_with(&signer.public_key())
                .is_err()
        );
    }

    #[test]
    fn two_phase_external_signing_matches_one_shot() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);

        // One-shot, in-process signing.
        let one_shot =
            OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
                .unwrap()
                .sign(&signer)
                .unwrap();

        // Two-phase: the responder key is exercised only on the prepared TBS.
        let prepared =
            OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
                .unwrap()
                .prepare(SignatureAlgId::RsaPkcs1(
                    straumr_crypto::hash::HashId::Sha256,
                ))
                .unwrap();
        let sig = signer.sign(prepared.tbs()).unwrap();
        let two_phase = prepared.finish(&sig).unwrap();

        // RSA PKCS#1 v1.5 is deterministic → byte-identical to the one-shot path.
        assert_eq!(one_shot.to_der(), two_phase.to_der());
        // The externally assembled response verifies against the responder key.
        two_phase
            .verify_signature_with(&signer.public_key())
            .unwrap();
    }

    #[test]
    fn find_response_for_serial_magnitude() {
        // What a row says of a certificate is found by the magnitude of the serial, in full.
        // A responder can have rows for certificates that nobody here would read.
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let issuer_name = leaf.issuer_der().unwrap();
        let bits = issuer.subject_public_key_bits().unwrap();
        let revoked = OcspCertStatus::Revoked {
            revocation_time: from,
            reason: None,
        };
        // A row with this INTEGER body for the serial.
        let row = |body: &[u8], status: &OcspCertStatus| {
            let id = [
                algorithm_identifier(algorithm_oid::ID_SHA1, true),
                encode_octet_string(&sha1(issuer_name)),
                encode_octet_string(&sha1(bits)),
                encode_tlv(tag::INTEGER, body),
            ];
            let time = from.to_generalized_time(TimeField::Time).unwrap();
            let status = match status {
                OcspCertStatus::Good => encode_tlv(tag::context_primitive(0), &[]),
                _ => encode_tlv(tag::context(1), &time),
            };
            encode_sequence(&[encode_sequence(&id.concat()), status, time].concat())
        };
        let respond = |rows: &[Vec<u8>]| {
            let data = [
                encode_context(2, &encode_octet_string(&sha1(bits))),
                from.to_generalized_time(TimeField::Time).unwrap(),
                encode_sequence(&rows.concat()),
            ];
            let tbs = encode_sequence(&data.concat());
            let signature = signer.sign(&tbs).unwrap();
            let prepared = PreparedOcsp {
                tbs,
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            };
            OcspResponse::from_der(prepared.assemble(&signature))
        };
        let good = OcspCertStatus::Good;
        let malformed = Error::Der(straumr_crypto::der::Error::Malformed);
        for body in [&[][..], &[0x80], &[0xff, 0x7f], &[0, 0x7f], &[0, 0]] {
            let refused = respond(&[row(body, &good)]).err();
            assert_eq!(refused, Some(OcspError::Invalid(malformed)), "{body:02x?}");
        }
        // Zero, a sign pad that is needed, and one octet more than a certificate can have.
        for body in [&[0][..], &[0, 0x80], &[0x7f; 21]] {
            let response = respond(&[row(body, &good)]).unwrap();
            let found = |magnitude: &[u8]| {
                let serial = SerialNumber::from_magnitude(magnitude);
                response.rows_about(&serial, issuer_name, bits).count()
            };
            assert_eq!(found(body), 1, "{body:02x?}");
            assert_eq!(found(&[&[1], body].concat()), 0, "{body:02x?}");
            if let [_, end @ ..] = body
                && body[0] != 0
            {
                assert_eq!(found(end), 0);
            }
        }

        // The widest serial of a certificate, beside one that ends in the same 20 octets.
        let own = [0x80; 20];
        let algorithm = signer.algorithm_identifier();
        let subject = DistinguishedName::common_name("wide serial").to_der();
        let tbs = crate::x509::cert::build_tbs_raw(
            SerialNumber::from_magnitude(&own),
            issuer_name,
            &subject,
            &validity(),
            leaf.spki_der().unwrap(),
            &algorithm,
            &[],
        )
        .unwrap();
        let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
        let leaf = encode_sequence(&[tbs, algorithm, signature].concat());
        let leaf = Certificate::parse_der(&leaf).unwrap();
        let mine = |status| row(&[&[0][..], &own].concat(), status);
        let wider = |status| row(&[&[1][..], &own].concat(), status);
        for (own, other) in [(&good, &revoked), (&revoked, &good)] {
            for rows in [[mine(own), wider(other)], [wider(other), mine(own)]] {
                let response = respond(&rows).unwrap();
                assert_eq!(response.responses().len(), 2);
                let found = response.find_response_for(&leaf, &issuer).unwrap();
                assert_eq!(&found.unwrap().status, own);
                let status = response.check_for_cert(&leaf, &issuer, &from);
                assert_eq!(status.as_ref(), Ok(own));
            }
        }
    }

    /// The age of a response is counted in seconds since 1970, and to the end of them.
    #[test]
    fn a_response_is_judged_in_unix_time() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&key);
        let policy = SignaturePolicy::modern();
        let ancient = Time::utc(1969, 12, 31, 23, 59, 59);
        let at = |seconds| Time::from_unix(seconds);
        let respond = |this_update, next_update| {
            let mut builder = OcspResponseBuilder::good(&leaf, &issuer, at(1), None).unwrap();
            // The builder would refuse these. A responder need not be one of ours.
            builder.this_update = this_update;
            builder.next_update = next_update;
            let response = builder.sign(&signer).unwrap();
            OcspResponse::from_der(response.to_der().to_vec()).unwrap()
        };
        let good = Ok(OcspCertStatus::Good);
        let invalid = Err(OcspCheckError::InvalidTime);
        for (this_update, next_update, now, expected) in [
            (at(1), Some(at(3)), at(2), &good),
            (ancient, None, at(2), &invalid),
            (ancient, Some(at(3)), at(2), &invalid),
            (at(1), Some(ancient), at(2), &invalid),
            (at(1), Some(at(3)), ancient, &invalid),
        ] {
            let status = respond(this_update, next_update).check_for_cert(&leaf, &issuer, &now);
            assert_eq!(status, *expected);
        }

        // One second of age more than there is until the last second that a clock can say.
        let (response, last) = (respond(at(1), None), at(u64::MAX));
        for (max_age, expected) in [
            (u64::MAX, good.clone()),
            (u64::MAX - 1, good),
            (u64::MAX - 2, Err(OcspCheckError::MaxAgeExceeded)),
        ] {
            let options = OcspCheckOptions::new(&policy, &last).with_max_age(max_age);
            let status = response.check_for_cert_with_options(&leaf, &issuer, &options);
            assert_eq!(status, expected, "{max_age}");
        }
    }

    /// A `CertID` holds the name the certificate gives its issuer. The issuer's
    /// certificate can write its own name differently, and a responder named by
    /// it is named as it calls itself.
    #[test]
    fn the_certificate_says_what_its_issuer_is_called() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&key);
        let renamed = DistinguishedName::common_name("OCSP TEST ROOT");
        let renamed =
            Certificate::self_signed_general(&signer, &renamed, &validity(), 1, true, &[]).unwrap();
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        for by in [&issuer, &renamed] {
            let response = OcspResponseBuilder::good(&leaf, by, from, None)
                .unwrap()
                .responder_id_by_name();
            let tbs = response.build_tbs_response_data().unwrap();
            let own = encode_context(1, by.subject_der().unwrap());
            assert!(tbs.windows(own.len()).any(|bytes| bytes == own));
            let response = response.sign(&signer).unwrap();
            // The name the certificate uses is one of its issuer too.
            for issuer in [&issuer, &renamed] {
                let known = by.subject_der() == issuer.subject_der()
                    || by.subject_der() == leaf.issuer_der();
                assert_eq!(
                    response.check_for_cert(&leaf, issuer, &from),
                    if known {
                        Ok(OcspCertStatus::Good)
                    } else {
                        Err(OcspCheckError::ResponderId)
                    }
                );
            }
        }
        let hash = |issuer| {
            let request = OcspRequestBuilder::new(&leaf, issuer).unwrap();
            request.build().unwrap().to_der().to_vec()
        };
        assert_eq!(hash(&issuer), hash(&renamed));
    }

    /// Every row about the certificate counts, not the first: a revocation
    /// wins wherever it stands and whatever hash names it, a row that is not
    /// current spoils a good one, and the nonce binds whatever the rows say.
    #[test]
    fn every_matching_row_counts() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let until = Some(Time::utc(2026, 6, 1, 0, 0, 0));
        let old = Some(Time::utc(2026, 2, 1, 0, 0, 0));
        let now = Time::utc(2026, 3, 1, 0, 0, 0);
        let good = |until| OcspResponseBuilder::good(&leaf, &issuer, from, until).unwrap();
        let revoked =
            |until| OcspResponseBuilder::revoked(&leaf, &issuer, from, until, from, None).unwrap();
        let row = |builder: OcspResponseBuilder| {
            let tbs = builder.build_tbs_response_data().unwrap();
            let mut data = Reader::new(&tbs);
            let mut data = data.read_sequence().unwrap();
            data.read_any().unwrap();
            data.read_any().unwrap();
            data.read_sequence()
                .unwrap()
                .read_element()
                .unwrap()
                .to_vec()
        };
        let respond = |rows: &[Vec<u8>]| {
            let named = sha1(issuer.subject_public_key_bits().unwrap());
            let mut data = encode_context(2, &encode_octet_string(&named));
            data.extend_from_slice(&from.to_generalized_time(TimeField::Time).unwrap());
            data.extend_from_slice(&encode_sequence(&rows.concat()));
            let tbs = encode_sequence(&data);
            let signer = CertSigner::Rsa(&key);
            let signature = signer.sign(&tbs).unwrap();
            PreparedOcsp {
                tbs,
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            }
            .finish(&signature)
            .unwrap()
        };
        let fine = row(good(until));
        let bad = row(revoked(until).hash_algorithm(OcspHash::Sha256));
        let stale = row(good(old));
        let was_bad = row(revoked(old));
        let mut inverted = good(until);
        inverted.next_update = Some(Time::utc(2025, 1, 1, 0, 0, 0));
        let inverted = row(inverted);
        let other =
            row(OcspResponseBuilder::revoked(&issuer, &issuer, from, until, from, None).unwrap());
        let mut unknown = good(until);
        unknown.status = OcspCertStatus::Unknown;
        let unknown = row(unknown);
        let taken_back = OcspCertStatus::Revoked {
            revocation_time: from,
            reason: None,
        };
        let policy = SignaturePolicy::modern();
        for (rows, expected) in [
            (vec![&fine, &fine], Ok(OcspCertStatus::Good)),
            (vec![&fine, &other], Ok(OcspCertStatus::Good)),
            (vec![&fine, &unknown], Ok(OcspCertStatus::Unknown)),
            (vec![&unknown, &stale], Err(OcspCheckError::Stale)),
            (vec![&unknown, &bad], Ok(taken_back.clone())),
            (vec![&fine, &bad], Ok(taken_back.clone())),
            (vec![&stale, &bad], Ok(taken_back)),
            (vec![&fine, &stale], Err(OcspCheckError::Stale)),
            (vec![&fine, &inverted], Err(OcspCheckError::Stale)),
            (vec![&fine, &was_bad], Err(OcspCheckError::Stale)),
            (vec![&other], Err(OcspCheckError::NoMatchingResponse)),
        ] {
            for reversed in [false, true] {
                let mut rows: Vec<Vec<u8>> = rows.iter().map(|&row| row.clone()).collect();
                if reversed {
                    rows.reverse();
                }
                let response = respond(&rows);
                let status = response.check_for_cert(&leaf, &issuer, &now);
                assert_eq!(status, expected);
                let bound = OcspCheckOptions::new(&policy, &now).with_nonce(b"asked");
                let bound = response.check_for_cert_with_options(&leaf, &issuer, &bound);
                let expected = expected
                    .clone()
                    .err()
                    .unwrap_or(OcspCheckError::NonceMissing);
                assert_eq!(bound.err(), Some(expected));
            }
        }
    }

    /// A status that no check would take at any time is not begun, and none is finished
    /// without a signature.
    #[test]
    fn a_response_is_signed_and_has_its_time() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let from = Time::utc(2026, 1, 1, 0, 0, 0);
        let before = Time::utc(2025, 12, 31, 23, 59, 59);
        let after = Time::utc(2026, 1, 1, 0, 0, 1);
        let (ancient, first) = (Time::utc(1969, 12, 31, 23, 59, 59), Time::from_unix(0));
        let too_early = Fault::Time(TimeField::ThisUpdate, TimeRule::BeforeEpoch);
        let next_too_early = Fault::Time(TimeField::NextUpdate, TimeRule::BeforeEpoch);
        for (this_update, next_update, fault) in [
            (&from, None, None),
            (&from, Some(&after), None),
            (&from, Some(&from), Some(Fault::OcspWindow)),
            (&from, Some(&before), Some(Fault::OcspWindow)),
            (&first, None, None),
            (&ancient, None, Some(too_early)),
            (&ancient, Some(&after), Some(too_early)),
            // What is before 1970 counts before what is in the wrong order.
            (&from, Some(&ancient), Some(next_too_early)),
        ] {
            let good =
                OcspResponseBuilder::good(&leaf, &issuer, *this_update, next_update.copied());
            let revoked = OcspResponseBuilder::revoked(
                &leaf,
                &issuer,
                *this_update,
                next_update.copied(),
                from,
                None,
            );
            for builder in [good, revoked] {
                let expected = fault.map(Error::Malformed);
                assert_eq!(builder.as_ref().err(), expected.as_ref());
                if let Ok(builder) = builder {
                    let prepared = builder
                        .prepare(SignatureAlgId::RsaPkcs1(
                            straumr_crypto::hash::HashId::Sha256,
                        ))
                        .unwrap();
                    assert_eq!(
                        prepared.finish(&[]).err(),
                        Some(Error::Malformed(Fault::EmptySignature))
                    );
                }
            }
        }
    }

    /// A response of an unknown version says nothing, in whichever part it is
    /// read. Version 1 may be left out or spelled out.
    #[test]
    fn only_version_1_of_a_response_is_read() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let plain = OcspResponseBuilder::good(&leaf, &issuer, at, None)
            .unwrap()
            .build_tbs_response_data()
            .unwrap();
        let fields = Reader::new(&plain).read_tlv(tag::SEQUENCE).unwrap();
        let signer = CertSigner::Rsa(&key);
        let with_version = |version: &[u8]| {
            let tbs = encode_sequence(&[&encode_context(0, version)[..], fields].concat());
            let signature = signer.sign(&tbs).unwrap();
            PreparedOcsp {
                tbs,
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            }
            .assemble(&signature)
        };
        let v1 = encode_integer(&[0]);
        let spelled_out = OcspResponse::from_der(with_version(&v1)).unwrap();
        assert_eq!(
            spelled_out.check_for_cert(&leaf, &issuer, &at),
            Ok(OcspCertStatus::Good)
        );
        assert_eq!(
            OcspResponse::from_der(with_version(&encode_integer(&[1]))),
            Err(OcspError::Invalid(Error::Malformed(Fault::OcspVersion)))
        );
        for version in [[&v1[..], &v1].concat(), Vec::new()] {
            assert!(matches!(
                OcspResponse::from_der(with_version(&version)),
                Err(OcspError::Invalid(Error::Der(_)))
            ));
        }
    }

    /// `id-pkix-ocsp-archive-cutoff` (RFC 6960 §4.4.4) - one of the
    /// status-qualifying extensions that must not be silently dropped.
    const OID_ARCHIVE_CUTOFF: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 6);

    /// Assembles a syntactically complete `OCSPResponse` carrying exactly one
    /// `SingleResponse` (status `good`), optionally with `singleExtensions`
    /// and/or `responseExtensions`. The signature bytes are filler: the
    /// critical-extension gate under test lives in the parser, ahead of any
    /// signature verification.
    fn handmade_response(
        single_exts: &[Extension],
        response_exts: &[Extension],
    ) -> Result<OcspResponse, OcspError> {
        OcspResponse::from_der(handmade_der(
            algorithm_oid::ID_SHA1,
            single_exts,
            response_exts,
        ))
    }

    /// What [`handmade_response`] reads, with the hash algorithm `hash` in its `CertID`.
    fn handmade_der(
        hash: Oid<'_>,
        single_exts: &[Extension],
        response_exts: &[Extension],
    ) -> Vec<u8> {
        fn ext_block(exts: &[Extension]) -> Vec<u8> {
            let mut body = Vec::new();
            for e in exts {
                body.extend_from_slice(&e.to_der());
            }
            encode_sequence(&body)
        }

        let mut cert_id_body = algorithm_identifier(hash, true);
        cert_id_body.extend_from_slice(&encode_octet_string(&[0x11u8; 20]));
        cert_id_body.extend_from_slice(&encode_octet_string(&[0x22u8; 20]));
        cert_id_body.extend_from_slice(&encode_integer(&[0x2a]));
        let cert_id = encode_sequence(&cert_id_body);

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let mut sr = cert_id;
        sr.extend_from_slice(&encode_tlv(tag::context_primitive(0), &[])); // good [0] IMPLICIT NULL
        sr.extend_from_slice(&now.to_generalized_time(TimeField::Time).unwrap()); // thisUpdate
        if !single_exts.is_empty() {
            sr.extend_from_slice(&encode_context(1, &ext_block(single_exts)));
        }
        let responses = encode_sequence(&encode_sequence(&sr));

        // responderID byKey [2] EXPLICIT KeyHash.
        let mut td = encode_context(2, &encode_octet_string(&[0x33u8; 20]));
        td.extend_from_slice(&now.to_generalized_time(TimeField::Time).unwrap()); // producedAt
        td.extend_from_slice(&responses);
        if !response_exts.is_empty() {
            td.extend_from_slice(&encode_context(1, &ext_block(response_exts)));
        }
        let tbs = encode_sequence(&td);

        let mut bocsp = tbs;
        bocsp.extend_from_slice(&CertSigner::Rsa(&rsa_a()).algorithm_identifier());
        bocsp.extend_from_slice(&encode_bit_string(&[0u8; 64]));
        let basic = encode_sequence(&bocsp);

        let mut rb = encode_oid(oid::ID_PKIX_OCSP_BASIC);
        rb.extend_from_slice(&encode_octet_string(&basic));
        let response_bytes = encode_sequence(&rb);

        let mut out = straumr_crypto::der::encode_enumerated(SUCCESSFUL);
        out.extend_from_slice(&encode_context(0, &response_bytes));
        encode_sequence(&out)
    }

    fn ext(id: Oid<'_>, critical: bool) -> Extension {
        Extension {
            oid: id.into(),
            critical,
            // extnValue content - any DER; only criticality is under test.
            value: encode_octet_string(&[0u8; 4]),
        }
    }

    /// RFC 6960 inherits the X.509 §4.2 rule that an unrecognized
    /// CRITICAL extension MUST cause rejection. `archive-cutoff` scopes a
    /// `good` to archived information about an already-expired certificate;
    /// dropping it launders a qualified assertion into an unqualified one.
    #[test]
    fn critical_unknown_single_extension_rejected() {
        assert_eq!(
            handmade_response(&[ext(OID_ARCHIVE_CUTOFF, true)], &[]),
            Err(OcspError::UnsupportedSingleExtension(
                OID_ARCHIVE_CUTOFF.into()
            ))
        );
    }

    /// Same rule on the `responseExtensions` side.
    #[test]
    fn critical_unknown_response_extension_rejected() {
        let refused = OcspError::UnsupportedExtension(OID_ARCHIVE_CUTOFF.into());
        assert_eq!(
            handmade_response(&[], &[ext(OID_ARCHIVE_CUTOFF, true)]),
            Err(refused.clone())
        );
        // The identifier is there for who asks, and the reason never speaks of an algorithm.
        let said = alloc::format!("{refused} {refused:?}");
        assert!(
            !said.contains("algorithm") && !said.contains("48.1.6"),
            "{said}"
        );
    }

    /// The gate must not over-reject: non-critical unknown extensions are
    /// explicitly ignorable, and the one critical extension we DO process
    /// (`id-pkix-ocsp-nonce`) stays acceptable.
    #[test]
    fn non_critical_and_nonce_extensions_accepted() {
        let resp = handmade_response(
            &[ext(OID_ARCHIVE_CUTOFF, false)],
            &[ext(OID_ARCHIVE_CUTOFF, false)],
        );
        assert_eq!(resp.unwrap().responses().len(), 1);

        let nonce_ok = handmade_response(&[], &[ext(oid::ID_PKIX_OCSP_NONCE, true)]);
        assert_eq!(nonce_ok.unwrap().responses().len(), 1);
    }

    /// A nonce that is critical can be read, or there is no response. One that is not is
    /// for whoever goes by it. Beside a single status there is no nonce.
    #[test]
    fn a_nonce_is_read_where_it_counts() {
        let nonce = |critical, value: &[u8]| Extension {
            oid: oid::ID_PKIX_OCSP_NONCE.into(),
            critical,
            value: value.to_vec(),
        };
        let long = |length| encode_octet_string(&vec![7; length]);
        for (value, bytes) in [
            (long(1), Some(1)),
            (long(128), Some(128)),
            (long(0), None),
            (long(129), None),
            (Vec::new(), None),
            (vec![7; 16], None),
            ([long(8), encode_null()].concat(), None),
        ] {
            for critical in [false, true] {
                let response = handmade_response(&[], &[nonce(critical, &value)]);
                assert_eq!(
                    response.is_ok(),
                    bytes.is_some() || !critical,
                    "{value:02x?}"
                );
                match response {
                    Ok(response) => {
                        let read = response.nonce().map(|nonce| nonce.unwrap().len());
                        assert_eq!(read.ok(), bytes, "{value:02x?}");
                    }
                    Err(error) => assert!(matches!(error, OcspError::Invalid(_)), "{error:?}"),
                }

                let beside = handmade_response(&[nonce(critical, &value)], &[]);
                if critical {
                    let nonce = oid::ID_PKIX_OCSP_NONCE.into();
                    let refused = OcspError::UnsupportedSingleExtension(nonce);
                    assert_eq!(beside, Err(refused));
                } else {
                    assert_eq!(beside.unwrap().nonce(), Ok(None));
                }
            }
        }
    }

    /// What nobody here knows is passed over or refused by what it is, not by how large
    /// an arc of it is.
    #[test]
    fn identifiers_can_be_of_any_size() {
        for id in oid::of_any_size() {
            let of = |critical| [ext(id.as_oid(), critical)];
            let der = handmade_der(id.as_oid(), &of(false), &of(false));
            let response = OcspResponse::from_der(der).unwrap();
            assert_eq!(response.responses()[0].hash_alg_oid, id);
            assert_eq!(
                handmade_response(&of(true), &[]),
                Err(OcspError::UnsupportedSingleExtension(id.as_oid().into()))
            );
            assert_eq!(
                handmade_response(&[], &of(true)),
                Err(OcspError::UnsupportedExtension(id.as_oid().into()))
            );
        }
    }

    /// A name has to be one, whoever is asked for. A value in it that this crate does not
    /// read is still a value.
    #[test]
    fn the_name_of_a_responder_is_a_name() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let good = OcspResponseBuilder::good(&leaf, &issuer, at, None).unwrap();
        let data = good.build_tbs_response_data().unwrap();
        let mut fields = Reader::only_sequence(&data).unwrap();
        fields.read_element().unwrap();
        let rest = fields.remaining();
        let signer = CertSigner::Rsa(&key);
        let read = |named: &[u8]| {
            let responder = encode_context(1, named);
            let prepared = PreparedOcsp {
                tbs: encode_sequence(&[&responder[..], rest].concat()),
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            };
            OcspResponse::from_der(prepared.assemble(&[1])).map(drop)
        };
        let with = |id: Oid<'_>, value: &[u8]| {
            let attribute = encode_sequence(&[&encode_oid(id)[..], value].concat());
            encode_sequence(&encode_tlv(tag::SET, &attribute))
        };
        let private = straumr_crypto::oid!(1, 2, 3, 4);
        let foreign = with(private, &encode_sequence(&encode_null()));
        // What is not read hides nothing after it in the same name.
        let rdns = Reader::only_sequence(&foreign).unwrap().remaining();
        let hiding = encode_sequence(&[rdns, &encode_tlv(tag::SET, &[])].concat());
        for fine in [
            issuer.subject_der().unwrap(),
            &foreign,
            &with(private, &[0x9f, 0x1f, 1, 0]),
        ] {
            assert_eq!(read(fine), Ok(()), "{fine:02x?}");
        }
        for (bad, rule) in [
            (Vec::new(), None),
            (encode_integer(&[1]), None),
            (
                encode_sequence(&encode_tlv(tag::SET, &[])),
                Some(NameRule::EmptyRdn),
            ),
            (
                with(oid::COMMON_NAME, &encode_tlv(tag::UTF8_STRING, b"\n")),
                Some(NameRule::Control),
            ),
            (
                with(oid::COMMON_NAME, &encode_null()),
                Some(NameRule::NotText),
            ),
            ([foreign, encode_null()].concat(), None),
            (hiding, Some(NameRule::EmptyRdn)),
        ] {
            let Err(OcspError::Invalid(refused)) = read(&bad) else {
                panic!("{bad:02x?}");
            };
            match rule {
                Some(rule) => assert_eq!(refused, NameField::Responder.breaks(rule)),
                None => assert!(matches!(refused, Error::Der(_)), "{bad:02x?} {refused:?}"),
            }
        }
        let neither = encode_context(3, &encode_sequence(&[]));
        assert_eq!(
            ResponderId::read(&mut Reader::new(&neither)).err(),
            Some(Error::Malformed(Fault::ResponderChoice))
        );
    }

    /// Each part of a row by the rule that it breaks.
    #[test]
    fn a_broken_row_says_what_is_wrong_with_it() {
        let hash = encode_octet_string(&[1; 20]);
        let id = [
            algorithm_identifier(algorithm_oid::ID_SHA1, true),
            hash.clone(),
            hash,
            encode_integer(&[7]),
        ];
        let id = encode_sequence(&id.concat());
        let read = |parts: &[&[u8]]| {
            let row = encode_sequence(&[&id[..], &parts.concat()].concat());
            match read_single_response(&mut Reader::new(&row)) {
                Ok(_) => None,
                Err(OcspError::Invalid(error)) => Some(error),
                Err(error) => panic!("{error:?}"),
            }
        };
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        // The same moment in the type that certificates use, and OCSP does not.
        let short = at.to_der_choice(TimeField::Time).unwrap();
        let at = at.to_generalized_time(TimeField::Time).unwrap();
        let good = [0x80, 0];
        assert_eq!(read(&[&good, &at]), None);
        let wrong_type = |field| Fault::Time(field, TimeRule::Type);
        let reason = encode_context(0, &straumr_crypto::der::encode_enumerated(7));
        let revoked = [
            encode_context(1, &short),
            encode_context(1, &[&at[..], &reason].concat()),
        ];
        let next = encode_context(0, &short);
        for (parts, fault) in [
            (vec![&[0x80, 1, 0][..], &at], Fault::OcspGoodContents),
            (vec![&[0x82, 1, 0], &at], Fault::OcspUnknownContents),
            (vec![&[0x83, 0], &at], Fault::OcspCertStatus),
            (
                vec![&revoked[0], &at],
                wrong_type(TimeField::RevocationTime),
            ),
            (vec![&revoked[1], &at], Fault::RevocationReason),
            (vec![&good, &short], wrong_type(TimeField::ThisUpdate)),
            (vec![&good, &at, &next], wrong_type(TimeField::NextUpdate)),
        ] {
            assert_eq!(read(&parts), Some(Error::Malformed(fault)), "{parts:02x?}");
        }
    }

    /// Another row can name its certificate by a hash that nobody here knows, with whatever
    /// parameters that has. Those of a hash that is known are none or `NULL`.
    #[test]
    fn an_unknown_hash_in_a_row_spoils_no_other() {
        use straumr_crypto::der::algorithm_identifier_with;
        let (issuer, leaf, key) = issuer_and_leaf();
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let good = OcspResponseBuilder::good(&leaf, &issuer, at, None).unwrap();
        let data = good.build_tbs_response_data().unwrap();
        let mut fields = Reader::only_sequence(&data).unwrap();
        let head = [
            fields.read_element().unwrap(),
            fields.read_element().unwrap(),
        ]
        .concat();
        let row = fields.read_sequence().unwrap().remaining();
        // The rest of the `CertID` is that of the certificate, so the hash alone tells the
        // rows apart, and the other one says something else.
        let mut id = Reader::only_sequence(row).unwrap().read_sequence().unwrap();
        id.read_element().unwrap();
        let named = id.remaining();
        let signer = CertSigner::Rsa(&key);
        let number = encode_integer(&[7]);
        for (hash, fine) in [
            (straumr_crypto::oid!(1, 2, 3, 4), true),
            (algorithm_oid::ID_SHA256, false),
        ] {
            let id = [&algorithm_identifier_with(hash, &number)[..], named];
            let time = at.to_generalized_time(TimeField::Time).unwrap();
            let revoked = encode_tlv(tag::context(1), &time);
            let other = [encode_sequence(&id.concat()), revoked, time];
            let other = encode_sequence(&other.concat());
            let rows = encode_sequence(&[&other[..], row].concat());
            let tbs = encode_sequence(&[&head[..], &rows].concat());
            let signature = signer.sign(&tbs).unwrap();
            let response = PreparedOcsp {
                tbs,
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            }
            .finish(&signature);
            assert_eq!(response.is_ok(), fine, "{hash:?}");
            if let Ok(response) = response {
                assert_eq!(response.responses().len(), 2);
                assert_eq!(
                    response.check_for_cert(&leaf, &issuer, &at),
                    Ok(OcspCertStatus::Good)
                );
            }
        }
    }

    /// The default ceiling applies only when nextUpdate is absent.
    #[test]
    fn missing_next_update_bounded_by_max_age() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let this_update = Time::utc(2026, 1, 1, 0, 0, 0);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, this_update, None)
            .unwrap()
            .sign(&signer)
            .unwrap();

        // Two days later.
        let later = Time::utc(2026, 1, 3, 0, 0, 0);
        let policy = SignaturePolicy::modern();

        // The ceiling taken off: accepted.
        let lenient = OcspCheckOptions::new(&policy, &later).without_max_age();
        assert_eq!(
            resp.check_for_cert_with_options(&leaf, &issuer, &lenient)
                .unwrap(),
            OcspCertStatus::Good
        );

        // The default of one day: the two-day-old response is stale.
        let strict = OcspCheckOptions::new(&policy, &later);
        assert!(matches!(
            resp.check_for_cert_with_options(&leaf, &issuer, &strict),
            Err(OcspCheckError::MaxAgeExceeded)
        ));

        // 7-day ceiling: still fresh.
        let generous = OcspCheckOptions::new(&policy, &later).with_max_age(7 * 86_400);
        assert_eq!(
            resp.check_for_cert_with_options(&leaf, &issuer, &generous)
                .unwrap(),
            OcspCertStatus::Good
        );

        // `max_age` must not touch a response that states its own nextUpdate.
        let with_nu = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            this_update,
            Some(Time::utc(2026, 2, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        assert_eq!(
            with_nu
                .check_for_cert_with_options(&leaf, &issuer, &strict)
                .unwrap(),
            OcspCertStatus::Good
        );
    }

    #[test]
    fn unknown_response_status_rejected() {
        // ENUMERATED 4 is reserved per the RFC 6960 ASN.1 module.
        let body = encode_sequence(&encode_tlv(0x0a, &[4]));
        assert_eq!(
            OcspResponse::from_der(body),
            Err(OcspError::Invalid(Error::Malformed(
                Fault::OcspResponseStatus
            )))
        );
    }

    /// An error of the responder is no response, and says which it is.
    #[test]
    fn an_unsuccessful_answer_is_told_as_what_it_is() {
        use OcspErrorStatus::*;
        for status in [
            MalformedRequest,
            InternalError,
            TryLater,
            SigRequired,
            Unauthorized,
        ] {
            let body = encode_sequence(&encode_tlv(0x0a, &[status as u8]));
            assert_eq!(
                OcspResponse::from_der(body),
                Err(OcspError::Unsuccessful(status))
            );
        }
    }

    /// The outermost structure is read to its end, and a status with nothing in it is none.
    #[test]
    fn a_response_has_a_body_if_it_is_successful_and_then_alone() {
        use straumr_crypto::der::Error::TrailingData;
        let good = handmade_response(&[], &[]).unwrap();
        let status = |code| encode_tlv(0x0a, &[code]);
        let mut fields = Reader::only_sequence(good.to_der()).unwrap();
        fields.read_enumerated().unwrap();
        let body = fields.remaining();
        let bytes = |response_type, tail: &[u8]| {
            let fields = [
                encode_oid(response_type),
                encode_octet_string(&[5, 0]),
                tail.to_vec(),
            ];
            encode_sequence(&fields.concat())
        };
        let other = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 99);
        let null = encode_null();
        let trailing = || Some(OcspError::from(TrailingData));
        for (what, parts, refused) in [
            ("fine", [&status(0)[..], body, &[]], None),
            (
                "nothing in it",
                [&status(0), &[], &[]],
                Some(OcspError::Invalid(Error::Malformed(Fault::OcspNoResponse))),
            ),
            ("more after it", [&status(0), body, &null], trailing()),
            ("an error with a body", [&status(3), body, &[]], trailing()),
            (
                "of another type",
                [&status(0), &encode_context(0, &bytes(other, &[])), &[]],
                Some(OcspError::UnsupportedType(OcspResponseType(Arc::new(
                    other.into(),
                )))),
            ),
            (
                "of another type, and damaged",
                [&status(0), &encode_context(0, &bytes(other, &null)), &[]],
                trailing(),
            ),
            (
                "two in the wrapper",
                [
                    &status(0),
                    &encode_context(0, &[bytes(other, &[]), null.clone()].concat()),
                    &[],
                ],
                trailing(),
            ),
        ] {
            let response = OcspResponse::from_der(encode_sequence(&parts.concat()));
            assert_eq!(response.err(), refused, "{what}");
        }
    }

    /// Nothing is wrong with a response that has no row, but that it says nothing about any
    /// certificate. One that has a nonce that cannot be read is good for whoever asked for
    /// none.
    #[test]
    fn what_a_check_misses_is_told_as_that() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let signer = CertSigner::Rsa(&key);
        let good = OcspResponseBuilder::good(&leaf, &issuer, at, None).unwrap();
        let data = good.build_tbs_response_data().unwrap();
        let mut fields = Reader::only_sequence(&data).unwrap();
        let responder = fields.read_element().unwrap();
        let produced = fields.read_element().unwrap();
        let rows = fields.read_element().unwrap();
        let respond = |rows: &[u8], tail: &[u8]| {
            let tbs = encode_sequence(&[responder, produced, rows, tail].concat());
            let signature = signer.sign(&tbs).unwrap();
            PreparedOcsp {
                tbs,
                algid: signer.algorithm_identifier(),
                certs: Vec::new(),
            }
            .finish(&signature)
            .unwrap()
        };
        let empty = respond(&encode_sequence(&[]), &[]);
        assert!(empty.responses().is_empty());
        assert_eq!(
            empty.check_for_cert(&leaf, &issuer, &at),
            Err(OcspCheckError::NoMatchingResponse)
        );

        let damaged = Extension {
            oid: oid::ID_PKIX_OCSP_NONCE.into(),
            critical: false,
            value: encode_octet_string(&[]),
        };
        let extensions = extension::encode_extensions(&[damaged]);
        let damaged = respond(rows, &encode_context(1, &extensions));
        assert_eq!(
            damaged.check_for_cert(&leaf, &issuer, &at),
            Ok(OcspCertStatus::Good)
        );
        assert_eq!(
            damaged.check_for_cert_with_nonce(&leaf, &issuer, &at, b"asked"),
            Err(OcspCheckError::InvalidNonce(Error::Malformed(
                Fault::ResponseNonceLength
            )))
        );
    }

    /// A policy that has no use for a key or a signature refuses it as that. An algorithm that
    /// nobody here knows is not refused by a policy, and is no bad signature either.
    #[test]
    fn who_cannot_check_a_signature_says_why() {
        let (issuer, leaf, key) = issuer_and_leaf();
        let at = Time::utc(2026, 1, 1, 0, 0, 0);
        let good = || OcspResponseBuilder::good(&leaf, &issuer, at, None).unwrap();
        let response = good().sign(&CertSigner::Rsa(&key)).unwrap();
        let large = SignaturePolicy::modern().with_min_rsa_bits(4096);
        assert_eq!(
            response.check_for_cert_with_options(
                &leaf,
                &issuer,
                &OcspCheckOptions::new(&large, &at)
            ),
            Err(OcspCheckError::SignaturePolicy)
        );

        let public = issuer.subject_public_key().unwrap();
        let unknown = PreparedOcsp {
            tbs: good().build_tbs_response_data().unwrap(),
            algid: algorithm_identifier(OID_ARCHIVE_CUTOFF, false),
            certs: Vec::new(),
        }
        .finish(&[1])
        .unwrap();
        assert_eq!(unknown.signature_algorithm_oid(), OID_ARCHIVE_CUTOFF);
        let unsupported = Err(OcspCheckError::X509(Error::UnsupportedAlgorithm));
        assert_eq!(unknown.check_for_cert(&leaf, &issuer, &at), unsupported);
        assert_eq!(
            unknown
                .verify_signature_with_policy(&public, &SignaturePolicy::modern())
                .err(),
            unsupported.err()
        );
    }

    #[test]
    fn next_update_optional() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        assert!(single.next_update.is_none());
    }

    #[test]
    fn sha256_certid_path() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .hash_algorithm(OcspHash::Sha256)
            .sign(&signer)
            .unwrap();
        let single = resp.find_response_for(&leaf, &issuer).unwrap().unwrap();
        assert_eq!(single.hash_alg_oid, algorithm_oid::ID_SHA256);
        // 32-byte SHA-256 outputs.
        assert_eq!(single.issuer_name_hash.len(), 32);
        assert_eq!(single.issuer_key_hash.len(), 32);
    }

    // X509-4: RFC 6960 §4.4.1 - nonce extension binds an OCSP response to the
    // request that asked for it. A client that requested a nonce and gets back
    // a response with no nonce (or a different one) must reject; otherwise an
    // attacker who captured a still-fresh response can replay it indefinitely
    // until its `nextUpdate` lapses.
    #[test]
    fn nonce_round_trips_through_builder_and_response() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let nonce = [0x42u8; 16];
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .nonce(&nonce)
            .unwrap()
            .sign(&signer)
            .unwrap();
        // The accessor returns exactly the bytes the builder embedded.
        let got = resp.nonce().unwrap().unwrap();
        assert_eq!(got, nonce);
        // Signature still verifies - the nonce extension is part of tbsResponseData.
        resp.verify_signature_with(&signer.public_key()).unwrap();
    }

    #[test]
    fn response_without_nonce_returns_none() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        assert!(resp.nonce().unwrap().is_none());
    }

    #[test]
    fn check_with_nonce_accepts_matching_nonce() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let nonce = b"client-nonce-aaaa";
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .nonce(nonce)
        .unwrap()
        .sign(&signer)
        .unwrap();
        let status = resp
            .check_for_cert_with_nonce(&leaf, &issuer, &now, nonce)
            .unwrap();
        assert_eq!(status, OcspCertStatus::Good);
    }

    #[test]
    fn check_with_nonce_rejects_missing_nonce() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        // No nonce embedded.
        .sign(&signer)
        .unwrap();
        let result = resp.check_for_cert_with_nonce(&leaf, &issuer, &now, b"expected");
        assert!(matches!(result, Err(OcspCheckError::NonceMissing)));
    }

    #[test]
    fn check_with_nonce_rejects_mismatched_nonce() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .nonce(b"responder-chose-different")
        .unwrap()
        .sign(&signer)
        .unwrap();
        let result = resp.check_for_cert_with_nonce(&leaf, &issuer, &now, b"client-asked");
        assert!(matches!(result, Err(OcspCheckError::NonceMismatch)));
    }

    #[test]
    fn request_builder_round_trips_nonce() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let nonce = &[0x42; 128];
        let req = OcspRequestBuilder::new(&leaf, &issuer)
            .unwrap()
            .nonce(nonce)
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.nonce(), Some(nonce.as_slice()));

        // The DER decodes as a well-formed OCSPRequest carrying our nonce in
        // requestExtensions [2] EXPLICIT Extensions.
        let mut r = Reader::new(req.to_der());
        let mut outer = r.read_sequence().unwrap();
        let mut tbs = outer.read_sequence().unwrap();
        // requestList SEQUENCE OF Request - skip it.
        let _req_list = tbs.read_element().unwrap();
        // requestExtensions [2] EXPLICIT
        let exts_wrapper = tbs.read_tlv(tag::context(2)).unwrap();
        let mut exts_outer = Reader::new(exts_wrapper);
        let mut exts = exts_outer.read_sequence().unwrap();
        let mut ext = exts.read_sequence().unwrap();
        let id = ext.read_oid().unwrap();
        assert_eq!(id, oid::ID_PKIX_OCSP_NONCE);
        let value = ext.read_octet_string().unwrap();
        // RFC 9654 §2.1: extnValue OCTET STRING wraps an inner OCTET STRING.
        let mut nr = Reader::new(value);
        let inner = nr.read_octet_string().unwrap();
        assert_eq!(inner, nonce);
    }

    #[test]
    fn request_builder_rejects_oversize_nonce() {
        let (issuer, leaf, _) = issuer_and_leaf();
        // RFC 9654 §2.1 caps the nonce at 128 octets.
        let too_long = [0u8; 129];
        let r = OcspRequestBuilder::new(&leaf, &issuer)
            .unwrap()
            .nonce(&too_long);
        assert!(matches!(
            r,
            Err(Error::Malformed(Fault::RequestNonceLength))
        ));
    }

    #[test]
    fn request_builder_rejects_short_nonce() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let r = OcspRequestBuilder::new(&leaf, &issuer)
            .unwrap()
            .nonce(&[0; 31]);
        assert!(matches!(
            r,
            Err(Error::Malformed(Fault::RequestNonceLength))
        ));
    }

    #[test]
    fn nonce_limits_depend_on_direction() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let response = OcspResponseBuilder::good(&leaf, &issuer, now, None).unwrap();
        assert!(matches!(
            response.clone().nonce(&[]),
            Err(Error::Malformed(Fault::ResponseNonceLength))
        ));
        assert!(response.nonce(&[0]).is_ok());
        let request = OcspRequestBuilder::new(&leaf, &issuer).unwrap();
        assert!(request.nonce(&[0; 32]).is_ok());
    }

    #[test]
    fn response_builder_rejects_oversize_nonce() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let too_long = [0u8; 129];
        let r = OcspResponseBuilder::good(&leaf, &issuer, Time::utc(2026, 1, 1, 0, 0, 0), None)
            .unwrap()
            .nonce(&too_long);
        assert!(matches!(
            r,
            Err(Error::Malformed(Fault::ResponseNonceLength))
        ));
    }

    #[test]
    fn random_nonce_is_present_and_correct_length() {
        let (issuer, leaf, _) = issuer_and_leaf();
        let mut rng = crate::test_util::drbg(b"ocsp-nonce", b"n");
        let req = OcspRequestBuilder::new(&leaf, &issuer)
            .unwrap()
            .random_nonce(&mut rng)
            .unwrap()
            .build()
            .unwrap();
        let n = req.nonce().unwrap();
        assert_eq!(n.len(), 32);
    }

    #[test]
    fn random_nonce_reports_a_partial_draw() {
        use straumr_crypto::rng::RngError;

        struct Interrupted;
        impl CryptoRng for Interrupted {}
        impl RngCore for Interrupted {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                dest[0] = 42;
                Err(RngError::Unavailable)
            }
        }

        let (issuer, leaf, _) = issuer_and_leaf();
        let builder = OcspRequestBuilder::new(&leaf, &issuer).unwrap();
        assert_eq!(
            builder.random_nonce(&mut Interrupted).unwrap_err(),
            Error::Entropy(RngError::Unavailable)
        );
    }

    #[test]
    fn check_for_cert_accepts_fresh_response() {
        // Baseline: a well-formed response with now inside
        // [thisUpdate, nextUpdate) is accepted.
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &now).unwrap(),
            OcspCertStatus::Good
        );
    }

    #[test]
    fn check_for_cert_distinguishes_freshness_from_missing_and_invalid_signatures() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let start = Time::utc(2026, 1, 1, 0, 0, 0);
        let end = Time::utc(2026, 1, 8, 0, 0, 0);
        let resp = OcspResponseBuilder::good(&leaf, &issuer, start, Some(end))
            .unwrap()
            .sign(&CertSigner::Rsa(&issuer_key))
            .unwrap();
        let before = Time::utc(2025, 12, 31, 23, 59, 59);
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &before),
            Err(OcspCheckError::FutureThisUpdate)
        );
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &start),
            Ok(OcspCertStatus::Good)
        );
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &end),
            Err(OcspCheckError::Stale)
        );
        assert_eq!(
            resp.check_for_cert(&issuer, &issuer, &start),
            Err(OcspCheckError::NoMatchingResponse)
        );

        // An unauthenticated response cannot give a trustworthy freshness verdict.
        let mut der = resp.to_der().to_vec();
        *der.last_mut().unwrap() ^= 1;
        let bad = OcspResponse::from_der(der).unwrap();
        assert_eq!(
            bad.check_for_cert(&leaf, &issuer, &end),
            Err(OcspCheckError::InvalidSignature(Error::Rsa(
                straumr_crypto::rsa::Error::Verification
            )))
        );
    }

    #[test]
    fn impossible_times_are_refused() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        for (field, at) in [
            (b"20260102000000Z", TimeField::ProducedAt),
            (b"20260101000000Z", TimeField::ThisUpdate),
            (b"20260108000000Z", TimeField::NextUpdate),
        ] {
            let mut prepared = OcspResponseBuilder::good(
                &leaf,
                &issuer,
                Time::utc(2026, 1, 1, 0, 0, 0),
                Some(Time::utc(2026, 1, 8, 0, 0, 0)),
            )
            .unwrap()
            .produced_at(now)
            .prepare(SignatureAlgId::RsaPkcs1(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
            // Sign an impossible month so refusal cannot be due to a bad signature.
            let offset = prepared
                .tbs
                .windows(field.len())
                .position(|w| w == field)
                .unwrap();
            prepared.tbs[offset + 4..offset + 6].copy_from_slice(b"13");
            let signature = signer.sign(prepared.tbs()).unwrap();
            assert_eq!(
                prepared.finish(&signature).err(),
                Some(Error::Malformed(Fault::Time(at, TimeRule::Month)))
            );
        }
    }

    // Revocation-path signature-downgrade gate: the BasicOCSPResponse
    // signature must be gated by the same SignaturePolicy the chain is. A
    // policy that does not permit the staple's signature algorithm must reject
    // the response even when the signature itself is cryptographically valid -
    // exactly how a SHA-1/MD5-signed staple is refused under
    // `SignaturePolicy::modern()` (which omits rsa-pkcs1-sha1). We can't sign
    // SHA-1 with the in-tree CertSigner, so we drive the gate with a policy that
    // has another algorithm for the same key.
    #[test]
    fn check_for_cert_rejects_staple_signature_outside_policy() {
        let (issuer, leaf, issuer_key) = issuer_and_leaf();
        let signer = CertSigner::Rsa(&issuer_key);
        let now = Time::utc(2026, 1, 2, 0, 0, 0);
        let resp = OcspResponseBuilder::good(
            &leaf,
            &issuer,
            Time::utc(2026, 1, 1, 0, 0, 0),
            Some(Time::utc(2026, 1, 8, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();

        // A valid PKCS#1 signature, but the policy has PSS alone.
        let none =
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::PssRsaeSha256);
        assert!(matches!(
            resp.check_for_cert_with_options(&leaf, &issuer, &OcspCheckOptions::new(&none, &now)),
            Err(OcspCheckError::SignaturePolicy)
        ));
        // The direct policy-aware verifier rejects it for the same reason...
        assert!(matches!(
            resp.verify_signature_with_policy(&issuer.subject_public_key().unwrap(), &none),
            Err(OcspCheckError::SignaturePolicy)
        ));
        // ...while the policy-free verifier still accepts the (valid) signature,
        // proving the rejection is the policy gate, not a broken signature.
        resp.verify_signature_with(&issuer.subject_public_key().unwrap())
            .unwrap();
        // And under the default modern() policy (which permits rsa-pkcs1-sha256)
        // the same response validates Good.
        assert_eq!(
            resp.check_for_cert(&leaf, &issuer, &now).unwrap(),
            OcspCertStatus::Good
        );
    }
}
