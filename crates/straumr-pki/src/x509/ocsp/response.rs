//! Reading a response and looking into it. Whether its signer may speak for the issuer, and whether
//! it is current, is judged by the layer above.
use super::error::{EmbeddedIndex, OcspError, OcspErrorStatus, OcspResponseType};
use super::id::{KeyBits, OcspCertId, OcspHash, Target};
use super::nonce::read_nonce;
use crate::signature_registry::SignaturePolicy;
use crate::x509::cert::AdmissionError;
use crate::x509::extension::Extensions;
use crate::x509::fault::{ExtensionsField, NameField, TimeField};
use crate::x509::sct::sct_list_from_extension;
use crate::x509::signed::{Envelope, KeptSignature, Signed};
use crate::x509::time::read_time_as;
use crate::x509::{
    Certificate, CertificateInspection, Error, Fault, Name, NameRef, ParseBudget, RevocationReason,
    SctList, SignatureAlgorithmIdentifier, Time, Unverified, oid,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::der::{Oid, PemLabel, Reader, pem_encode, tag};
use straumr_crypto::hash::sha1;
use straumr_crypto::keys::AnyPublicKey;

pub(super) const PEM_LABEL: PemLabel = PemLabel::OcspResponse;

/// The `OCSPResponseStatus` with which there is a response.
pub(super) const SUCCESSFUL: u8 = 0;

/// The status the responder asserts for a single certificate.
///
/// `Good` is the only status under which a stapled response keeps the
/// handshake going; `Revoked` rejects with a final answer, and `Unknown`
/// rejects because the responder cannot speak for this certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "an authenticated status can be revoked or unknown"]
pub enum OcspCertStatus {
    /// `good [0]` - the certificate is in scope and not revoked.
    Good,
    /// `revoked [1]` - carries the responder's `revocationTime` and the
    /// optional `revocationReason` field.
    Revoked {
        /// `RevokedInfo.revocationTime`.
        revocation_time: Time,
        /// Optional reason carried in `[0] EXPLICIT CRLReason`.
        reason: Option<RevocationReason>,
    },
    /// `unknown [2]` - the responder does not have status for this serial
    /// number under the queried issuer.
    Unknown,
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
    sct_extension: Result<Option<SctList>, Error>,
}

impl OcspSingleResponse {
    /// The SCT list alongside this status, if present, or why it cannot be read. Its
    /// signatures are unverified.
    pub fn sct_list(&self) -> Result<Option<&SctList>, Error> {
        self.sct_extension
            .as_ref()
            .map(Option::as_ref)
            .map_err(Clone::clone)
    }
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
///
/// A nonce or an SCT list that is not critical has no part in the status. A fault in one is
/// kept, see [`check_extensions`](Self::check_extensions), so that it cannot hide a revocation
/// from a caller who passes over what cannot be read.
#[derive(Clone, PartialEq, Eq)]
pub struct OcspResponse {
    signed: KeptSignature,
    /// Named signers, with their original index and admission result.
    certs: Vec<NamedCertificate>,
    unreadable: Option<(EmbeddedIndex, Error)>,
    /// Whom the response says signed it.
    responder: ResponderId<Vec<u8>>,
    produced_at: Time,
    rows: Vec<OcspSingleResponse>,
    /// The decoded nonce supplied by the responder, or why one that is not critical cannot
    /// be read.
    nonce: Result<Option<Vec<u8>>, Error>,
}

impl core::fmt::Debug for OcspResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspResponse")
            .field("der_len", &self.signed.der().len())
            .finish()
    }
}

/// Whom a response names as its signer. The name says where to look and proves
/// nothing. `T` is a part of the DER, or where that lies.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum ResponderId<T> {
    /// The whole `Name` element.
    Name(T),
    /// SHA-1 of the `subjectPublicKey` bits, as the certificate has them.
    Key(T),
}

impl<'a> ResponderId<&'a [u8]> {
    pub(super) fn read(data: &mut Reader<'a>) -> Result<Self, Error> {
        let (choice, value) = data.read_element()?.parts();
        let mut value = Reader::new(value);
        let id = if choice == tag::context::<1>() {
            let name = value.read_element()?.encoded();
            // It is compared as it is encoded, so a value in it of a type that is not read
            // here is no matter. Everything else that is wrong with a name is.
            match Name::skip(NameField::Responder, &mut Reader::new(name)) {
                Ok(()) | Err(Error::UnsupportedName) => Self::Name(name),
                Err(error) => return Err(error),
            }
        } else if choice == tag::context::<2>() {
            Self::Key(value.read_octet_string()?)
        } else {
            return Err(Error::Malformed(Fault::ResponderChoice));
        };
        value.finish()?;
        Ok(id)
    }

    fn owned(self) -> ResponderId<Vec<u8>> {
        match self {
            Self::Name(name) => ResponderId::Name(name.to_vec()),
            Self::Key(hash) => ResponderId::Key(hash.to_vec()),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct NamedCertificate {
    index: EmbeddedIndex,
    cert: Result<Responder, AdmissionError>,
}

/// A certificate that has all that a responder is judged by.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Responder {
    pub(crate) cert: Certificate,
    /// The first fault that says nothing about the authority of a responder. With one the
    /// certificate can still revoke, and vouches for nobody.
    pub(crate) fault: Option<Error>,
}

/// A certificate that came with a response.
#[derive(Clone, Copy)]
pub(crate) struct Embedded<'a> {
    /// Among all that came, whether they can be read or not.
    pub(crate) index: EmbeddedIndex,
    pub(crate) cert: &'a Result<Responder, AdmissionError>,
}

/// The `BasicOCSPResponse` in the outermost structure, `OCSPResponse`.
fn read_answer(der: &[u8]) -> Result<&[u8], OcspError> {
    let mut fields = Reader::only_sequence(der)?;
    let status = fields.read_enumerated_octet()?;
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
    let mut wrapper = Reader::new(fields.read_tlv(tag::context::<0>())?);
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
    certs: Vec<core::ops::Range<usize>>,
    responder: ResponderId<&'a [u8]>,
    produced_at: Time,
    rows: Vec<OcspSingleResponse>,
    /// The inner OCTET STRING. Only a critical one has to be readable.
    nonce: Result<Option<&'a [u8]>, Error>,
}

impl<'a> Basic<'a> {
    fn read(der: &'a [u8], budget: ParseBudget) -> Result<Self, OcspError> {
        let mut fields = Reader::only_sequence(read_answer(der)?)?;
        let signed = Envelope::read(&mut fields)?.signed()?;
        let mut certs = Vec::new();
        if fields.peek_tag() == Some(tag::context::<0>()) {
            let mut list = Reader::only_sequence(fields.read_tlv(tag::context::<0>())?)?;
            while !list.is_empty() {
                budget.record(certs.len() + 1)?;
                let at = |e: straumr_crypto::der::Error| {
                    OcspError::Embedded(EmbeddedIndex(certs.len()), e.into())
                };
                let cert = list
                    .read_element()
                    .map(straumr_crypto::der::DerElement::encoded)
                    .map_err(at)?;
                Reader::only_sequence(cert).map_err(at)?;
                // The certificate list ends at the end of the response.
                let end = der.len() - list.remaining().len();
                certs.push(end - cert.len()..end);
            }
        }
        fields.finish()?;

        let mut data = Reader::only_sequence(signed.tbs())?;
        // Nobody knows what a version other than v1 would mean by the fields after it, so
        // that is refused, as it is in a certificate and a CRL. DER leaves v1 out, since it
        // is the default, and still it passes here when it is spelled out: there are
        // responders that do, the signature is over the bytes as they came, and it has no
        // second meaning.
        if data.peek_tag() == Some(tag::context::<0>()) {
            let mut version = Reader::new(data.read_tlv(tag::context::<0>())?);
            if version.read_integer_body()? != [0] {
                return Err(Error::Malformed(Fault::OcspVersion).into());
            }
            version.finish()?;
        }
        let responder = ResponderId::read(&mut data)?;
        let produced_at = read_generalized_time(TimeField::ProducedAt, &mut data)?;
        let mut list = data.read_sequence()?;
        let mut rows = Vec::new();
        while !list.is_empty() {
            let index = rows.len();
            budget.record(certs.len() + index + 1)?;
            rows.push(read_single_response(&mut list, index).map_err(|e| match e {
                OcspError::Invalid(cause) => OcspError::Row(index, cause),
                other => other,
            })?);
        }
        let extensions = Extensions::read_last_field::<1>(ExtensionsField::OcspResponse, data)?;
        let mut nonce = Ok(None);
        for extension in extensions.iter() {
            if extension.id == oid::ID_PKIX_OCSP_NONCE {
                nonce = read_nonce(extension.value).map(Some);
                if extension.critical {
                    nonce.clone()?;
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

impl OcspResponse {
    /// Reads all of a successful `BasicOCSPResponse`, the only type of response there is in
    /// RFC 6960. It is refused for anything that is not strict DER or left over, but for a
    /// version 1 that is spelled out, for an extension that is there twice, and for more extensions than
    /// [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows in one list. So it is if
    ///
    /// * the responder gave an error in place of a status ([`OcspError::Unsuccessful`]);
    /// * it is of another type ([`OcspError::UnsupportedType`]);
    /// * it is unsigned, has a version other than 1 or has invalid signature parameters;
    /// * a critical extension is there that this crate does not know, or any critical one
    ///   beside a single status ([`OcspError::UnsupportedExtension`] and
    ///   [`OcspError::UnsupportedSingleExtension`] say which);
    /// * a critical nonce cannot be read.
    ///
    /// A nonce or an SCT list that is not critical and cannot be read is left to
    /// [`check_extensions`](Self::check_extensions). A check of the status refuses the response
    /// for it, unless that is revoked.
    ///
    /// Embedded certificates are collateral. Each must be framed as a SEQUENCE.
    /// Named candidates retain their admission result, so a damaged candidate
    /// cannot sign and an unrelated certificate cannot hide a valid answer.
    /// Use [`Self::check_for_cert`] to authenticate the status and check freshness.
    pub fn from_der(der: Vec<u8>) -> Result<Self, OcspError> {
        Self::from_der_with_budget(der, ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_der_with_budget(der: Vec<u8>, budget: ParseBudget) -> Result<Self, OcspError> {
        budget.der(der.len())?;
        let der = alloc::sync::Arc::new(der);
        let Basic {
            signed,
            certs,
            responder,
            produced_at,
            rows,
            nonce,
        } = Basic::read(&der, budget)?;
        let mut response = Self {
            signed: KeptSignature::of(&der, signed)?,
            certs: Vec::new(),
            unreadable: None,
            responder: responder.owned(),
            produced_at,
            rows,
            nonce: nonce.map(|nonce| nonce.map(<[u8]>::to_vec)),
        };
        for (i, range) in certs.into_iter().enumerate() {
            let index = EmbeddedIndex(i);
            let read = CertificateInspection::candidate(&der[range.clone()], |subject, bits| {
                response.names(subject, KeyBits(bits))
            });
            match read {
                Ok(Some(cert)) => response.certs.push(NamedCertificate {
                    index,
                    cert: cert.map(|(cert, fault)| Responder {
                        cert: cert.into_certificate(&der, range.start),
                        fault,
                    }),
                }),
                Ok(None) => {}
                Err(error) => {
                    response.unreadable.get_or_insert((index, error));
                }
            }
        }
        Ok(response)
    }

    /// Parses a PEM `OCSP RESPONSE` document. The decoded body goes through
    /// exactly the checks of [`from_der`](Self::from_der).
    pub fn from_pem(pem: &str) -> Result<Self, OcspError> {
        Self::from_pem_with_budget(pem, ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_pem_with_budget(pem: &str, budget: ParseBudget) -> Result<Self, OcspError> {
        Self::from_der_with_budget(budget.pem(pem, PEM_LABEL)?, budget)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        self.signed.der()
    }

    /// Recover the original bytes after checking the response for stapling.
    pub fn into_der(self) -> Vec<u8> {
        self.signed.into_der()
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, self.signed.der())
    }

    /// The OID of the inner BasicOCSPResponse `signatureAlgorithm`,
    /// parameters ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.signed.algorithm_oid()
    }

    /// The inner BasicOCSPResponse `signatureAlgorithm` - OID plus the
    /// parameters that select the verifier (the `RSASSA-PSS-params` of an
    /// `id-RSASSA-PSS` signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> SignatureAlgorithmIdentifier<'_> {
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
        self.signed.evidence().verify(key)
    }

    pub(crate) fn admit_signature<'a>(
        &'a self,
        key: &'a AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<crate::x509::Admitted<'a>, crate::x509::AdmissionFailure> {
        self.signed
            .input()
            .admit(key, policy)
            .map_err(crate::x509::AdmissionFailure::Policy)
    }

    /// Verify the response signature under the given key and signature policy.
    /// This alone does not establish that the signer is authorized.
    pub fn verify_signature_with_policy(
        &self,
        key: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Result<(), Unverified> {
        self.admit_signature(key, policy)?
            .verify()
            .map_err(Unverified::Failed)
    }

    /// `producedAt` - when the responder generated the response.
    pub fn produced_at(&self) -> Time {
        self.produced_at
    }

    /// Fails if a nonce or an SCT list cannot be read that is not critical. No status depends on
    /// them, so [`from_der`](Self::from_der) lets them pass.
    pub fn check_extensions(&self) -> Result<(), OcspError> {
        self.nonce()?;
        for (index, row) in self.rows.iter().enumerate() {
            row.sct_list()
                .map_err(|error| OcspError::Row(index, error))?;
        }
        Ok(())
    }

    /// The first named certificate, if all of it is readable. Only verification establishes
    /// who actually signed the response. See [`crate::VerifiedStaple::signer`].
    pub fn delegated_responder_cert(&self) -> Option<&Certificate> {
        let named = self.certs.first()?.cert.as_ref().ok()?;
        named.fault.is_none().then_some(&named.cert)
    }

    /// Why the first named certificate, or a possible signer when none
    /// could be identified, could not be read.
    pub fn responder_certificate_error(&self) -> Option<OcspError> {
        self.named(false).map_or_else(
            |(i, e)| Some(OcspError::Embedded(i, e)),
            |named| {
                let embedded = named.first()?;
                let error = match embedded.cert {
                    Ok(responder) => responder.fault.clone()?,
                    Err(error) => error.clone().x509(),
                };
                Some(OcspError::Embedded(embedded.index, error))
            },
        )
    }

    /// Every `SingleResponse`, in the order of the response.
    pub fn responses(&self) -> &[OcspSingleResponse] {
        &self.rows
    }

    /// Returns the value of the `id-pkix-ocsp-nonce` extension (RFC 6960
    /// §4.4.1) carried in `ResponseData.responseExtensions`, if present. The
    /// returned bytes are the inner nonce - the OCTET STRING content nested
    /// inside the extension's `extnValue` OCTET STRING, matching the encoding
    /// emitted by [`Response::nonce`](crate::issue::Response::nonce) and by RFC 9654-conformant
    /// CAs (OpenSSL, Let's Encrypt, ...).
    ///
    /// A missing nonce cannot satisfy a request for one, and neither can one that cannot be
    /// read, which is the error here.
    pub fn nonce(&self) -> Result<Option<&[u8]>, Error> {
        self.nonce
            .as_ref()
            .map(Option::as_deref)
            .map_err(Clone::clone)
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
    pub fn responses_for<'r, 'q>(
        &'r self,
        leaf: &'q Certificate,
        issuer: &'q Certificate,
    ) -> impl Iterator<Item = &'r OcspSingleResponse> + use<'r, 'q> {
        self.rows_about(Target::from_certificates(leaf, issuer))
    }
}

/// RFC 6960 requires GeneralizedTime even for years representable by UTCTime.
fn read_generalized_time(field: TimeField, r: &mut Reader<'_>) -> Result<Time, Error> {
    read_time_as(field, r, tag::GENERALIZED_TIME)
}

/// Reads one `SingleResponse` row.
pub(super) fn read_single_response(
    reader: &mut Reader<'_>,
    index: usize,
) -> Result<OcspSingleResponse, OcspError> {
    let mut s = reader.read_sequence()?;

    let id = OcspCertId::read(&mut s)?;

    // CertStatus ::= CHOICE { good [0] IMPLICIT NULL, revoked [1] IMPLICIT RevokedInfo,
    //                         unknown [2] IMPLICIT NULL }
    let (status_tag, status_body) = s.read_element()?.parts();
    let status = match status_tag {
        // [0] IMPLICIT NULL - primitive, empty body.
        t if t == tag::context_primitive::<0>() => {
            if !status_body.is_empty() {
                return Err(Error::Malformed(Fault::OcspGoodContents).into());
            }
            OcspCertStatus::Good
        }
        // [1] IMPLICIT SEQUENCE - RevokedInfo (constructed).
        t if t == tag::context::<1>() => {
            let mut ri = Reader::new(status_body);
            let revocation_time = read_generalized_time(TimeField::RevocationTime, &mut ri)?;
            let mut reason = None;
            if !ri.is_empty() && ri.peek_tag() == Some(tag::context::<0>()) {
                // [0] EXPLICIT CRLReason ::= ENUMERATED
                let body = ri.read_tlv(tag::context::<0>())?;
                reason = RevocationReason::from_der(body)?;
            }
            // No trailing bytes inside RevokedInfo after the optional reason.
            ri.finish()?;
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            }
        }
        // [2] IMPLICIT NULL - primitive, empty body.
        t if t == tag::context_primitive::<2>() => {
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
    if !s.is_empty() && s.peek_tag() == Some(tag::context::<0>()) {
        // [0] EXPLICIT GeneralizedTime
        let body = s.read_tlv(tag::context::<0>())?;
        let mut nr = Reader::new(body);
        next_update = Some(read_generalized_time(TimeField::NextUpdate, &mut nr)?);
        nr.finish()?;
    }
    // singleExtensions [1] EXPLICIT Extensions OPTIONAL. A critical
    // extension qualifies the status this
    // SingleResponse asserts (id-pkix-ocsp-archive-cutoff scopes a `good` to
    // archived information; id-pkix-ocsp-extended-revoke redefines
    // `unknown`), so any critical one must reject rather than be
    // laundered into an unqualified answer. That goes for a nonce as well:
    // it belongs to the response (§4.4.1), and nobody compares one that is here.
    let extensions = Extensions::read_last_field::<1>(ExtensionsField::OcspSingleResponse, s)?;
    if let Some(extension) = extensions.iter().find(|extension| extension.critical) {
        return Err(OcspError::UnsupportedSingleExtension(
            index,
            extension.id.into(),
        ));
    }

    Ok(OcspSingleResponse {
        id,
        status,
        this_update,
        next_update,
        sct_extension: extensions
            .get(oid::OCSP_SCT_LIST)
            .map(|extension| sct_list_from_extension(extension.value))
            .transpose(),
    })
}

impl OcspResponse {
    /// Whether the response names whoever has this name and key as its signer.
    pub(crate) fn names(&self, subject: NameRef<'_>, key_bits: KeyBits<&[u8]>) -> bool {
        match &self.responder {
            ResponderId::Name(name) => name.as_slice() == subject.as_bytes(),
            ResponderId::Key(hash) => hash.as_slice() == sha1(key_bits.0),
        }
    }

    /// The certificates in `BasicOCSPResponse.certs` that the response names as its
    /// signer. There can be more than one: a renewed one keeps its name, or its key. They
    /// come in any order, with others among them. Report the first unreadable candidate
    /// only when neither the issuer nor any readable certificate matches.
    pub(crate) fn named(
        &self,
        issuer_matches: bool,
    ) -> Result<Vec<Embedded<'_>>, (EmbeddedIndex, Error)> {
        if !issuer_matches
            && self.certs.is_empty()
            && let Some((index, error)) = self.unreadable.clone()
        {
            return Err((index, error));
        }
        Ok(self
            .certs
            .iter()
            .map(|c| Embedded {
                index: c.index,
                cert: &c.cert,
            })
            .collect())
    }

    /// Every `SingleResponse` about the certificate with this serial number,
    /// issuer `Name` TLV and issuer `subjectPublicKey` BIT STRING content, the
    /// inputs of an RFC 6960 §4.1.1 `CertID`.
    pub(crate) fn rows_about<'r, 'q>(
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
