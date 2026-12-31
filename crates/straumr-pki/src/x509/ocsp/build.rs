//! Issue OCSP requests and responses.
use super::*;
use crate::pki::ocsp::check_current;
use crate::x509::time::MissingNextUpdate;
#[derive(Clone, Debug)]
struct CertId {
    target: Target<Vec<u8>>,
    hash: OcspHash,
}

impl CertId {
    fn new(leaf: &Certificate, issuer: &Certificate) -> Self {
        Self {
            target: Target::from_certificates(leaf, issuer).into_owned(),
            hash: OcspHash::Sha1,
        }
    }

    fn to_der(&self) -> Vec<u8> {
        let digests = self.target.digests(self.hash);
        // With NULL, the form that historical responders emit.
        let mut body = algorithm_identifier(self.hash.oid(), straumr_crypto::der::Parameters::Null);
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
pub struct ResponseData {
    id: CertId,
    pub(super) status: OcspCertStatus,
    pub(super) this_update: Time,
    pub(super) next_update: Option<Time>,
    produced_at: Option<Time>,
    /// The issuer's own `Name` TLV, for a response signed by it.
    #[cfg(any(test, feature = "test-support"))]
    issuer_subject_tlv: crate::x509::EncodedName<Vec<u8>>,
    naming: ResponderNaming,
    /// The certificate that is named as the signer in place of the issuer.
    #[cfg(any(test, feature = "test-support"))]
    responder: Option<Vec<u8>>,
    #[cfg(any(test, feature = "test-support"))]
    extra_certs: Vec<Vec<u8>>,
    nonce: Option<ResponseNonce<Vec<u8>>>,
}

impl core::fmt::Debug for ResponseData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseData")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("hash", &self.id.hash)
            .finish()
    }
}

impl ResponseData {
    /// Starts a builder for a `(leaf, issuer)` pair with status `Good`.
    /// Defaults: SHA-1 CertID hashes, byKey responderID, `producedAt =
    /// this_update`.
    ///
    /// It is [`Error::Malformed`], here as in [`revoked`](Self::revoked), if
    /// `next_update` is not after `this_update` or that is before 1970: no check
    /// at any time would take such a status.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn good(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
    ) -> Result<Self, Error> {
        Self::with_status(leaf, issuer, this_update, next_update, OcspCertStatus::Good)
    }

    /// Starts a builder for a `(leaf, issuer)` pair with status `Revoked`.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn revoked(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
        revocation_time: Time,
        reason: Option<RevocationReason>,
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

    pub fn with_status(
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
        Ok(ResponseData {
            id: CertId::new(leaf, issuer),
            status,
            this_update,
            next_update,
            produced_at: None,
            #[cfg(any(test, feature = "test-support"))]
            issuer_subject_tlv: issuer.subject_der().owned(),
            naming: ResponderNaming::Key,
            #[cfg(any(test, feature = "test-support"))]
            responder: None,
            #[cfg(any(test, feature = "test-support"))]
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
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn delegated_responder_cert(mut self, responder_cert_der: Vec<u8>) -> Self {
        self.responder = Some(responder_cert_der);
        self
    }

    /// Embeds something that the ResponderID does not speak of, before all else.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn embed(mut self, der: Vec<u8>) -> Self {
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
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn sign(self, signer: &CertSigner<'_>) -> Result<OcspResponse, Error> {
        let prepared = self.prepare(signer.algorithm())?;
        // system source: prepared responses accept another RNG
        prepared.sign_with_rng(signer, &mut straumr_base::entropy::OsRng)
    }

    /// The signed response with these extensions beside its status and beside all of it,
    /// whatever is wrong with them.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn sign_with_extensions(
        self,
        signer: &CertSigner<'_>,
        row: &[Extension],
        response: &[Extension],
    ) -> Vec<u8> {
        let with = |mut fields: Vec<u8>, extensions: &[Extension]| {
            if !extensions.is_empty() {
                let list = crate::x509::extension::encode_extensions(extensions);
                fields.extend(encode_context::<1>(&list));
            }
            encode_sequence(&fields)
        };
        assert!(self.nonce.is_none());
        let mut prepared = self.prepare(signer.algorithm()).unwrap();
        let mut fields = Reader::only_sequence(&prepared.tbs).unwrap();
        let mut data = fields.read_element().unwrap().encoded().to_vec();
        data.extend_from_slice(fields.read_element().unwrap().encoded());
        let rows = fields.read_sequence().unwrap();
        let single = Reader::only_sequence(rows.remaining()).unwrap();
        data.extend(encode_sequence(&with(single.remaining().to_vec(), row)));
        prepared.tbs = with(data, response);
        let signature = signer.sign(prepared.tbs()).unwrap();
        prepared.assemble(&signature)
    }

    /// Begins two-phase signing for a responder key held outside the process
    /// (TPM/HSM): builds the `tbsResponseData` and returns a [`ResponseTbs`]
    /// exposing the bytes to sign. The caller signs [`ResponseTbs::tbs`] with
    /// its external key and calls [`ResponseTbs::finish`] to assemble the
    /// `OCSPResponse`.
    ///
    /// `sig_alg` must match the algorithm of the external signer; it is written
    /// into the `BasicOCSPResponse.signatureAlgorithm` field.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn prepare(self, sig_alg: SignatureAlgorithm) -> Result<ResponseTbs, Error> {
        crate::x509::signer::check_issuance(sig_alg)?;
        let tbs = self.build_tbs_response_data()?;
        let certs = self.responder.into_iter();
        #[cfg(any(test, feature = "test-support"))]
        let certs = self.extra_certs.into_iter().chain(certs);
        Ok(ResponseTbs {
            tbs,
            algorithm: sig_alg,
            certs: certs.collect(),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn build_tbs_response_data(&self) -> Result<Vec<u8>, Error> {
        // ResponderID.
        let responder = self
            .responder
            .as_ref()
            .map(|der| crate::x509::CertificateInspection::from_der(der.clone()))
            .transpose()?;
        let (name, key_bits) = match &responder {
            Some(cert) => {
                cert.validity()?;
                cert.issuer()?;
                cert.subject()?;
                (cert.subject_der()?, cert.subject_public_key_bits()?)
            }
            None => (self.issuer_subject_tlv.borrow(), &self.id.target.key.0[..]),
        };
        self.encode_data(name, key_bits)
    }
    fn encode_data(
        &self,
        name: crate::x509::NameRef<'_>,
        key_bits: &[u8],
    ) -> Result<Vec<u8>, Error> {
        // Compute CertID using the chosen hash algorithm.
        let cert_id = self.id.to_der();

        // CertStatus.
        let cert_status = match &self.status {
            // good [0] IMPLICIT NULL - primitive, empty body.
            OcspCertStatus::Good => encode_tlv(tag::context_primitive::<0>(), &[]),
            // revoked [1] IMPLICIT RevokedInfo - constructed SEQUENCE body.
            OcspCertStatus::Revoked {
                revocation_time,
                reason,
            } => {
                let mut ri = Vec::new();
                ri.extend_from_slice(
                    &revocation_time.to_generalized_time(TimeField::RevocationTime)?,
                );
                if let Some(reason) = reason {
                    ri.extend_from_slice(&encode_context::<0>(&reason.to_der()));
                }
                encode_tlv(tag::context::<1>(), &ri)
            }
            // unknown [2] IMPLICIT NULL - primitive, empty body.
            OcspCertStatus::Unknown => encode_tlv(tag::context_primitive::<2>(), &[]),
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
            sr.extend_from_slice(&encode_context::<0>(&time));
        }
        let single_response = encode_sequence(&sr);

        // responses SEQUENCE OF SingleResponse - exactly one row here.
        let responses = encode_sequence(&single_response);

        let responder_id = match self.naming {
            ResponderNaming::Key => encode_context::<2>(&encode_octet_string(&sha1(key_bits))),
            ResponderNaming::Name => encode_context::<1>(name.as_bytes()),
        };

        // ResponseData (omit version, accept the default v1).
        let produced_at = self.produced_at.as_ref().unwrap_or(&self.this_update);
        let mut td = Vec::new();
        td.extend_from_slice(&responder_id);
        td.extend_from_slice(&produced_at.to_generalized_time(TimeField::ProducedAt)?);
        td.extend_from_slice(&responses);
        if let Some(bytes) = &self.nonce {
            let extensions =
                crate::x509::extension::encode_extensions(&[nonce_extension(&bytes.0)]);
            td.extend_from_slice(&encode_context::<1>(&extensions));
        }
        Ok(encode_sequence(&td))
    }
}

/// A `tbsResponseData` awaiting an externally produced signature.
///
/// Returned by [`ResponseData::prepare`]. Sign [`tbs`](Self::tbs) with
/// the responder's out-of-process key, then call [`finish`](Self::finish) with
/// the resulting signature to obtain the complete [`OcspResponse`].
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ResponseTbs {
    pub(super) tbs: Vec<u8>,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) certs: Vec<Vec<u8>>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ResponseTbs {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut impl CryptoRng,
    ) -> Result<OcspResponse, Error> {
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }

    /// The DER `tbsResponseData` bytes the external signer must sign. The
    /// signer applies the hash/padding of the algorithm passed to
    /// [`ResponseData::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `OCSPResponse` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgorithm`] variant). An empty one is [`Error::Malformed`].
    /// Reads back the structure without checking embedded certificates or verifying the signature.
    pub fn finish(self, signature: &[u8]) -> Result<OcspResponse, Error> {
        let response = OcspResponse::from_der(self.assemble(signature))
            .and_then(|response| response.check_extensions().map(|()| response));
        response.map_err(|error| match error {
            OcspError::Invalid(error)
            | OcspError::Row(_, error)
            | OcspError::Embedded(_, error) => error,
            // `assemble` writes the status of success and the basic type, and the builder no
            // extension but a nonce, which is not critical.
            error => unreachable!("not written here: {error:?}"),
        })
    }

    pub(super) fn assemble(self, signature: &[u8]) -> Vec<u8> {
        Self::encode(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            &self.certs,
            signature,
        )
    }

    pub(super) fn encode(
        tbs: Vec<u8>,
        algorithm: &[u8],
        certs: &[Vec<u8>],
        signature: &[u8],
    ) -> Vec<u8> {
        // BasicOCSPResponse SEQUENCE { tbs, sigAlg, signature, [0] certs OPTIONAL }.
        wrap(
            crate::x509::signed::signed_fields(tbs, algorithm, signature),
            certs,
        )
    }
}
fn wrap(mut bocsp: Vec<u8>, certs: &[Vec<u8>]) -> Vec<u8> {
    if !certs.is_empty() {
        // certs [0] EXPLICIT SEQUENCE OF Certificate.
        let certs_seq = encode_sequence(&certs.concat());
        bocsp.extend_from_slice(&encode_context::<0>(&certs_seq));
    }
    let basic = encode_sequence(&bocsp);

    // ResponseBytes ::= SEQUENCE { responseType OID, response OCTET STRING }.
    let mut rb = Vec::new();
    rb.extend_from_slice(&encode_oid(oid::ID_PKIX_OCSP_BASIC));
    rb.extend_from_slice(&encode_octet_string(&basic));
    let response_bytes = encode_sequence(&rb);

    // OCSPResponse ::= SEQUENCE { responseStatus, [0] responseBytes }.
    let status = straumr_crypto::der::encode_enumerated(
        straumr_crypto::der::SmallCode::new(SUCCESSFUL).expect("small status or reason"),
    );
    let mut out = Vec::new();
    out.extend_from_slice(&status);
    out.extend_from_slice(&encode_context::<0>(&response_bytes));
    encode_sequence(&out)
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
    pub fn new(leaf: &Certificate, issuer: &Certificate) -> Self {
        OcspRequestBuilder {
            id: CertId::new(leaf, issuer),
            nonce: None,
        }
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
    pub fn random_nonce<R: CryptoRng>(mut self, rng: &mut R) -> Result<Self, Error> {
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
            let extensions =
                crate::x509::extension::encode_extensions(&[nonce_extension(&bytes.0)]);
            tbs.extend_from_slice(&encode_context::<2>(&extensions));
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

#[test]
fn debug_omits_payloads() {
    let request = OcspRequest {
        der: alloc::vec![219;4096],
        nonce: Some(RequestNonce::new(&[219; 32]).unwrap()),
    };
    let text = alloc::format!("{request:?} {request:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}

use crate::x509::{IssueError, Issuer, KeyUsageBit, Prepared};

/// A single response bound to the authority that certified the target.
pub struct Response<'a> {
    authority: &'a Issuer<'a>,
    responder: Option<&'a Issuer<'a>>,
    data: ResponseData,
}
impl Issuer<'_> {
    /// The status of `leaf`, which this CA has to have signed. It is signed by the CA
    /// itself unless [`Response::delegated`] says otherwise, names its signer by the key,
    /// identifies the certificate by SHA-1 and is produced at `this`.
    pub fn ocsp(
        &self,
        leaf: &Certificate,
        status: OcspCertStatus,
        this: Time,
        next: Option<Time>,
    ) -> Result<Response<'_>, IssueError> {
        let ca = self.certificate();
        self.ca(KeyUsageBit::KeyCertSign)?;
        if leaf.issuer_der() != ca.subject_der() {
            return Err(IssueError::WrongIssuer);
        }
        leaf.verify_signature_with(ca.decoded_key())?;
        let data = ResponseData::with_status(leaf, ca, this, next, status)?;
        Ok(Response {
            authority: self,
            responder: None,
            data,
        })
    }
}
impl<'a> Response<'a> {
    /// Sign with a responder that the CA certified directly for OCSP. Its certificate goes
    /// into the response.
    pub fn delegated(mut self, responder: &'a Issuer<'a>) -> Self {
        self.responder = Some(responder);
        self
    }
    pub fn produced_at(mut self, time: Time) -> Self {
        self.data = self.data.produced_at(time);
        self
    }
    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.data = self.data.hash_algorithm(hash);
        self
    }
    pub fn responder_id_by_name(mut self) -> Self {
        self.data = self.data.responder_id_by_name();
        self
    }
    pub fn nonce(mut self, bytes: &[u8]) -> Result<Self, Error> {
        self.data = self.data.nonce(bytes)?;
        Ok(self)
    }
    pub fn sign(self) -> Result<OcspResponse, IssueError> {
        let signer = self.responder.unwrap_or(self.authority).signer();
        self.prepare()?
            .sign_with_rng(signer, &mut straumr_base::entropy::OsRng) // system source: Prepared::sign_with_rng accepts another
    }
    pub fn prepare(self) -> Result<Prepared<OcspResponse, IssueError>, IssueError> {
        let now = self.data.produced_at.unwrap_or(self.data.this_update);
        self.authority.at(now)?;
        self.authority.at(self.data.this_update)?;
        check_current(
            (&self.data.this_update, self.data.next_update.as_ref()),
            MissingNextUpdate::Unbounded,
            &now,
        )
        .map_err(IssueError::Responder)?;
        if let OcspCertStatus::Revoked {
            revocation_time, ..
        } = self.data.status
            && revocation_time.unix_seconds() > self.data.this_update.unix_seconds()
        {
            return Err(IssueError::Validity);
        }
        let signer = self.responder.unwrap_or(self.authority);
        crate::pki::ocsp::authorize_response(
            self.authority.certificate(),
            self.responder.map(Issuer::certificate),
            &now,
        )
        .map_err(IssueError::Responder)?;
        let cert = signer.certificate();
        let tbs = self
            .data
            .encode_data(cert.subject_der(), cert.subject_public_key_bits())?;
        let certs: Vec<_> = self
            .responder
            .into_iter()
            .map(|issuer| issuer.certificate().to_der().to_vec())
            .collect();
        Ok(Prepared::new(
            tbs,
            signer.signer().algorithm(),
            signer.certificate().decoded_key(),
            move |fields| {
                let response =
                    OcspResponse::from_der(wrap(fields, &certs)).map_err(IssueError::Ocsp)?;
                response.check_extensions().map_err(IssueError::Ocsp)?;
                Ok(response)
            },
        )?)
    }
}
