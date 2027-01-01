use super::Unsigned;
use crate::issue::ocsp::answer;
use crate::x509::extension::encode_extensions;
use crate::x509::ocsp::{Answer, ResponderNaming, ResponseNonce, encode_response};
use crate::x509::signed::signed_fields;
use crate::x509::signer::check_issuance;
use crate::x509::{
    CertSigner, Certificate, CertificateInspection, Error, Extension, OcspCertStatus, OcspError,
    OcspHash, OcspResponse, RevocationReason, SignatureAlgorithm, Time,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_crypto::der::{Reader, encode_context, encode_sequence};

/// A response of one status, by whoever signs it.
#[derive(Clone)]
pub struct ResponseData {
    pub(crate) answer: Answer,
    /// Signs it, unless there is a responder.
    issuer: Certificate,
    /// The certificate that is named as the signer in place of the issuer.
    responder: Option<Vec<u8>>,
    extra_certs: Vec<Vec<u8>>,
}

impl core::fmt::Debug for ResponseData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseData").finish_non_exhaustive()
    }
}

impl ResponseData {
    /// The status is `Good`, the certificate identified by SHA-1, the signer by its key, and the
    /// response produced at `this_update`.
    pub fn good(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
    ) -> Result<Self, Error> {
        Self::with_status(leaf, issuer, this_update, next_update, OcspCertStatus::Good)
    }

    pub fn revoked(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
        revocation_time: Time,
        reason: Option<RevocationReason>,
    ) -> Result<Self, Error> {
        let status = OcspCertStatus::Revoked {
            revocation_time,
            reason,
        };
        Self::with_status(leaf, issuer, this_update, next_update, status)
    }

    /// It has to be one that is current at some time.
    pub fn with_status(
        leaf: &Certificate,
        issuer: &Certificate,
        this_update: Time,
        next_update: Option<Time>,
        status: OcspCertStatus,
    ) -> Result<Self, Error> {
        Ok(Self {
            answer: answer(leaf, issuer, this_update, next_update, status)?,
            issuer: issuer.clone(),
            responder: None,
            extra_certs: Vec::new(),
        })
    }

    pub fn produced_at(mut self, time: Time) -> Self {
        self.answer.produced_at = Some(time);
        self
    }

    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.answer.id.hash = hash;
        self
    }

    pub fn responder_id_by_name(mut self) -> Self {
        self.answer.naming = ResponderNaming::Name;
        self
    }

    pub fn nonce(mut self, nonce: &[u8]) -> Result<Self, Error> {
        self.answer.nonce = Some(ResponseNonce::new(nonce)?.owned());
        Ok(self)
    }

    /// Names this certificate as the signer and embeds it. Calling again replaces the earlier one.
    /// One that cannot be read fails when the response is prepared.
    pub fn delegated_responder_cert(mut self, der: Vec<u8>) -> Self {
        self.responder = Some(der);
        self
    }

    /// Embeds something that the response does not speak of, before all else.
    pub fn embed(mut self, der: Vec<u8>) -> Self {
        self.extra_certs.insert(0, der);
        self
    }

    pub fn sign(self, signer: &CertSigner<'_>) -> Result<OcspResponse, Error> {
        let prepared = self.prepare(signer.algorithm())?;
        // system source: prepared responses accept another RNG
        prepared.sign_with_rng(signer, &mut OsRng)
    }

    /// The signed response with these extensions beside its status and beside all of it,
    /// whatever is wrong with them.
    pub fn sign_with_extensions(
        self,
        signer: &CertSigner<'_>,
        row: &[Extension],
        response: &[Extension],
    ) -> Vec<u8> {
        let with = |mut fields: Vec<u8>, extensions: &[Extension]| {
            if !extensions.is_empty() {
                fields.extend(encode_context::<1>(&encode_extensions(extensions)));
            }
            encode_sequence(&fields)
        };
        assert!(self.answer.nonce.is_none());
        let plain = self.build_tbs_response_data().unwrap();
        let mut fields = Reader::only_sequence(&plain).unwrap();
        let mut data = fields.read_element().unwrap().encoded().to_vec();
        data.extend_from_slice(fields.read_element().unwrap().encoded());
        let rows = fields.read_sequence().unwrap();
        let single = Reader::only_sequence(rows.remaining()).unwrap();
        data.extend(encode_sequence(&with(single.remaining().to_vec(), row)));
        let tbs = with(data, response);
        let signature = signer.sign(&tbs).unwrap();
        let algorithm = signer.algorithm_identifier();
        ocsp_der(tbs, &algorithm, &self.embedded(), &signature)
    }

    pub fn prepare(self, algorithm: SignatureAlgorithm) -> Result<Unsigned<OcspResponse>, Error> {
        check_issuance(algorithm)?;
        let tbs = self.build_tbs_response_data()?;
        let certs = self.embedded();
        Ok(Unsigned::new(
            crate::x509::Tbs::response(tbs, algorithm),
            move |fields| read_back(encode_response(fields, &certs)),
        ))
    }

    fn embedded(self) -> Vec<Vec<u8>> {
        self.extra_certs.into_iter().chain(self.responder).collect()
    }

    pub(crate) fn build_tbs_response_data(&self) -> Result<Vec<u8>, Error> {
        let Some(der) = &self.responder else {
            let issuer = &self.issuer;
            return self
                .answer
                .encode(issuer.subject_der(), issuer.subject_public_key_bits());
        };
        let cert = CertificateInspection::from_der(der.clone())?;
        cert.validity()?;
        cert.issuer()?;
        cert.subject()?;
        self.answer
            .encode(cert.subject_der()?, cert.spki_der()?.key_bits())
    }
}

/// Any successful response with a `BasicOCSPResponse` of these parts.
pub fn ocsp_der(tbs: Vec<u8>, algorithm: &[u8], certs: &[Vec<u8>], signature: &[u8]) -> Vec<u8> {
    encode_response(signed_fields(tbs, algorithm, signature), certs)
}

/// Reads a response down to what is informative in it. The certificates that came with it are not
/// checked.
pub fn read_back(der: Vec<u8>) -> Result<OcspResponse, Error> {
    let response = OcspResponse::from_der(der)
        .and_then(|response| response.check_extensions().map(|()| response));
    response.map_err(|error| match error {
        OcspError::Invalid(error) | OcspError::Row(_, error) | OcspError::Embedded(_, error) => {
            error
        }
        // Nobody writes an unsuccessful response here, or one of another type.
        error => unreachable!("not written here: {error:?}"),
    })
}
