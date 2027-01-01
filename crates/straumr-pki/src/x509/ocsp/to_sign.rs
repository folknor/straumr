//! The `ResponseData` as it is written, and what goes around it once it is signed.
use super::id::CertId;
use super::nonce::{ResponseNonce, nonce_extension};
use super::response::{OcspCertStatus, SUCCESSFUL};
use crate::x509::extension::encode_extensions;
use crate::x509::fault::TimeField;
use crate::x509::{Certificate, Error, NameRef, Time, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{
    SmallCode, encode_context, encode_enumerated, encode_octet_string, encode_oid, encode_sequence,
    encode_tlv, tag,
};
use straumr_crypto::hash::sha1;

/// How a response names its signer.
#[derive(Clone, Copy)]
pub(crate) enum ResponderNaming {
    Key,
    Name,
}

/// The status of one certificate, before anybody has asked whether it can be said. That is for
/// the issuer.
#[derive(Clone)]
pub(crate) struct Answer {
    pub(crate) id: CertId,
    pub(crate) status: OcspCertStatus,
    pub(crate) this_update: Time,
    pub(crate) next_update: Option<Time>,
    /// The same as `this_update` unless it is said.
    pub(crate) produced_at: Option<Time>,
    pub(crate) naming: ResponderNaming,
    pub(crate) nonce: Option<ResponseNonce<Vec<u8>>>,
}

impl Answer {
    /// It identifies the certificate by SHA-1 and its signer by the key.
    pub(crate) fn new(
        leaf: &Certificate,
        issuer: &Certificate,
        status: OcspCertStatus,
        this_update: Time,
        next_update: Option<Time>,
    ) -> Self {
        Self {
            id: CertId::new(leaf, issuer),
            status,
            this_update,
            next_update,
            produced_at: None,
            naming: ResponderNaming::Key,
            nonce: None,
        }
    }

    /// The `ResponseData` for a signer of this name and key.
    pub(crate) fn encode(&self, name: NameRef<'_>, key_bits: &[u8]) -> Result<Vec<u8>, Error> {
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
            let extensions = encode_extensions(&[nonce_extension(&bytes.0)]);
            td.extend_from_slice(&encode_context::<1>(&extensions));
        }
        Ok(encode_sequence(&td))
    }
}

/// The whole response: the three signed fields of a `BasicOCSPResponse`, and the certificates that
/// come with it.
pub(crate) fn encode_response(mut bocsp: Vec<u8>, certs: &[Vec<u8>]) -> Vec<u8> {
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
    let status = encode_enumerated(const { SmallCode::new(SUCCESSFUL).expect("small status") });
    let mut out = Vec::new();
    out.extend_from_slice(&status);
    out.extend_from_slice(&encode_context::<0>(&response_bytes));
    encode_sequence(&out)
}
