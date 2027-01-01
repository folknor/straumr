//! Issue OCSP responses.
use super::{IssueError, Issuer};
use crate::pki::ocsp::{authorize_response, check_current};
use crate::x509::fault::{TimeField, TimeRule};
use crate::x509::ocsp::{Answer, OcspHash, ResponderNaming, ResponseNonce, encode_response};
use crate::x509::time::MissingNextUpdate;
use crate::x509::{
    Certificate, Error, Fault, KeyUsageBit, OcspCertStatus, OcspResponse, Prepared, Time,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_base::time::UnixSecond;

/// The status of `leaf` by `issuer`.
///
/// It is [`Error::Malformed`] if `next_update` is not after `this_update` or that is before 1970:
/// no check at any time would take such a status.
pub(super) fn answer(
    leaf: &Certificate,
    issuer: &Certificate,
    this_update: Time,
    next_update: Option<Time>,
    status: OcspCertStatus,
) -> Result<Answer, Error> {
    for (field, time) in [
        (TimeField::ThisUpdate, Some(&this_update)),
        (TimeField::NextUpdate, next_update.as_ref()),
    ] {
        if time.is_some_and(|time| time.unix_second() < UnixSecond::EPOCH) {
            return Err(field.breaks(TimeRule::BeforeEpoch));
        }
    }
    check_current(
        (&this_update, next_update.as_ref()),
        MissingNextUpdate::Unbounded,
        &this_update,
    )
    .map_err(|_| Error::Malformed(Fault::OcspWindow))?;
    Ok(Answer::new(leaf, issuer, status, this_update, next_update))
}

/// A single response bound to the authority that certified the target.
pub struct Response<'a> {
    authority: &'a Issuer<'a>,
    responder: Option<&'a Issuer<'a>>,
    answer: Answer,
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
        let answer = answer(leaf, ca, this, next, status)?;
        Ok(Response {
            authority: self,
            responder: None,
            answer,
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
    /// When the response was made, if not at the time of the status.
    pub fn produced_at(mut self, time: Time) -> Self {
        self.answer.produced_at = Some(time);
        self
    }
    /// The hash that identifies the certificate. One that names the signer by its key is always
    /// SHA-1.
    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.answer.id.hash = hash;
        self
    }
    /// Names the signer by its subject in place of its key.
    pub fn responder_id_by_name(mut self) -> Self {
        self.answer.naming = ResponderNaming::Name;
        self
    }
    /// Echoes the nonce of the request, which has 1 to 128 octets (RFC 9654 §2.1).
    pub fn nonce(mut self, bytes: &[u8]) -> Result<Self, Error> {
        self.answer.nonce = Some(ResponseNonce::new(bytes)?.owned());
        Ok(self)
    }
    pub fn sign(self) -> Result<OcspResponse, IssueError> {
        let signer = self.responder.unwrap_or(self.authority).signer();
        self.prepare()?.sign_with_rng(signer, &mut OsRng) // system source: Prepared::sign_with_rng accepts another
    }
    pub fn prepare(self) -> Result<Prepared<OcspResponse, IssueError>, IssueError> {
        let now = self.answer.produced_at.unwrap_or(self.answer.this_update);
        self.authority.at(now)?;
        self.authority.at(self.answer.this_update)?;
        check_current(
            (&self.answer.this_update, self.answer.next_update.as_ref()),
            MissingNextUpdate::Unbounded,
            &now,
        )
        .map_err(IssueError::Responder)?;
        if let OcspCertStatus::Revoked {
            revocation_time, ..
        } = self.answer.status
            && revocation_time.unix_second() > self.answer.this_update.unix_second()
        {
            return Err(IssueError::Validity);
        }
        let signer = self.responder.unwrap_or(self.authority);
        authorize_response(
            self.authority.certificate(),
            self.responder.map(Issuer::certificate),
            &now,
        )
        .map_err(IssueError::Responder)?;
        let cert = signer.certificate();
        let tbs = self
            .answer
            .encode(cert.subject_der(), cert.subject_public_key_bits())?;
        let certs: Vec<_> = self
            .responder
            .into_iter()
            .map(|issuer| issuer.certificate().to_der().to_vec())
            .collect();
        Ok(Prepared::new(
            crate::x509::Tbs::response(tbs, signer.signer().algorithm()),
            signer.certificate().decoded_key(),
            move |fields| {
                let response = OcspResponse::from_der(encode_response(fields, &certs))
                    .map_err(IssueError::Ocsp)?;
                response.check_extensions().map_err(IssueError::Ocsp)?;
                Ok(response)
            },
        )?)
    }
}
