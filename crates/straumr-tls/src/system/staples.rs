//! What TLS adds to a platform's verdict about stapled OCSP responses.
//!
//! The platforms are handed every response and need not consult one: CryptoAPI
//! has been seen to accept a leaf whose response says revoked. So a response
//! that verifies along the path the platform chose, and says revoked, refuses
//! here. It can only turn an accept into a refusal. Whatever cannot be verified
//! is left to the platform.
use crate::signature_registry::SignaturePolicy;
use crate::tls::{
    CertificateError, CertificateReason, PeerCertificates,
    pki::{Fault, STAPLE_MAX_AGE},
};
use crate::x509::{Certificate, OcspCertStatus, OcspCheckOptions, OcspResponse, Time};
use alloc::vec::Vec;

/// The refusal, if a response `peer` stapled says that a certificate of `path`
/// is revoked. `path` is what the platform evaluated, each certificate followed
/// by its issuer.
pub(super) fn revocation(
    peer: &PeerCertificates<'_>,
    path: &[Vec<u8>],
    time: &Time,
) -> Option<CertificateError> {
    let sent = peer.chain().as_slice();
    path.windows(2).find_map(|pair| {
        let entry = (0..sent.len()).filter(|&i| sent[i] == pair[0]).find(|&i| {
            peer.ocsp_response(i)
                .is_some_and(|response| says_revoked(&pair[0], &pair[1], response, time))
        })?;
        Some(CertificateError::from(Fault {
            ocsp_position: Some(entry),
            ..Fault::at(CertificateReason::Revoked, position(sent, &pair[0]))
        }))
    })
}

/// Where the peer sent `cert` first.
pub(super) fn position(sent: &[Vec<u8>], cert: &[u8]) -> Option<usize> {
    sent.iter().position(|der| der == cert)
}

fn says_revoked(cert: &[u8], issuer: &[u8], response: &[u8], time: &Time) -> bool {
    let (Ok(cert), Ok(issuer), Ok(response)) = (
        Certificate::from_der(cert.to_vec()),
        Certificate::from_der(issuer.to_vec()),
        OcspResponse::from_der(response.to_vec()),
    ) else {
        return false;
    };
    let policy = SignaturePolicy::default();
    let options = OcspCheckOptions::new(&policy, time).with_max_age(STAPLE_MAX_AGE);
    matches!(
        response.check_for_cert_with_options(&cert, &issuer, &options),
        Ok(OcspCertStatus::Revoked { .. })
    )
}
