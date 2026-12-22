//! What TLS adds to a platform's verdict about stapled OCSP responses.
//!
//! The platforms are handed every response and need not consult one: CryptoAPI
//! has been seen to accept a leaf whose response says revoked. So a response
//! that verifies along the path the platform chose, and says revoked, refuses
//! here. It can only turn an accept into a refusal. Whatever cannot be verified
//! is left to the platform.
use crate::signature_registry::SignaturePolicy;
use crate::tls::PeerCertificates;
use crate::x509::{Certificate, OcspCertStatus, OcspCheckOptions, OcspResponse, Time};
use alloc::vec::Vec;

/// Whether a response `peer` stapled says that a certificate of `path` is
/// revoked. `path` is what the platform evaluated, each certificate followed by
/// its issuer.
pub(super) fn revoked(peer: &PeerCertificates<'_>, path: &[Vec<u8>], time: &Time) -> bool {
    path.windows(2).any(|pair| {
        let sent = peer.chain().as_slice().iter().enumerate();
        sent.filter(|(_, cert)| **cert == pair[0])
            .filter_map(|(index, _)| peer.ocsp_response(index))
            .any(|response| says_revoked(&pair[0], &pair[1], response, time))
    })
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
    let options = OcspCheckOptions::new(&policy, time);
    matches!(
        response.check_for_cert_with_options(&cert, &issuer, &options),
        Ok(OcspCertStatus::Revoked { .. })
    )
}
