//! What TLS adds to a platform's verdict about stapled OCSP responses.
//!
//! The platforms are handed every response and need not consult one: CryptoAPI
//! has been seen to accept a leaf whose response says revoked. So a response
//! that verifies along the path the platform chose, and says revoked, refuses
//! here. It can only turn an accept into a refusal. One that cannot be verified
//! is left to the platform, and told.
use super::machine::Server;
use crate::signature_registry::SignaturePolicy;
use crate::tls::CertificateError;
use crate::tls::pki::{Fault, Pair, StapleChecks};
use crate::x509::partial::Parts;
use alloc::vec::Vec;

/// The refusal, if a response `server` stapled says that a certificate of `path`
/// is revoked, or if there is too much to verify. `path` is what the platform evaluated: in
/// each of its chains a certificate is followed by its issuer.
pub(super) fn refusal(
    server: &Server<'_>,
    path: &[Vec<Vec<u8>>],
    policy: &SignaturePolicy,
) -> Option<CertificateError> {
    let mut checks = StapleChecks::of(
        &server.sent,
        server.time().instant(),
        server.judgement(),
        policy,
    )?;
    let judged = judge(&mut checks, &server.sent, path, policy);
    judged.err().map(CertificateError::from)
}

pub(super) fn judge(
    checks: &mut StapleChecks<'_>,
    sent: &crate::tls::pki::Presentation<'_>,
    path: &[Vec<Vec<u8>>],
    policy: &SignaturePolicy,
) -> Result<(), Fault> {
    for pair in path.iter().flat_map(|chain| chain.windows(2)) {
        let Some(row) = sent
            .occurrences(&pair[0])
            .filter(|row| !row.responses.is_empty())
        else {
            continue;
        };
        let read = paired(&pair[0], &pair[1], policy);
        for &entry in &row.responses {
            checks.check(entry, row.first, read.as_ref())?;
        }
    }
    Ok(())
}

/// Reads no more of the two than a response is checked by. The platform has accepted them, and
/// a detail that only this crate minds is no reason to miss a revocation.
fn paired<'a>(cert: &'a [u8], issuer: &'a [u8], policy: &SignaturePolicy) -> Option<Pair<'a>> {
    let (cert, issuer) = (Parts::of(cert)?, Parts::of(issuer)?);
    Pair::platform(
        cert.serial()?,
        cert.issuer,
        issuer.subject,
        issuer.spki,
        policy,
        || issuer.usage(),
    )
}
