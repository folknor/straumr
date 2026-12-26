//! What TLS adds to a platform's verdict about stapled OCSP responses.
//!
//! The platforms are handed every response and need not consult one: CryptoAPI
//! has been seen to accept a leaf whose response says revoked. So a response
//! that verifies along the path the platform chose, and says revoked, refuses
//! here. It can only turn an accept into a refusal. One that cannot be verified
//! is left to the platform, and told.
use super::machine::Server;
use super::path::Parts;
use crate::signature_registry::SignaturePolicy;
use crate::tls::CertificateError;
use crate::tls::pki::{Fault, Pair, StapleChecks};
use alloc::vec::Vec;

/// The refusal, if a response `server` stapled says that a certificate of `path`
/// is revoked, or if there is too much to verify. `path` is what the platform evaluated: in
/// each of its chains a certificate is followed by its issuer.
pub(super) fn refusal(
    server: &Server<'_>,
    path: &[Vec<Vec<u8>>],
    policy: &SignaturePolicy,
) -> Option<CertificateError> {
    let mut checks = StapleChecks::of(server, policy)?;
    let judged = judge(&mut checks, server.chain().as_slice(), path, policy);
    judged.err().map(CertificateError::from)
}

pub(super) fn judge(
    checks: &mut StapleChecks<'_>,
    sent: &[Vec<u8>],
    path: &[Vec<Vec<u8>>],
    policy: &SignaturePolicy,
) -> Result<(), Fault> {
    for pair in path.iter().flat_map(|chain| chain.windows(2)) {
        let Some(first) = position(sent, &pair[0]) else {
            continue;
        };
        let read = paired(&pair[0], &pair[1], policy);
        for entry in (first..sent.len()).filter(|&entry| sent[entry] == pair[0]) {
            checks.check(entry, first, read.as_ref())?;
        }
    }
    Ok(())
}

/// Reads no more of the two than a response is checked by. The platform has accepted them, and
/// a detail that only this crate minds is no reason to miss a revocation.
fn paired<'a>(cert: &'a [u8], issuer: &'a [u8], policy: &SignaturePolicy) -> Option<Pair<'a>> {
    let (cert, issuer) = (Parts::of(cert)?, Parts::of(issuer)?);
    let key = issuer.key(policy)?;
    Some(Pair {
        serial: cert.serial()?,
        issuer_name: cert.issuer,
        subject: issuer.subject,
        spki: issuer.spki,
        usage: issuer.usage_for(&key)?,
        key,
    })
}

/// Where the peer sent `cert` first.
pub(super) fn position(sent: &[Vec<u8>], cert: &[u8]) -> Option<usize> {
    sent.iter().position(|der| der == cert)
}
