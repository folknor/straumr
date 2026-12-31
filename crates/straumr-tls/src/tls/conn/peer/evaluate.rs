//! One judgement for path verification and the configured callback.
use super::*;
/// The one judgement of a server in a live handshake, for both versions, and
/// the only source of the key its handshake signature is checked under.
///
/// The certificate chain, its staple and the caller's verifier are all judged
/// at one reading of the clock, so there is a moment at which everything held.
/// `admit` refuses a key the negotiated parameters cannot use, before the
/// verifier is asked. That is a fault of the handshake, and nothing is said against
/// the certificate.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(in crate::tls::conn) fn judge_server(
    common: &ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
) -> Result<AnyPublicKey, Error> {
    let (judgement, finish) = crate::tls::judgement::Finalizer::handshake();
    let verdict = server_verdict(common, name, evidence, admit, judgement);
    finish.settle(Role::Client, verdict)
}

fn server_verdict(
    common: &ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let policy = common.rules.signatures();
    let chain = evidence.chain();
    let crl = evidence.crl();
    let now = verification_time(common.verification_time.as_ref(), &*common.clock);
    let peer = crate::tls::PeerCertificates {
        chain,
        role: PeerRole::Server(crate::tls::config::ServerEvidence {
            name,
            check: common.verification.names(),
            verification: common.verification.established(),
            crl,
            time: now.as_ref().ok(),
        }),
        judgement,
    };
    use crate::tls::trust::VerificationPlan;
    let (key, extra) = match &common.verification {
        VerificationPlan::Platform { delegate, .. } => {
            return delegate.verify(&peer, &common.rules, admit);
        }
        VerificationPlan::Unchecked { extra } => {
            let key = chain.unchecked_key(policy)?;
            (key, extra)
        }
        VerificationPlan::Builtin { roots, extra, .. } => {
            let trust = Trust::new(roots, &common.crls, &common.rules);
            let key = trust
                .server(
                    chain,
                    crl,
                    name.ok_or(Error::MissingServerName)?,
                    common.verification.names(),
                    now.as_ref().map_err(Clone::clone)?,
                    judgement,
                )?
                .into_key();
            (key, extra)
        }
    };
    admit(&key)?;
    run_certificate_verifier(extra.as_ref(), &peer)?;
    Ok(key)
}

/// The one judgement of a client's certificate chain (RFC 8446 §4.4.2.4 / RFC
/// 5246 §7.4.6), for both versions: the built-in checks against the
/// client-auth `roots`, then the caller's verifier, at one reading of the
/// clock. Returns the leaf key its `CertificateVerify` is then checked under.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(in crate::tls::conn) fn judge_client(
    common: &ServerCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
) -> Result<AnyPublicKey, Error> {
    let (judgement, finish) = crate::tls::judgement::Finalizer::handshake();
    let verdict = client_verdict(common, roots, chain, judgement);
    finish.settle(Role::Server, verdict)
}

fn client_verdict(
    common: &ServerCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let now = verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust::new(roots, &common.crls, &common.rules);
    let key = trust.client(chain, &now, judgement)?.into_key();
    run_certificate_verifier(
        common.peer_verifier.as_ref(),
        &crate::tls::PeerCertificates {
            chain,
            role: PeerRole::Client(&now),
            judgement,
        },
    )?;
    Ok(key)
}

/// Runs the caller's [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// (when one is installed) on the peer's X.509 chain, and applies its settled verdict.
fn run_certificate_verifier(
    verifier: Option<&alloc::sync::Arc<dyn crate::tls::CertificateVerifier>>,
    peer: &crate::tls::PeerCertificates<'_>,
) -> Result<(), Error> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.verify(peer).map_err(VerifierError::verdict)
}

/// The one rule for the time a live verification checks validity at, in
/// every engine: the pinned `verification_time` if there is one, else the
/// configured clock. Neither is [`Error::NoVerificationTime`]: checking with no
/// time would skip every notBefore, notAfter and OCSP freshness check, so it
/// fails closed.
fn verification_time(
    pinned: Option<&crate::x509::Time>,
    clock: &dyn crate::tls::WallClock,
) -> Result<crate::x509::Time, Error> {
    pinned
        .copied()
        .or_else(|| {
            straumr_base::time::unix(clock).map(|now| crate::x509::Time::from_unix(now.as_secs()))
        })
        .ok_or(Error::NoVerificationTime)
}
