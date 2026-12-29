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
    let (judgement, finish) = Judgement::handshake();
    let verdict = server_verdict(common, name, evidence, admit, judgement);
    finish.settle(TlsRole::Client, verdict)
}

fn server_verdict(
    common: &ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let policy = &common.signature_policy;
    let chain = evidence.chain();
    let stapled = evidence.stapled();
    let now = crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock);
    let key = if let Some(roots) = common.verification.roots() {
        let trust = Trust::resolved(roots, &common.crls, policy, Some(&common.issuer_policy));
        verify_server(
            &trust,
            chain.as_slice(),
            stapled,
            ServerIdentityCheck::Named(
                name.ok_or(Error::MissingServerName)?,
                common.verification.names(),
            ),
            now.as_ref().map_err(Clone::clone)?,
            judgement,
        )?
    } else {
        leaf_key(chain, policy)?
    };
    admit(&key)?;
    run_certificate_verifier(
        common.verification.verifier(),
        &crate::tls::PeerCertificates {
            chain,
            role: PeerRole::Server(crate::tls::config::ServerEvidence {
                name,
                check: common.verification.names(),
                verification: common.verification.established(),
                stapled,
                time: now.as_ref().ok(),
            }),
            judgement,
        },
    )?;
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
    let (judgement, finish) = Judgement::handshake();
    let verdict = client_verdict(common, roots, chain, judgement);
    finish.settle(TlsRole::Server, verdict)
}

fn client_verdict(
    common: &ServerCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let now =
        crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust::resolved(
        roots,
        &common.crls,
        &common.signature_policy,
        Some(&common.issuer_policy),
    );
    let key = verify_client(&trust, chain.as_slice(), &now, judgement)?;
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

/// The key of the peer's leaf, which is held to the well-formedness every mode
/// requires, verified or not.
fn leaf_key(
    chain: &crate::tls::CertChain,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, Error> {
    let at_leaf = |reason| Error::from(Fault::at(reason, 0));
    let key = decode_peer(chain.leaf()).map_err(at_leaf)?.key;
    policy
        .admit_key(Use::Handshake, &key)
        .map_err(|error| at_leaf(CertificateReason::of_key(error)))?;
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
