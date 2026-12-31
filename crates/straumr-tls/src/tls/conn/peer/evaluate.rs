//! One judgement for path verification and the configured callback.
use super::*;
use crate::tls::trust::Accepted;
use straumr_pki::{Checked, UncheckedKey};

/// Only the complete plan, including any additional verifier, releases a proof key.
/// An additional verifier cannot change the source of trust.
pub(crate) struct ServerKey(Source);
enum Source {
    Builtin(Checked<straumr_pki::ServerPurpose>),
    Platform(Accepted),
    Unchecked(UncheckedKey),
}

/// Client certificates always require a path for client authentication.
pub(crate) struct ClientKey(Checked<straumr_pki::ClientPurpose>);

pub(crate) enum ProofKey<'a> {
    Server(&'a ServerKey),
    Client(&'a ClientKey),
    #[cfg(test)]
    Fixture(&'a AnyPublicKey),
}

impl<'a> ProofKey<'a> {
    /// Borrow the public key only to bind it to the negotiated algorithm.
    pub(crate) fn fit(
        self,
        algorithm: crate::signature_registry::AlgorithmId,
    ) -> Option<straumr_crypto::signature::Fitting<&'a AnyPublicKey>> {
        algorithm.with_key(match self {
            Self::Server(ServerKey(Source::Builtin(key))) => key.key(),
            Self::Server(ServerKey(Source::Platform(key))) => key.key(),
            Self::Server(ServerKey(Source::Unchecked(key))) => key.key(),
            Self::Client(ClientKey(key)) => key.key(),
            #[cfg(test)]
            Self::Fixture(key) => key,
        })
    }
}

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
) -> Result<ServerKey, Error> {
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
) -> Result<ServerKey, Error> {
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
            return delegate
                .verify(&peer, &common.rules, admit)
                .map(|key| ServerKey(Source::Platform(key)));
        }
        VerificationPlan::Unchecked { extra } => {
            let key = chain.unchecked_key(policy)?;
            admit(key.key())?;
            (Source::Unchecked(key), extra)
        }
        VerificationPlan::Builtin { roots, extra, .. } => {
            let trust = Trust::new(roots, &common.crls, &common.rules);
            let key = trust.server(
                chain,
                crl,
                name.ok_or(Error::MissingServerName)?,
                common.verification.names(),
                now.as_ref().map_err(Clone::clone)?,
                judgement,
            )?;
            admit(key.key())?;
            (Source::Builtin(key), extra)
        }
    };
    run_certificate_verifier(extra.as_ref(), &peer)?;
    Ok(ServerKey(key))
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
) -> Result<ClientKey, Error> {
    let (judgement, finish) = crate::tls::judgement::Finalizer::handshake();
    let verdict = client_verdict(common, roots, chain, judgement);
    finish.settle(Role::Server, verdict)
}

fn client_verdict(
    common: &ServerCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
    judgement: Judgement,
) -> Result<ClientKey, Error> {
    let now = verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust::new(roots, &common.crls, &common.rules);
    let key = trust.client(chain, &now, judgement)?;
    run_certificate_verifier(
        common.peer_verifier.as_ref(),
        &crate::tls::PeerCertificates {
            chain,
            role: PeerRole::Client(&now),
            judgement,
        },
    )?;
    Ok(ClientKey(key))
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

#[cfg(test)]
#[test]
fn the_same_leaf_keeps_the_source_of_its_verdict() {
    use crate::tls::conn::{LOOPBACK, loopback};
    use crate::tls::trust::{NameCheck, PlatformVerifier, VerificationPlan};
    use crate::x509::{Certificate, DistinguishedName, Time};
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Accept(AtomicUsize);
    impl crate::tls::CertificateVerifier for Accept {
        fn verify(&self, _: &crate::tls::PeerCertificates<'_>) -> Result<(), VerifierError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let cert = Certificate::rsa_server_cert(
        &crate::test_util::rsa_test_key_a(),
        &DistinguishedName::common_name(LOOPBACK),
        &crate::test_dates::validity(),
        LOOPBACK,
    );
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    let evidence =
        ServerCertificates::bare(CertChain::new(alloc::vec![cert.to_der().to_vec()]).unwrap());
    let verifier = Arc::new(Accept::default());
    let judge = |verification| {
        let mut common = ClientCommon {
            verification,
            ..Default::default()
        };
        common.verification_time = Some(Time::from_unix(straumr_test_support::VALID_FROM));
        judge_server(&common, loopback().as_ref(), &evidence, |_| Ok(()))
            .unwrap()
            .0
    };

    let names = NameCheck::Required;
    assert!(matches!(
        judge(VerificationPlan::Builtin {
            roots,
            names,
            extra: Some(Arc::<Accept>::clone(&verifier)),
        }),
        Source::Builtin(_)
    ));
    assert!(matches!(
        judge(VerificationPlan::Platform {
            delegate: PlatformVerifier::Opaque(Arc::<Accept>::clone(&verifier)),
            names,
        }),
        Source::Platform(Accepted::Caller(_))
    ));
    assert!(matches!(
        judge(VerificationPlan::Unchecked {
            extra: Some(Arc::<Accept>::clone(&verifier)),
        }),
        Source::Unchecked(_)
    ));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
    assert!(matches!(
        judge(VerificationPlan::Unchecked { extra: None }),
        Source::Unchecked(_)
    ));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
}
