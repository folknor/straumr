//! One judgement for path verification and the configured callback.
use super::*;
use crate::tls::evidence::ServerEvidence;
use crate::tls::trust::{NameCheck, ServerAuth};
use crate::tls::{CertificateVerifier, PeerCertificates, ReferenceName};
use crate::x509::Time;
use straumr_pki::{ChainRules, Checked, DelegateKey, DelegateLeaf, UncheckedKey};

/// Only the complete plan, including any additional verifier, releases a proof key.
/// An additional verifier cannot change the source of trust.
pub(crate) struct ServerKey(Source);
enum Source {
    Builtin(Checked<straumr_pki::ServerPurpose>),
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    System(straumr_pki::system::SystemKey),
    /// A verifier of the caller's accepted the leaf that was checked here.
    Opaque(DelegateKey),
    /// Nothing but the key was looked at here.
    Unchecked(UncheckedKey),
}

/// Client certificates always require a path for client authentication.
pub(crate) struct ClientKey(Checked<straumr_pki::ClientPurpose>);

pub(crate) enum ProofKey<'a> {
    Server(&'a ServerKey),
    Client(&'a ClientKey),
}

impl<'a> ProofKey<'a> {
    /// Borrow the public key only to bind it to the negotiated algorithm.
    pub(crate) fn fit(
        self,
        algorithm: crate::signature_registry::AlgorithmId,
    ) -> Option<straumr_crypto::signature::Fitting<&'a AnyPublicKey>> {
        algorithm.with_key(match self {
            Self::Server(ServerKey(Source::Builtin(key))) => key.key(),
            #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
            Self::Server(ServerKey(Source::System(key))) => key.key(),
            Self::Server(ServerKey(Source::Opaque(key))) => key.key(),
            Self::Server(ServerKey(Source::Unchecked(key))) => key.key(),
            Self::Client(ClientKey(key)) => key.key(),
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

/// One arm for each kind of trust, with all that it needs: a kind that cannot do without a name
/// or a time has them before anything is asked about the certificate. Without them that is a
/// fault of this side, and the same one whoever would have judged.
fn server_verdict(
    common: &ClientCommon,
    name: Option<&ReferenceName>,
    evidence: &ServerCertificates,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
    judgement: Judgement,
) -> Result<ServerKey, Error> {
    let rules = &common.rules;
    let policy = rules.signatures();
    let chain = evidence.chain();
    let crl = evidence.crl();
    // `ClientConfig::unnamed` has refused such trust without a name.
    let expected = |names: NameCheck| {
        name.map(|name| names.of(name))
            .ok_or(Error::MissingServerName)
    };
    let now = |fixed| verification_time(fixed, &*common.clock);
    let shown = |evidence| PeerCertificates {
        chain,
        role: PeerRole::Server { evidence, crl },
        judgement,
    };
    let source = match common.trust.auth() {
        ServerAuth::Builtin(trust) => {
            let name = expected(trust.names)?;
            let time = &now(trust.anchored.time)?;
            let key = trust
                .anchored
                .under(rules)
                .server(chain, crl, name, time, judgement)?;
            admit(key.key())?;
            if let Some(verifier) = &trust.anchored.verifier {
                let peer = shown(ServerEvidence::Builtin { name, time });
                run_certificate_verifier(&**verifier, &peer, |answer| answer)?;
            }
            Source::Builtin(key)
        }
        #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
        ServerAuth::System { machine, names } => {
            let peer = straumr_pki::system::ServerInput {
                chain,
                name: expected(*names)?,
                time: &now(None)?,
                judgement,
            };
            let prepared = machine.prepare(peer, rules).map_err(system_answer)?;
            admit(prepared.key())?;
            Source::System(prepared.verify().map_err(system_answer)?)
        }
        ServerAuth::Opaque { verifier, names } => {
            let name = expected(*names)?;
            let leaf = chain.for_delegate(name, policy)?;
            admit(leaf.key())?;
            let time = now(None).ok();
            let time = time.as_ref();
            let peer = shown(ServerEvidence::Opaque { name, time });
            Source::Opaque(leaf.accepted_if(|leaf| {
                run_certificate_verifier(&**verifier, &peer, |answer| {
                    explained(leaf, rules, answer)
                })
            })?)
        }
        ServerAuth::Sole(sole) => {
            let key = chain.unchecked_key(policy)?;
            admit(key.key())?;
            let time = now(sole.time).ok();
            let time = time.as_ref();
            let peer = shown(ServerEvidence::Sole { name, time });
            run_certificate_verifier(&*sole.verifier, &peer, |answer| answer)?;
            Source::Unchecked(key)
        }
        ServerAuth::Unchecked => {
            let key = chain.unchecked_key(policy)?;
            admit(key.key())?;
            Source::Unchecked(key)
        }
    };
    Ok(ServerKey(source))
}

/// What the system said, or that it could not be asked.
#[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
fn system_answer(error: straumr_pki::system::VerifierError) -> Error {
    match error {
        straumr_pki::system::VerifierError::Refused(refusal) => refusal.into(),
        straumr_pki::system::VerifierError::Unavailable(cause) => {
            VerifierError::unavailable(cause).verdict()
        }
    }
}

/// The answer of a verifier that cannot say that a leaf signed itself. Look at the
/// certificate then, but only for an answer that is about the chain as a whole or about
/// its leaf, and that says no more than that the issuer is unknown.
fn explained(leaf: &DelegateLeaf<'_>, rules: &ChainRules, answer: VerifierError) -> VerifierError {
    match answer {
        VerifierError::Refused(refusal)
            if refusal.alert() == crate::tls::AlertDescription::UnknownCa
                && leaf.explains_unknown_issuer(refusal.detail(), rules.signatures()) =>
        {
            VerifierError::Refused(
                refusal
                    .with_reason(CertificateReason::SelfSigned)
                    .at(crate::tls::ChainIndex(0)),
            )
        }
        answer => answer,
    }
}

/// The one judgement of a client's certificate chain (RFC 8446 §4.4.2.4 / RFC
/// 5246 §7.4.6), for both versions: the built-in checks against the
/// roots of `auth`, then the caller's verifier, at one reading of the
/// clock. Returns the leaf key its `CertificateVerify` is then checked under.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(in crate::tls::conn) fn judge_client(
    common: &ServerCommon,
    auth: &ClientAuth,
    chain: &CertChain,
) -> Result<ClientKey, Error> {
    let (judgement, finish) = crate::tls::judgement::Finalizer::handshake();
    let verdict = client_verdict(common, auth, chain, judgement);
    finish.settle(Role::Server, verdict)
}

fn client_verdict(
    common: &ServerCommon,
    auth: &ClientAuth,
    chain: &CertChain,
    judgement: Judgement,
) -> Result<ClientKey, Error> {
    let anchored = &auth.anchored;
    let time = verification_time(anchored.time, &*common.clock)?;
    let key = anchored
        .under(&common.rules)
        .client(chain, &time, judgement)?;
    if let Some(verifier) = &anchored.verifier {
        let role = PeerRole::Client(&time);
        let peer = PeerCertificates {
            chain,
            role,
            judgement,
        };
        run_certificate_verifier(&**verifier, &peer, |answer| answer)?;
    }
    Ok(ClientKey(key))
}

/// Asks a [`CertificateVerifier`] of the caller's about the peer, and applies its settled
/// verdict. `explain` can say more about a refusal.
fn run_certificate_verifier(
    verifier: &dyn CertificateVerifier,
    peer: &PeerCertificates<'_>,
    explain: impl FnOnce(VerifierError) -> VerifierError,
) -> Result<(), Error> {
    verifier
        .verify(peer)
        .map_err(|answer| explain(answer).verdict())
}

/// The one rule for the time a live verification checks validity at, in
/// every engine: the one that the trust fixes if there is one, else a reading of the
/// configured clock, which is not asked in vain. Neither is [`Error::NoVerificationTime`]:
/// checking with no time would skip every notBefore, notAfter and OCSP freshness check, so it
/// fails closed.
fn verification_time(
    fixed: Option<Time>,
    clock: &dyn crate::tls::WallClock,
) -> Result<Time, Error> {
    fixed
        .or_else(|| straumr_base::time::unix(clock).map(|now| Time::from_unix(now.as_secs())))
        .ok_or(Error::NoVerificationTime)
}

#[cfg(test)]
#[test]
fn the_same_leaf_keeps_the_source_of_its_verdict() {
    use crate::tls::connection::tests::fixtures::LOOPBACK;
    use crate::tls::{ClientConfig, ClientPolicy, RootCertStore, RootTrust, SoleVerifier, Trust};
    use crate::x509::{Certificate, DistinguishedName};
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
    let judge = |trust: Trust| {
        let target = ClientConfig::builder(ClientPolicy::public(), trust)
            .server_name(LOOPBACK)
            .dated(Time::from_unix(straumr_test_support::VALID_FROM))
            .build()
            .unwrap();
        let common = &target.engines.common;
        judge_server(common, target.server_name(), &evidence, |_| Ok(()))
            .unwrap()
            .0
    };
    let asked = || Arc::<Accept>::clone(&verifier);

    let beside = RootTrust::new(roots).unwrap().certificate_verifier(asked());
    assert!(matches!(judge(beside.into()), Source::Builtin(_)));
    let opaque = Trust::platform_verifier(asked());
    assert!(matches!(judge(opaque), Source::Opaque(_)));
    let sole = SoleVerifier::dangerously_trust(asked());
    assert!(matches!(judge(sole.into()), Source::Unchecked(_)));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
    let unchecked = Trust::dangerously_accept_invalid_certificates();
    assert!(matches!(judge(unchecked), Source::Unchecked(_)));
    assert_eq!(verifier.0.load(Ordering::Relaxed), 3);
}
