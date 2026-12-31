use super::{CertificateError, Error, IssuerPolicy, refusal::expect::*};
use crate::test_dates::validity;
use crate::x509::{
    CertSigner, Certificate, DistinguishedName as Name, Extension, GeneralName as San,
    KeyUsageBits as Ku, Time, Validity, extension::*, oid,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_pki::{SystemTrust, model::PkiSystemVerdict, system::Fixture};
fn key() -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap()
}
/// Valid now, and for no longer than macOS lets a server certificate be: 825
/// days below a root the caller supplied.
fn current() -> Validity {
    let dates = straumr_test_support::recent_validity();
    Validity::new(
        Time::from_unix(dates.from()),
        Time::from_unix(dates.until()),
    )
    .unwrap()
}
/// A root that calls itself `name`.
fn root(name: &str, key: &EcdsaPrivateKey, ca: bool, usage: Ku) -> Certificate {
    root_with(
        name,
        key,
        &[
            basic_constraints(if ca {
                crate::x509::DeclaredRole::Ca { path_len: None }
            } else {
                crate::x509::DeclaredRole::EndEntity
            }),
            key_usage(usage).unwrap(),
        ],
    )
}
fn root_with(name: &str, key: &EcdsaPrivateKey, extensions: &[Extension]) -> Certificate {
    let (signer, name) = (CertSigner::Ecdsa(key), Name::common_name(name));
    Certificate::fixture_self(&signer, &name, &validity(), 1, extensions).unwrap()
}
/// Names for a CA and its intermediate. Windows may remember what it has seen,
/// so no two tests share one.
fn names() -> (alloc::string::String, alloc::string::String) {
    use straumr_crypto::rng::RngCore;
    let mut id = [0; 8];
    OsRng.try_fill_bytes(&mut id).unwrap();
    let id = u64::from_le_bytes(id);
    (
        std::format!("straumr test CA {id:x}"),
        std::format!("straumr test issuer {id:x}"),
    )
}

/// A minute ago, for clocks read in whole seconds.
fn wall() -> Time {
    Time::from_unix(straumr_test_support::UnixValidity::recent_check())
}

/// The trust of the system takes the place of what was chosen before, on every platform,
/// and an exemption goes with it.
#[test]
fn system_trust_replaces_what_was_chosen_before() {
    let mut roots = crate::tls::RootCertStore::new();
    let (other, _) = Certificate::loopback_server(
        &current(),
        &[straumr_pki::ReferenceName::parse("server.example").unwrap()],
    )
    .unwrap();
    roots.add_der(other.to_der()).unwrap();
    let chain = [other.to_der().to_vec()];
    crate::tls::CertificatePolicy::new(roots.clone())
        .verify_server_path(&chain, &wall())
        .unwrap();
    let roots = crate::tls::Trust::roots(roots).unwrap();
    let roots = roots.dangerously_accept_invalid_hostnames();
    let config = crate::tls::ClientConfig::builder(crate::tls::ClientPolicy::public(), roots)
        .server_name("server.example")
        .trust(crate::tls::Trust::system(&SystemTrust::fixture_installed(
            straumr_test_support::TEST_ROOT.as_ref(),
        )))
        .build()
        .unwrap();
    let names = config.trust().auth().name_check();
    assert_eq!(names, super::trust::NameCheck::Required);
    assert!(crate::tls::Connection::client(&config).is_ok());
    // Windows and macOS decide themselves.
    let decides = cfg!(any(windows, target_os = "macos"));
    assert_eq!(config.server_policy().is_none(), decides);
    if let Some(policy) = config.server_policy() {
        assert!(policy.verify_server_path(&chain, &wall()).is_err());
    }
}
/// A self-signed server whose certificate says CA, as those of `openssl req -x509` do.
fn own_ca(key: &EcdsaPrivateKey) -> Certificate {
    Certificate::fixture_self(
        &CertSigner::Ecdsa(key),
        &Name::common_name(&names().0),
        &current(),
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(Ku::DIGITAL_SIGNATURE | Ku::KEY_CERT_SIGN).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            subject_alt_name(&[San::Dns("localhost".into())]).unwrap(),
        ],
    )
    .unwrap()
}

/// TLS looks at the leaf before the platform does, and lets one that says CA pass if it
/// was supplied as a root. The platform accepting it is not enough.
#[test]
fn a_leaf_that_says_ca_has_to_be_a_supplied_root() {
    use super::{
        ClientConfig, ClientPolicy, Connection, Identity, ServerConfig, ServerPolicy, SigningKey,
    };
    let key = key();
    let leaf = own_ca(&key).to_der().to_vec();
    let identity = Identity::new(vec![leaf.clone()], SigningKey::Ecdsa(key)).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    for (supplied, name, expected) in [
        (true, "localhost", Ok(())),
        (true, "elsewhere", Err(refused(Reason::NameMismatch))),
        (
            false,
            "localhost",
            Err(refused(Reason::ExactAnchorRequired)),
        ),
    ] {
        let trust = fixture(Fixture::Pin, supplied.then(|| leaf.clone()));
        let client = ClientConfig::builder(ClientPolicy::public(), trust.clone())
            .server_name(name)
            .build()
            .unwrap();
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        let out = crate::tls::pair::run(&mut client, &mut server);
        assert_eq!(out.client, expected, "{supplied} {name}");
    }
}

/// What was told of the system before the one refusal that is `error`, in the same judgement.
#[track_caller]
fn system_verdict(
    events: &[straumr_diagnostics::Event],
    error: &Error,
) -> Option<PkiSystemVerdict> {
    let Some(number) = error.certificate().and_then(CertificateError::judgement) else {
        panic!("{error:?}");
    };
    let Some((last, prior)) = events.split_last() else {
        panic!("missing final refusal")
    };
    assert!(
        matches!(last.get::<crate::telemetry::Event>(),Some(crate::telemetry::Event::TlsPeerRefused{judgement,..}) if judgement==number)
    );
    match prior {
        [] => None,
        [event] => {
            let Some(straumr_pki::telemetry::Event::PkiSystemVerdict { judgement, verdict }) =
                event.get()
            else {
                panic!("{event:?}")
            };
            assert_eq!(judgement, number);
            Some(verdict)
        }
        _ => panic!("{prior:?}"),
    }
}

/// What this crate finds on a path is said as it is. Only the platform's own "unknown issuer"
/// is looked into for a server that signed itself.
#[test]
fn a_fault_of_the_path_is_not_taken_for_a_self_signed_server() {
    use super::{
        ClientConfig, ClientPolicy, Connection, Identity, ServerConfig, ServerPolicy, SigningKey,
    };
    let (cert, key) = Certificate::loopback_server(
        &current(),
        &[crate::tls::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    let above = root("above", &self::key(), true, Ku::KEY_CERT_SIGN);
    let above = above.to_der().to_vec();
    for (extras, reason, told) in [
        (vec![], Reason::SelfSigned, None),
        (
            vec![above],
            Reason::UnknownIssuer,
            Some(PkiSystemVerdict::ExtraRoot),
        ),
    ] {
        let trust = fixture(Fixture::Unrelated, extras);
        let client = ClientConfig::builder(ClientPolicy::public(), trust.clone())
            .server_name("localhost")
            .build()
            .unwrap();
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        let (out, events) =
            straumr_test_support::observed(|| crate::tls::pair::run(&mut client, &mut server));
        assert_eq!(
            out.client,
            Err(Fault::positioned(reason, crate::tls::ChainIndex(0)).into())
        );
        assert_eq!(system_verdict(&events, &out.client.unwrap_err()), told);
    }
}

/// `SystemTrust` can be combined with the rule, whose verdict the handshake gets.
#[test]
fn system_trust_applies_the_rule_in_a_handshake() {
    use super::{
        ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    };
    let (cert, key) = Certificate::loopback_server(
        &validity(),
        &[crate::tls::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    let above = root("weak", &self::key(), true, Ku::KEY_CERT_SIGN);
    let path = vec![vec![der.clone(), above.to_der().to_vec()]];
    let trust = fixture(Fixture::Path(path), []);
    for version in [TLSv1_2, TLSv1_3] {
        let server = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::new(vec![der.clone()], SigningKey::Ecdsa(key.clone())).unwrap(),
        )
        .policy(|p| p.between(version, version))
        .build()
        .unwrap();
        for (issuers, expected) in [
            (IssuerPolicy::accept_p256(), Ok(())),
            (
                IssuerPolicy::refuse_p256(),
                Err(Fault::from(Reason::P256Issuer).into()),
            ),
        ] {
            // Replacing the trust keeps the rule.
            let policy = ClientPolicy::public().issuers(issuers);
            let first = ClientConfig::builder(policy.clone(), trust.clone());
            let replaced = ClientConfig::builder(policy, Trust::in_a_stranger());
            for client in [first, replaced.trust(trust.clone())] {
                let client = client
                    .policy(|p| p.between(version, version))
                    .server_name("localhost")
                    .build()
                    .unwrap();
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server);
                assert!(client.verifier_blocks());
                let (out, events) = straumr_test_support::observed(|| {
                    crate::tls::pair::run(&mut client, &mut server)
                });
                assert_eq!(out.client, expected, "{version:?}");
                // Whoever looks into it learns that the machine had no objection.
                match out.client {
                    Ok(()) => assert!(events.is_empty()),
                    Err(error) => {
                        let trusted = Some(PkiSystemVerdict::Trusted);
                        assert_eq!(system_verdict(&events, &error), trusted);
                    }
                }
            }
        }
    }
}

fn fixture(answer: Fixture, extras: impl IntoIterator<Item = Vec<u8>>) -> super::Trust {
    let machine = straumr_pki::system::Machine::fixture(answer, extras);
    super::Trust::delegate(super::trust::PlatformVerifier::System(
        alloc::sync::Arc::new(machine),
    ))
}

#[test]
fn platform_requires_a_server_name_and_verification_time() {
    use super::{
        CertificateVerification, PeerCertificates,
        config::{PeerRole, ServerEvidence},
        trust::PlatformVerifier,
    };
    use straumr_pki::{
        CertChain, ChainRules, Judgement, NameCheck, ReferenceName,
        signature_registry::SignaturePolicy,
    };
    let leaf = own_ca(&key()).to_der().to_vec();
    let machine = straumr_pki::system::Machine::fixture(Fixture::Pin, [leaf.clone()]);
    let verifier = PlatformVerifier::System(alloc::sync::Arc::new(machine));
    let rules = ChainRules::implicit(SignaturePolicy::modern());
    let chain = CertChain::new(vec![leaf]).unwrap();
    let time = Time::from_unix(1);
    let ask = |role| {
        let peer = PeerCertificates {
            chain: &chain,
            role,
            judgement: Judgement::silent(),
        };
        verifier.verify(&peer, &rules, |_| Ok(())).err().unwrap()
    };
    assert_eq!(
        ask(PeerRole::Client(&time)),
        super::InternalFault::VerifierRole.into()
    );
    let mut evidence = ServerEvidence {
        name: None,
        time: None,
        crl: None,
        check: NameCheck::Required,
        verification: CertificateVerification::Unchecked,
    };
    assert_eq!(ask(PeerRole::Server(evidence)), Error::MissingServerName);
    let name = ReferenceName::parse("localhost").unwrap();
    evidence.name = Some(&name);
    let Error::VerifierUnavailable(cause) = ask(PeerRole::Server(evidence)) else {
        panic!("missing time")
    };
    assert_eq!(
        std::error::Error::source(&cause)
            .unwrap()
            .downcast_ref::<Error>(),
        Some(&Error::NoVerificationTime)
    );
}
