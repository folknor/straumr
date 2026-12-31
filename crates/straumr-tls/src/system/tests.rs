use super::{
    Extra, SystemTrust,
    machine::{CheckedTime, Machine, PathVerifier, PlatformPath, Server},
    windows::decision::{self as decide, Allowed, Answer, Report, code, trust},
};
use crate::model::TlsSystemVerdict;
use crate::telemetry::Event;
use crate::test_dates::validity;
use crate::{
    tls::{
        AlertDescription as Alert, CertificateError, Error, IssuerPolicy, VerifierError,
        refusal::expect::*,
    },
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, GeneralName as San, KeyUsageBits as Ku,
        Time, Validity, extension::*, oid,
    },
};
use alloc::{string::ToString, vec, vec::Vec};
use straumr_base::entropy::OsRng;
use straumr_crypto::{
    der::Oid,
    ec::{CurveId, EcdsaPrivateKey},
};
use straumr_test_support::observed_as;

mod issuers;
mod stapling;
mod supplied_roots;
mod verdicts;

fn key() -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap()
}
/// Over before any test ran.
fn long_past() -> Validity {
    Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap()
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

/// The trust of a machine whose verifier is `verifier`, with these extra roots.
fn trusting(verifier: impl PathVerifier + 'static, extras: Vec<Extra>) -> SystemTrust {
    let machine = Machine::new(verifier, extras);
    SystemTrust(super::Backend::Platform(alloc::sync::Arc::new(machine)))
}

#[test]
fn platform_backend_reports_blocking_without_skipped_files() {
    struct Platform;
    impl PathVerifier for Platform {
        fn accepted_path<'a>(
            &self,
            _: &Server<'_>,
            _: &'a [Extra],
        ) -> Result<PlatformPath<'a>, VerifierError> {
            Err(Alert::UnknownCa.into())
        }
    }
    let trust = trusting(Platform, Vec::new());
    assert!(trust.blocks());
    assert!(trust.skipped().is_empty());
    assert_eq!(trust.skipped_count(), 0);
}

#[test]
fn system_extra_roots_are_checked() {
    let k = key();
    let parse = |c: &Certificate| Extra::parse(c.to_der().to_vec());
    for (ca, usage, issues) in [
        (true, Ku::KEY_CERT_SIGN, true),
        (true, Ku::DIGITAL_SIGNATURE, false),
        (false, Ku::DIGITAL_SIGNATURE, false),
    ] {
        let extra = parse(&root("extra", &k, ca, usage)).unwrap();
        assert_eq!(extra.anchor.issues(), issues);
    }
    let issued = Certificate::fixture(
        &CertSigner::Ecdsa(&k),
        &Name::common_name("ca"),
        Ok(crate::x509::Profile::from_extensions(
            &Name::common_name("sub"),
            &CertSigner::Ecdsa(&key()).public_key(),
            &validity(),
            2,
            &[basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: None,
            })],
        )),
    )
    .unwrap();
    assert!(parse(&issued).is_err());
    for bad in [issued.to_der().to_vec(), vec![0x30, 0], vec![]] {
        let e = SystemTrust::with_extra_roots([bad]).unwrap_err(); // machine trust
        assert_eq!(
            std::io::Error::from(e).kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

/// What the store refuses as an anchor no platform is given either, for the same
/// reason, whether it could issue or stand for itself alone.
#[test]
fn system_extra_roots_are_what_a_store_takes() {
    use crate::{tls::StoreError, x509::KeyUsageBit};
    use straumr_crypto::mldsa;
    let ec = key();
    let ml = mldsa::PrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[4; 32]);
    let (ec, ml) = (CertSigner::Ecdsa(&ec), CertSigner::MlDsa(&ml));
    let critical = |id: Oid<'_>, value: &[u8]| Extension {
        oid: id.into(),
        critical: true,
        value: value.to_vec(),
    };
    // One policy, 1.2.3. A certificate that a peer sends may have it.
    let policies = critical(oid::CERTIFICATE_POLICIES, &[48, 6, 48, 4, 6, 2, 42, 3]);
    let unknown = critical(straumr_crypto::oid!(1, 2, 3, 4), &[5, 0]);
    let good = root("good", &key(), true, Ku::KEY_CERT_SIGN);
    for ca in [true, false] {
        let usage = if ca {
            Ku::KEY_CERT_SIGN
        } else {
            Ku::DIGITAL_SIGNATURE
        };
        let make = |signer: &CertSigner<'_>, usage, more: Option<Extension>| {
            let mut extensions = vec![
                basic_constraints(if ca {
                    crate::x509::DeclaredRole::Ca { path_len: None }
                } else {
                    crate::x509::DeclaredRole::EndEntity
                }),
                key_usage(usage).unwrap(),
            ];
            extensions.extend(more);
            let name = Name::common_name("extra");
            let valid = validity();
            // Issuance refuses the forbidden key usage below itself.
            let key = signer.public_key();
            Certificate::fixture_with_extensions(signer, &name, &name, &key, &valid, 1, &extensions)
                .to_der()
                .to_vec()
        };
        for fine in [make(&ec, usage, None), make(&ml, usage, None)] {
            assert_eq!(Extra::parse(fine).unwrap().anchor.issues(), ca);
        }
        for (der, unsupported) in [
            (make(&ec, usage, Some(unknown.clone())), Some(&unknown.oid)),
            (
                make(&ec, usage, Some(policies.clone())),
                Some(&policies.oid),
            ),
            (make(&ml, usage | Ku::KEY_AGREEMENT, None), None),
        ] {
            let refusal = crate::tls::RootCertStore::new()
                .add_der(der.clone())
                .unwrap_err();
            match (&refusal, unsupported) {
                (StoreError::UnsupportedCritical(found), Some(oid)) => {
                    assert_eq!(found.oid(), *oid);
                }
                (StoreError::ForbiddenKeyUsage(KeyUsageBit::KeyAgreement), None) => {}
                other => panic!("{other:?}"),
            }
            let refused = super::ExtraRootFault::Refused(refusal);
            assert_eq!(Extra::parse(der.clone()).err(), Some(refused.clone()));
            let roots = [good.to_der().to_vec(), der.clone()];
            let error = SystemTrust::with_extra_roots(roots).unwrap_err(); // machine trust
            assert_eq!(
                std::io::Error::from(error.clone()).kind(),
                std::io::ErrorKind::InvalidInput
            );
            let super::SystemTrustError::Extra(error) = error else {
                panic!()
            };
            assert_eq!(
                (error.index(), error.fault()),
                (crate::ExtraRootIndex(1), &refused)
            );
        }
    }
}

/// A supplied root that calls itself `der`, for decisions that look at no more than
/// that and whether it may issue.
pub(super) fn stand_in(der: u8, issues: bool) -> Extra {
    let usage = if issues {
        Ku::KEY_CERT_SIGN
    } else {
        Ku::DIGITAL_SIGNATURE
    };
    let key = EcdsaPrivateKey::from_bytes(CurveId::P256, &[1]).unwrap();
    let real = root("stand-in", &key, issues, usage);
    Extra {
        der: vec![der],
        ..Extra::parse(real.to_der().to_vec()).unwrap()
    }
}

/// What no system can be asked about, in one order: first what is wrong here, and last what
/// the server sent.
#[test]
fn a_system_is_asked_about_servers_only_that_it_can_judge() {
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let chain = |chain| crate::tls::CertChain::new(chain).unwrap();
    let (good, long) = (chain(vec![vec![0]; 64]), chain(vec![vec![0]; 65]));
    let (now, late) = (Time::fixture(), Time::from_unix(253_402_300_800));
    let unavailable = |peer: &crate::tls::PeerCertificates<'_>| {
        let Err(VerifierError::Unavailable(cause)) = Server::of(peer).map(|_| ()) else {
            panic!("no fault of the certificate");
        };
        cause
    };
    let says = |peer: &crate::tls::PeerCertificates<'_>, error: Error| {
        let cause = unavailable(peer);
        let cause = std::error::Error::source(&cause).unwrap().to_string();
        assert_eq!(cause, error.to_string());
    };
    // Everything is wrong, and then one thing less each time.
    let mut wrong = peer(&long, &name, false, None);
    let mut evidence = wrong.server().unwrap();
    wrong.role = crate::tls::config::PeerRole::Client(&now);
    says(&wrong, crate::tls::InternalFault::VerifierRole.into());
    evidence.name = None;
    wrong.role = crate::tls::config::PeerRole::Server(evidence);
    says(&wrong, Error::MissingServerName);
    evidence.name = Some(&name);
    wrong.role = crate::tls::config::PeerRole::Server(evidence);
    says(&wrong, Error::NoVerificationTime);
    let before = Time::utc(1969, 12, 31, 23, 59, 59);
    let never = Time::from_unix(u64::MAX);
    for outside in [&before, &late, &never] {
        evidence.time = Some(outside);
        wrong.role = crate::tls::config::PeerRole::Server(evidence);
        let cause = unavailable(&wrong);
        let cause = std::error::Error::source(&cause)
            .and_then(|cause| cause.downcast_ref::<crate::PlatformError>())
            .unwrap();
        assert_eq!(
            *cause,
            crate::PlatformError::Input(crate::PlatformInput::VerificationTime)
        );
    }
    let (first, last) = (Time::from_unix(0), Time::utc(9999, 12, 31, 23, 59, 59));
    for within in [&first, &now, &last] {
        evidence.time = Some(within);
        wrong.role = crate::tls::config::PeerRole::Server(evidence);
        wrong.chain = &long;
        let Err(VerifierError::Refused(refusal)) = Server::of(&wrong).map(|_| ()) else {
            panic!("65 certificates");
        };
        let limit = crate::tls::PathLimit::CertificateCount;
        assert_eq!(refusal.reason(), &Reason::Limit(limit));
        wrong.chain = &good;
        assert!(Server::of(&wrong).is_ok());
    }
}

/// The reason is the same, whoever refuses. The alert can differ, and is each
/// verifier's own.
#[test]
fn system_rejections_read_the_same_everywhere() {
    for (code, built_in) in [
        (code::CHAINING, Reason::UnknownIssuer),
        (code::EXPIRED, Reason::OutsideValidity),
        (code::REVOKED, Reason::Revoked),
        (code::NAME_MISMATCH, Reason::NameMismatch),
    ] {
        assert_eq!(
            decide::refusal(code),
            CertificateError::new(built_in).with_platform_code(crate::PlatformCode::Windows(code))
        );
    }
    let (here, there) = (
        CertificateError::new(Reason::Purpose),
        decide::refusal(code::WRONG_USAGE),
    );
    assert_eq!(here.reason(), there.reason());
    assert_ne!(here.alert(), there.alert());
}

/// A call that failed says which, and is no refusal.
#[test]
fn system_failures_name_the_operation() {
    let error = crate::PlatformError::failed(
        super::PlatformCall::CertOpenStore,
        Some(crate::PlatformCode::Windows(5)),
    );
    let VerifierError::Unavailable(cause) = &error else {
        panic!("{error:?}");
    };
    let cause = std::error::Error::source(cause).unwrap();
    let cause = cause.downcast_ref::<crate::PlatformError>().unwrap();
    assert_eq!(
        *cause,
        crate::PlatformError::Call {
            call: super::PlatformCall::CertOpenStore,
            code: Some(crate::PlatformCode::Windows(5))
        }
    );
    // Nothing foreign in it, so `Debug` may show it.
    assert!(std::format!("{error:?}").contains("CertOpenStore"));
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

/// The trust of a machine whose only installed root is one that nobody signs with here.
/// Windows and macOS are asked themselves.
fn test_trust(roots: impl IntoIterator<Item = Vec<u8>>) -> SystemTrust {
    #[cfg(any(windows, target_os = "macos"))]
    return SystemTrust::with_extra_roots(roots).unwrap(); // machine trust
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let file = straumr_test_support::TEST_ROOT;
        SystemTrust::built_in(super::collect_extras(roots).unwrap(), |store| {
            store.add_native_roots_from(Some(file.as_ref()), Some(&[]))
        })
        .unwrap()
    }
}

/// The trust of the system takes the place of what was chosen before, on every platform,
/// and an exemption goes with it.
#[test]
fn system_trust_replaces_what_was_chosen_before() {
    let mut roots = crate::tls::RootCertStore::new();
    let other = Pki::new();
    roots.add_der(other.root.to_der()).unwrap();
    let chain = other.chain(&other.leaf(&current(), oid::ID_KP_SERVER_AUTH));
    crate::tls::CertificatePolicy::new(roots.clone())
        .verify_server_path(&chain, &wall())
        .unwrap();
    let roots = crate::tls::Trust::roots(roots).unwrap();
    let roots = roots.dangerously_accept_invalid_hostnames();
    let config = crate::tls::ClientConfig::builder(crate::tls::ClientPolicy::public(), roots)
        .server_name("server.example")
        .trust(crate::tls::Trust::system(&test_trust([])))
        .build()
        .unwrap();
    let names = config.trust().auth().name_check();
    assert_eq!(names, crate::tls::trust::NameCheck::Required);
    assert!(crate::tls::Connection::client(&config).is_ok());
    // Windows and macOS decide themselves.
    let decides = cfg!(any(windows, target_os = "macos"));
    assert_eq!(config.server_policy().is_none(), decides);
    if let Some(policy) = config.server_policy() {
        assert!(policy.verify_server_path(&chain, &wall()).is_err());
    }
}

/// A CA, an intermediate and the key that signs leaves.
struct Pki {
    root: Certificate,
    middle: Certificate,
    ca: EcdsaPrivateKey,
    issuer: EcdsaPrivateKey,
}

impl Pki {
    fn new() -> Self {
        Self::limited(None, None)
    }
    /// Below a root that sets itself a path length or some other limit.
    fn limited(path_len: Option<u32>, limit: Option<Extension>) -> Self {
        let (ca, issuer) = (key(), key());
        let (ca_name, issuer_name) = names();
        let usage = key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN).unwrap();
        let mut extensions = vec![
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len }),
            usage,
        ];
        extensions.extend(limit);
        let root = root_with(&ca_name, &ca, &extensions);
        let middle = Certificate::fixture(
            &CertSigner::Ecdsa(&ca),
            &Name::common_name(&ca_name),
            Ok(crate::x509::Profile::from_extensions(
                &Name::common_name(&issuer_name),
                &CertSigner::Ecdsa(&issuer).public_key(),
                &validity(),
                2,
                &[
                    basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                    key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN).unwrap(),
                ],
            )),
        )
        .unwrap();
        Self {
            root,
            middle,
            ca,
            issuer,
        }
    }
    fn leaf(&self, valid: &Validity, purpose: Oid<'_>) -> Certificate {
        self.numbered_leaf(3, valid, purpose)
    }
    fn numbered_leaf(&self, serial: u64, valid: &Validity, purpose: Oid<'_>) -> Certificate {
        Certificate::fixture(
            &CertSigner::Ecdsa(&self.issuer),
            &self.middle.subject(),
            Ok(crate::x509::Profile::from_extensions(
                &Name::common_name("leaf"),
                &CertSigner::Ecdsa(&key()).public_key(),
                valid,
                serial,
                &[
                    basic_constraints(crate::x509::DeclaredRole::EndEntity),
                    key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                    extended_key_usage(&[purpose]).unwrap(),
                    subject_alt_name(&[
                        San::Dns("server.example".into()),
                        San::Ip([127, 0, 0, 1].into()),
                    ])
                    .unwrap(),
                ],
            )),
        )
        .unwrap()
    }
    fn chain(&self, leaf: &Certificate) -> Vec<Vec<u8>> {
        vec![leaf.to_der().to_vec(), self.middle.to_der().to_vec()]
    }
}

/// A server as a platform verifier is shown it.
fn peer<'a>(
    chain: &'a crate::tls::CertChain,
    name: &'a crate::tls::ReferenceName,
    exempt: bool,
    time: Option<&'a Time>,
) -> crate::tls::PeerCertificates<'a> {
    crate::tls::PeerCertificates {
        chain,
        role: crate::tls::config::PeerRole::Server(crate::tls::config::ServerEvidence {
            name: Some(name),
            check: if exempt {
                crate::tls::config::NameCheck::Exempt
            } else {
                crate::tls::config::NameCheck::Required
            },
            verification: crate::tls::CertificateVerification::Unchecked,
            crl: None,
            time,
        }),
        judgement: crate::tls::pki::Judgement::begin(),
    }
}

/// The same as a system is asked about it.
fn server<'a>(peer: &crate::tls::PeerCertificates<'a>) -> Server<'a> {
    Server::of(peer).unwrap()
}

fn judge(
    server: &Server<'_>,
    path: &PlatformPath<'_>,
    rules: &crate::tls::pki::ChainRules,
) -> Result<(), VerifierError> {
    let leaf = crate::tls::pki::platform_leaf(
        server.chain().leaf(),
        server.name(),
        crate::tls::config::NameCheck::Exempt,
        crate::tls::pki::LeafSource::Extra,
        rules.signatures(),
    )?;
    super::judge(server, path, leaf, rules)
}

#[cfg(any(windows, target_os = "macos"))]
fn modern_rules(issuers: &IssuerPolicy) -> crate::tls::pki::ChainRules {
    crate::tls::pki::ChainRules::new(
        crate::signature_registry::SignaturePolicy::modern(),
        Some(issuers.clone()),
    )
    .unwrap()
}

/// Asks the platform below the roots given.
#[cfg(any(windows, target_os = "macos"))]
fn platform(
    peer: &crate::tls::PeerCertificates<'_>,
    extras: &[&Certificate],
    issuers: &IssuerPolicy,
) -> Result<(), VerifierError> {
    let extras = extras
        .iter()
        .map(|c| Extra::parse(c.to_der().to_vec()).unwrap())
        .collect();
    #[cfg(windows)]
    let machine = Machine::new(super::windows::binding::Verifier, extras);
    #[cfg(target_os = "macos")]
    let machine = Machine::new(super::macos::binding::Verifier, extras);
    machine.verify(
        peer,
        &modern_rules(issuers),
        crate::tls::pki::platform_leaf(
            peer.chain.leaf(),
            peer.server_name().unwrap(),
            peer.server().unwrap().check,
            machine.leaf_source(peer.chain.leaf()),
            &crate::signature_registry::SignaturePolicy::modern(),
        )?,
        |_, error| error,
    )
}

/// What the machine says about a chain below a private root, as in a handshake: through
/// its verifier on Windows and macOS, and the built-in one elsewhere.
fn ask(chain: &[Vec<u8>], name: &str, extras: &[&Certificate]) -> Result<(), Option<Alert>> {
    ask_exempting(chain, name, false, extras)
}

fn ask_exempting(
    chain: &[Vec<u8>],
    name: &str,
    exempt: bool,
    extras: &[&Certificate],
) -> Result<(), Option<Alert>> {
    ask_under(chain, name, exempt, extras, &IssuerPolicy::accept_p256())
        .map_err(|refusal| refusal.map(|refusal| refusal.alert()))
}

/// [`ask`], with or without the hostname exemption, under a rule for issuers.
// The Windows and macOS arms unwrap inside a closure, where the lint does not
// look.
#[cfg_attr(
    not(any(windows, target_os = "macos")),
    expect(
        clippy::unwrap_in_result,
        reason = "The fixture anchors must load before the platform verdict is compared"
    )
)]
fn ask_under(
    chain: &[Vec<u8>],
    name: &str,
    exempt: bool,
    extras: &[&Certificate],
    issuers: &IssuerPolicy,
) -> Result<(), Option<CertificateError>> {
    let name = crate::tls::ReferenceName::parse(name).map_err(|_| None)?;
    #[cfg(any(windows, target_os = "macos"))]
    {
        let sent = crate::tls::CertChain::new(chain.to_vec()).ok_or(None)?;
        let now = wall();
        let peer = peer(&sent, &name, exempt, Some(&now));
        platform(&peer, extras, issuers).map_err(|e| match e {
            VerifierError::Refused(refusal) => Some(refusal),
            VerifierError::Unavailable(cause) => panic!("{cause:?}"),
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let ders = extras.iter().map(|c| c.to_der().to_vec());
        let trust = test_trust(ders);
        let config = crate::tls::ClientConfig::builder(
            crate::tls::ClientPolicy::public().issuers(issuers.clone()),
            crate::tls::Trust::system(&trust),
        )
        .build()
        .unwrap();
        let policy = config.server_policy().unwrap();
        if exempt {
            policy.verify_server_path(chain, &wall())
        } else {
            policy.verify_server_chain(chain, &name, &wall())
        }
        .map(drop)
        .map_err(Some)
    }
}

#[test]
fn system_private_root() {
    let pki = Pki::new();
    let now = current();
    let server = oid::ID_KP_SERVER_AUTH;
    let good = pki.chain(&pki.leaf(&now, server));
    for name in ["server.example", "127.0.0.1"] {
        assert_eq!(ask(&good, name, &[&pki.root]), Ok(()));
    }
    assert_eq!(
        ask(&good, "server.example", &[]),
        Err(Some(Alert::UnknownCa))
    );
    assert!(ask(&good, "other.example", &[&pki.root]).is_err());
    // Without the intermediate there is no path.
    assert!(ask(&good[..1], "server.example", &[&pki.root]).is_err());
    let old = pki.chain(&pki.leaf(&long_past(), server));
    let refused = ask(&old, "server.example", &[&pki.root]);
    // Windows picks which of the two faults to name.
    #[cfg(windows)]
    assert!(refused.is_err());
    #[cfg(not(windows))]
    assert_eq!(refused, Err(Some(Alert::CertificateExpired)));
    let client = pki.chain(&pki.leaf(&now, oid::ID_KP_CLIENT_AUTH));
    assert!(ask(&client, "server.example", &[&pki.root]).is_err());
    let mut forged = good.clone();
    *forged[0].last_mut().unwrap() ^= 1;
    assert!(ask(&forged, "server.example", &[&pki.root]).is_err());
    // A root of the same name with another key.
    let name = pki.root.subject();
    let imposter = Certificate::fixture_self(
        &CertSigner::Ecdsa(&key()),
        &name,
        &now,
        1,
        &[
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(Ku::KEY_CERT_SIGN).unwrap(),
        ],
    )
    .unwrap();
    assert!(ask(&good, "server.example", &[&imposter]).is_err());
    // Junk behind the leaf does not matter.
    let mut junk = good;
    junk.push(vec![0x30, 0]);
    assert_eq!(ask(&junk, "server.example", &[&pki.root]), Ok(()));
}

/// A name with an underscore, as internal servers have them, by itself and under a
/// wildcard. TLS and the platform both have to take it.
#[test]
fn system_host_name_with_an_underscore() {
    let pki = Pki::new();
    let issue = |san: &str| {
        Certificate::fixture(
            &CertSigner::Ecdsa(&pki.issuer),
            &pki.middle.subject(),
            Ok(crate::x509::Profile::from_extensions(
                &Name::common_name("leaf"),
                &CertSigner::Ecdsa(&key()).public_key(),
                &current(),
                4,
                &[
                    basic_constraints(crate::x509::DeclaredRole::EndEntity),
                    key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                    extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                    subject_alt_name(&[San::Dns(san.into())]).unwrap(),
                ],
            )),
        )
        .unwrap()
    };
    for (san, name, matches) in [
        ("mail_internal.example", "mail_internal.example", true),
        ("*.internal.example", "mail_1.internal.example", true),
        ("mail-internal.example", "mail_internal.example", false),
    ] {
        let leaf = issue(san);
        let host = crate::tls::ReferenceName::parse(name).unwrap();
        let check = crate::tls::config::NameCheck::Required;
        let ours = crate::tls::pki::platform_leaf(
            leaf.to_der(),
            &host,
            check,
            crate::tls::pki::LeafSource::Peer,
            &crate::signature_registry::SignaturePolicy::modern(),
        );
        assert_eq!(ours.is_ok(), matches, "{san} {name}");
        let platform = ask(&pki.chain(&leaf), name, &[&pki.root]);
        assert_eq!(platform.is_ok(), matches, "{san} {name}: {platform:?}");
    }
}

/// The exemption lets a certificate for another name pass and no other fault,
/// on every platform.
#[test]
fn system_hostname_exemption() {
    let pki = Pki::new();
    let now = current();
    let server = oid::ID_KP_SERVER_AUTH;
    let good = pki.chain(&pki.leaf(&now, server));
    let ask =
        |chain: &[Vec<u8>], name, extras: &[&Certificate]| ask_exempting(chain, name, true, extras);
    for name in ["server.example", "other.example", "192.0.2.1"] {
        assert_eq!(ask(&good, name, &[&pki.root]), Ok(()), "{name}");
        assert_eq!(ask(&good, name, &[]), Err(Some(Alert::UnknownCa)), "{name}");
        for (what, chain) in [
            ("no path", good[..1].to_vec()),
            ("expired", pki.chain(&pki.leaf(&long_past(), server))),
            (
                "client certificate",
                pki.chain(&pki.leaf(&now, oid::ID_KP_CLIENT_AUTH)),
            ),
            ("forged", {
                let mut forged = good.clone();
                *forged[0].last_mut().unwrap() ^= 1;
                forged
            }),
        ] {
            assert!(ask(&chain, name, &[&pki.root]).is_err(), "{what} {name}");
        }
    }
    let (cert, _) = Certificate::loopback_server(
        &now,
        &[crate::tls::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let pinned = [cert.to_der().to_vec()];
    assert_eq!(ask(&pinned, "elsewhere", &[&cert]), Ok(()));
    assert_eq!(ask(&pinned, "elsewhere", &[]), Err(Some(Alert::UnknownCa)));
}

#[test]
fn system_self_signed_server() {
    let (cert, _) = Certificate::loopback_server(
        &current(),
        &[crate::tls::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let chain = [cert.to_der().to_vec()];
    for name in ["localhost", "127.0.0.1"] {
        assert_eq!(ask(&chain, name, &[&cert]), Ok(()));
    }
    assert_eq!(ask(&chain, "localhost", &[]), Err(Some(Alert::UnknownCa)));
    assert!(ask(&chain, "elsewhere", &[&cert]).is_err());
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

#[test]
fn system_self_signed_server_that_says_ca() {
    let cert = own_ca(&key());
    let chain = [cert.to_der().to_vec()];
    assert_eq!(ask(&chain, "localhost", &[&cert]), Ok(()));
    assert!(ask(&chain, "elsewhere", &[&cert]).is_err());
    assert!(ask(&chain, "localhost", &[]).is_err());
    // Another certificate for the same host is not the one that was supplied.
    assert!(ask(&chain, "localhost", &[&own_ca(&key())]).is_err());
}

/// TLS looks at the leaf before the platform does, and lets one that says CA pass if it
/// was supplied as a root. The platform accepting it is not enough.
#[test]
fn a_leaf_that_says_ca_has_to_be_a_supplied_root() {
    use crate::tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ServerConfig, ServerPolicy, SigningKey,
        Trust,
    };
    struct Accepts;
    impl PathVerifier for Accepts {
        fn accepted_path<'a>(
            &self,
            server: &Server<'_>,
            extras: &'a [Extra],
        ) -> Result<PlatformPath<'a>, VerifierError> {
            let path = vec![server.chain().leaf().to_vec()];
            Ok(match extras {
                [] => PlatformPath::Machine(vec![path]),
                [extra, ..] => PlatformPath::Supplied {
                    path,
                    anchor: &extra.anchor,
                },
            })
        }
    }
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
        let extras = supplied.then(|| Extra::parse(leaf.clone()).unwrap());
        let trust = trusting(Accepts, extras.into_iter().collect());
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::system(&trust))
            .server_name(name)
            .build()
            .unwrap();
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        let out = crate::tls::pair::run(&mut client, &mut server);
        assert_eq!(out.client, expected, "{supplied} {name}");
    }
}

/// `revoked` or `good` for `cert` from `now` on, by the CA that issued it.
fn response(
    now: &Time,
    cert: &Certificate,
    ca: &Certificate,
    key: &EcdsaPrivateKey,
    good: bool,
) -> Vec<u8> {
    use crate::x509::ResponseData;
    let (now, until) = (*now, Some(Time::utc(2044, 1, 1, 0, 0, 0)));
    let builder = if good {
        ResponseData::good(cert, ca, now, until)
    } else {
        ResponseData::revoked(cert, ca, now, until, now, None)
    };
    let signed = builder.unwrap().sign(&CertSigner::Ecdsa(key)).unwrap();
    signed.to_der().to_vec()
}

/// A limit that a root sets itself, and what a server for `server.example` below an
/// intermediate is refused for, if it is.
type Limit = (Option<u32>, Option<Extension>, Option<Reason>);

fn limits() -> Vec<Limit> {
    let dns = |name: &str| [San::Dns(name.into())];
    let name = || Some(Reason::NameConstraint(crate::tls::NameForm::Dns));
    let purpose = |id| Some(extended_key_usage(&[id]).unwrap());
    vec![
        (Some(1), None, None),
        (Some(0), None, Some(Reason::PathLen)),
        (None, purpose(oid::ID_KP_SERVER_AUTH), None),
        (None, purpose(oid::ID_KP_CLIENT_AUTH), Some(Reason::Purpose)),
        (
            None,
            Some(
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &[],
                    excluded: &crate::x509::Subtree::fixture_bases(&dns("other.example")),
                })
                .unwrap(),
            ),
            None,
        ),
        (
            None,
            Some(
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &[],
                    excluded: &crate::x509::Subtree::fixture_bases(&dns("server.example")),
                })
                .unwrap(),
            ),
            name(),
        ),
        (
            None,
            Some(
                name_constraints(crate::x509::ConstraintSet {
                    permitted: &crate::x509::Subtree::fixture_bases(&dns("other.example")),
                    excluded: &[],
                })
                .unwrap(),
            ),
            name(),
        ),
        (
            None,
            Some(
                policy_constraints(crate::x509::extension::PolicyCounters {
                    require_explicit: Some(0),
                    inhibit_mapping: None,
                })
                .unwrap(),
            ),
            Some(Reason::Policy),
        ),
    ]
}

/// An extra root is held to its own limits by whatever `SystemTrust` is here.
#[test]
fn system_extra_root_limits() {
    for (path_len, limit, refusal) in limits() {
        let pki = Pki::limited(path_len, limit);
        let chain = pki.chain(&pki.leaf(&current(), oid::ID_KP_SERVER_AUTH));
        let said = ask_exempting(&chain, "server.example", false, &[&pki.root]);
        assert_eq!(said.is_ok(), refusal.is_none(), "{refusal:?}: {said:?}");
        // Without the comparison of the name too.
        let said = ask_exempting(&chain, "elsewhere.example", true, &[&pki.root]);
        assert_eq!(said.is_ok(), refusal.is_none(), "{refusal:?}: {said:?}");
    }
}

fn refused_at(
    reason: Reason,
    position: impl Into<Option<crate::tls::ChainIndex>>,
) -> Result<(), VerifierError> {
    Err(VerifierError::Refused(Fault::at(reason, position).into()))
}

/// What was told of the system before the one refusal that is `error`, in the same judgement.
#[track_caller]
fn system_verdict(events: &[Event], error: &Error) -> Option<TlsSystemVerdict> {
    let Some(number) = error.certificate().and_then(CertificateError::judgement) else {
        panic!("{error:?}");
    };
    let (before, last) = match events {
        [last] => (None, last),
        [Event::TlsSystemVerdict { judgement, verdict }, last] => {
            assert_eq!(*judgement, number);
            (Some(*verdict), last)
        }
        other => panic!("{other:?}"),
    };
    let told = matches!(last, Event::TlsPeerRefused { judgement, .. } if *judgement == number);
    assert!(told, "{last:?}");
    before
}

/// What this crate finds on a path is said as it is. Only the platform's own "unknown issuer"
/// is looked into for a server that signed itself.
#[test]
fn a_fault_of_the_path_is_not_taken_for_a_self_signed_server() {
    use crate::tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ServerConfig, ServerPolicy, SigningKey,
        Trust,
    };
    /// Accepts the server below a root that did not issue it, or knows no issuer.
    struct Says;
    impl PathVerifier for Says {
        fn accepted_path<'a>(
            &self,
            server: &Server<'_>,
            extras: &'a [Extra],
        ) -> Result<PlatformPath<'a>, VerifierError> {
            let [extra] = extras else {
                return Err(CertificateError::new(Reason::UnknownIssuer).into());
            };
            Ok(PlatformPath::Supplied {
                path: vec![server.chain().leaf().to_vec(), extra.der.clone()],
                anchor: &extra.anchor,
            })
        }
    }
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
    let above = Extra::parse(above.to_der().to_vec()).unwrap();
    for (extras, reason, told) in [
        (vec![], Reason::SelfSigned, None),
        (
            vec![above],
            Reason::UnknownIssuer,
            Some(TlsSystemVerdict::ExtraRoot),
        ),
    ] {
        let trust = trusting(Says, extras);
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::system(&trust))
            .server_name("localhost")
            .build()
            .unwrap();
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        let (out, events) = observed_as::<crate::telemetry::Event, _>(|| {
            crate::tls::pair::run(&mut client, &mut server)
        });
        assert_eq!(
            out.client,
            Err(Fault::at(reason, crate::tls::ChainIndex(0)).into())
        );
        assert_eq!(system_verdict(&events, &out.client.unwrap_err()), told);
    }
}

/// `SystemTrust` can be combined with the rule, whose verdict the handshake gets.
#[test]
fn system_trust_applies_the_rule_in_a_handshake() {
    use crate::tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    };
    /// Accepts the server on the path given.
    struct Accepts(Vec<Vec<Vec<u8>>>);
    impl PathVerifier for Accepts {
        fn accepted_path<'a>(
            &self,
            _: &Server<'_>,
            _: &'a [Extra],
        ) -> Result<PlatformPath<'a>, VerifierError> {
            Ok(PlatformPath::Machine(self.0.clone()))
        }
    }
    let (cert, key) = Certificate::loopback_server(
        &validity(),
        &[crate::tls::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    let above = root("weak", &self::key(), true, Ku::KEY_CERT_SIGN);
    let path = vec![vec![der.clone(), above.to_der().to_vec()]];
    let trust = trusting(Accepts(path), Vec::new());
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
            let first = ClientConfig::builder(policy.clone(), Trust::system(&trust));
            let replaced = ClientConfig::builder(policy, Trust::in_a_stranger());
            for client in [first, replaced.trust(Trust::system(&trust))] {
                let client = client
                    .policy(|p| p.between(version, version))
                    .server_name("localhost")
                    .build()
                    .unwrap();
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server);
                assert!(client.verifier_blocks());
                let (out, events) = observed_as::<crate::telemetry::Event, _>(|| {
                    crate::tls::pair::run(&mut client, &mut server)
                });
                assert_eq!(out.client, expected, "{version:?}");
                // Whoever looks into it learns that the machine had no objection.
                match out.client {
                    Ok(()) => assert_eq!(events, []),
                    Err(error) => {
                        let trusted = Some(TlsSystemVerdict::Trusted);
                        assert_eq!(system_verdict(&events, &error), trusted);
                    }
                }
            }
        }
    }
}

/// A revocation stapled on the leaf or on the intermediate refuses, on either
/// platform, and a good response does no harm.
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn system_stapled_response() {
    let now = wall();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    for (leaf_good, middle_good) in [(true, true), (false, true), (true, false)] {
        // A platform may remember the answer for a serial number, so each case
        // has an issuer of its own.
        let pki = Pki::new();
        let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
        let sent = crate::tls::CertChain::new(pki.chain(&leaf)).unwrap();
        let ocsp = [
            Some(response(&now, &leaf, &pki.middle, &pki.issuer, leaf_good)),
            Some(response(&now, &pki.middle, &pki.root, &pki.ca, middle_good)),
        ];
        let verdict = platform(
            &peer(&sent.with_responses(&ocsp), &name, false, Some(&now)),
            &[&pki.root],
            &IssuerPolicy::accept_p256(),
        );
        // The position is given only where our own check found it: a platform
        // that refuses by itself need not say.
        let refusal = verdict.err().map(|e| match e {
            VerifierError::Refused(refusal) => refusal.reason().clone(),
            VerifierError::Unavailable(cause) => panic!("{cause:?}"),
        });
        let expected = (!leaf_good || !middle_good).then_some(Reason::Revoked);
        assert_eq!(refusal, expected, "{leaf_good} {middle_good}");
    }
}

#[cfg(windows)]
mod on_windows {
    use super::*;

    /// Windows checks validity at the time it is given, not its own clock:
    /// a chain good today is refused at a time past its notAfter, and with
    /// no time at all nothing is asked.
    #[test]
    fn system_verification_time() {
        let pki = Pki::new();
        let chain = pki.chain(&pki.leaf(&validity(), oid::ID_KP_SERVER_AUTH));
        let chain = crate::tls::CertChain::new(chain).unwrap();
        let name = crate::tls::ReferenceName::parse("server.example").unwrap();
        let at = |time: Option<&Time>| {
            platform(
                &peer(&chain, &name, false, time),
                &[&pki.root],
                &IssuerPolicy::accept_p256(),
            )
        };
        assert_eq!(at(Some(&wall())), Ok(()));
        let later = Time::utc(2050, 1, 1, 0, 0, 0);
        // Windows picks which fault to name, as in `system_private_root`.
        assert!(at(Some(&later)).is_err());
        assert!(matches!(at(None), Err(VerifierError::Unavailable(_))));
    }

    /// A handle freed twice or too early tends to show with repetition.
    #[test]
    fn system_many_checks() {
        let pki = Pki::new();
        let chain = pki.chain(&pki.leaf(&validity(), oid::ID_KP_SERVER_AUTH));
        for _ in 0..500 {
            assert_eq!(ask(&chain, "server.example", &[&pki.root]), Ok(()));
        }
    }
}

#[test]
fn extra_roots_charge_duplicates_before_deduplication() {
    use super::{ExtraRootError, ExtraRootFault, collect_extras};
    use crate::x509::limits::{EXTRA_ROOTS, ROOT_BUNDLE_BYTES};
    let der = root("extra", &key(), true, Ku::KEY_CERT_SIGN)
        .to_der()
        .to_vec();
    assert_eq!(collect_extras([der.clone(), der.clone()]).unwrap().len(), 1);
    let failure = |result: Result<Vec<Extra>, ExtraRootError>| result.err().unwrap();
    let error = failure(collect_extras(core::iter::repeat(der)));
    assert_eq!(error.index(), crate::ExtraRootIndex(EXTRA_ROOTS));
    assert_eq!(error.fault(), &ExtraRootFault::Count);
    let error = failure(collect_extras([vec![
        0;
        usize::try_from(ROOT_BUNDLE_BYTES)
            .unwrap()
            + 1
    ]]));
    assert_eq!(error.fault(), &ExtraRootFault::Bytes);
}

#[test]
fn omitted_intermediates_record_the_response_route() {
    let chain = crate::tls::CertChain::new(vec![vec![1], vec![2], vec![3]]).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let time = wall();
    use crate::model::ResponseRoute::{Separately, WithEntry};
    for separate in [WithEntry, Separately] {
        let (_, events) = observed_as::<crate::telemetry::Event, _>(|| {
            let responses = [None, Some(vec![4])];
            let with_status = chain.with_responses(&responses);
            let peer = peer(&with_status, &name, false, Some(&time));
            let server = server(&peer);
            assert_eq!(
                server
                    .import(crate::tls::ChainIndex(1), separate, |_| Ok(None::<u8>))
                    .unwrap(),
                None
            );
            assert_eq!(
                server
                    .import(crate::tls::ChainIndex(2), separate, |der| Ok(Some(der[0])))
                    .unwrap(),
                Some(3)
            );
        });
        assert!(
            matches!(events.as_slice(),[Event::TlsSystemDetail{detail:crate::model::TlsSystemDetail::IntermediateOmitted{index:crate::tls::ChainIndex(1),response:Some(route)},..}] if *route==separate)
        );
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn skipped_total_survives_sampling() {
    let file = straumr_test_support::TEST_ROOT;
    let trust = SystemTrust::built_in(Vec::new(), |store| {
        let mut report = store.add_native_roots_from(Some(file.as_ref()), Some(&[]));
        report.record_unreadable_files(file.as_ref(), 65);
        report
    })
    .unwrap();
    assert_eq!(trust.skipped().len(), 64);
    assert_eq!(trust.skipped_count(), 65);
}
