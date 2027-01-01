use super::{
    Extra, SystemTrust, VerifierError,
    machine::{CheckedTime, Machine, PathVerifier, PlatformPath, Server},
    windows::decision::{self as decide, Allowed, Answer, Report, code, trust},
};
use crate::telemetry::Event;
use crate::test_dates::validity;
use crate::{
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, GeneralName as San, KeyUsageBits as Ku,
        Time, Validity, extension::*, oid,
    },
    {CertificateError, Classification as Class, IssuerPolicy, refusal::expect::*},
};
use alloc::{vec, vec::Vec};
use straumr_base::entropy::OsRng;
use straumr_base::time::UnixSecond;
use straumr_crypto::{
    der::Oid,
    ec::{CurveId, EcdsaPrivateKey},
};
use straumr_test_events::observed_as;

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
    let machine = Machine::new(verifier, super::Extras::new(extras));
    SystemTrust(super::SystemVerifier::Platform(alloc::sync::Arc::new(
        machine,
    )))
}

#[test]
fn platform_backend_reports_blocking_and_reads_no_files() {
    struct Platform;
    impl PathVerifier for Platform {
        fn accepted_path<'a>(
            &self,
            _: &Server<'_>,
            _: &'a super::Extras,
        ) -> Result<PlatformPath<'a>, VerifierError> {
            Err(Reason::UnknownIssuer.into())
        }
    }
    let trust = trusting(Platform, Vec::new());
    assert!(trust.blocks());
    assert!(trust.installed_report().is_none());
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
        Ok(crate::issue::Profile::from_extensions(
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
        let super::SystemTrustError::Extra(extra) = &e else {
            panic!("{e:?}");
        };
        // The message is that of the extra root's error, so that one is no cause besides.
        let cause = core::error::Error::source(&e);
        match extra.fault() {
            super::ExtraRootFault::Refused(_) => {
                assert!(cause.unwrap().is::<crate::StoreError>());
            }
            _ => assert!(cause.is_none()),
        }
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
    use crate::{StoreError, x509::KeyUsageBit};
    use straumr_crypto::mldsa;
    let ec = key();
    let ml = mldsa::MlDsaPrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[4; 32]);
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
            let refusal = crate::RootCertStore::new()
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

/// What no system can be asked about, in one order: first the time, then the leaf, and last how
/// much the server sent.
#[test]
fn a_system_is_asked_about_servers_only_that_it_can_judge() {
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let chain = |chain| crate::CertChain::new(chain).unwrap();
    let (good, long) = (chain(vec![vec![0]; 64]), chain(vec![vec![0]; 65]));
    let (now, late) = (
        Time::fixture(),
        Time::from_unix(UnixSecond::new(253_402_300_800)),
    );
    let machine = super::Machine::unasked();
    let rules = crate::ChainRules::implicit(crate::signature_registry::SignaturePolicy::modern());
    // None of the certificates can be read.
    let ask = |time| {
        machine
            .prepare(peer(&long, &name, false, time), &rules)
            .map(drop)
            .unwrap_err()
    };
    let before = Time::utc(1969, 12, 31, 23, 59, 59);
    let never = Time::from_unix(UnixSecond::MAX);
    for outside in [&before, &late, &never] {
        let VerifierError::Unavailable(cause) = ask(outside) else {
            panic!("no fault of the certificate");
        };
        assert_eq!(
            cause,
            crate::PlatformError::Input(crate::PlatformInput::VerificationTime)
        );
    }
    let (first, last) = (
        Time::from_unix(UnixSecond::new(0)),
        Time::utc(9999, 12, 31, 23, 59, 59),
    );
    for within in [&first, &now, &last] {
        let VerifierError::Refused(refusal) = ask(within) else {
            panic!("a leaf that cannot be read");
        };
        assert_eq!(refusal.position(), Some(crate::ChainIndex(0)));
        let of = |chain| {
            let peer = peer(chain, &name, false, within);
            Server::of(&peer, CheckedTime::new(within).unwrap()).map(drop)
        };
        let refusal = of(&long).unwrap_err();
        let limit = crate::PathLimit::CertificateCount;
        assert_eq!(refusal.reason(), &Reason::Limit(limit));
        assert_eq!(of(&good), Ok(()));
    }
}

/// The reason is the same, whoever refuses. The classification can differ, and is each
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
    assert_ne!(here.classification(), there.classification());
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
    Time::from_unix(straumr_test_support::recent_validity().at())
}

/// The trust of a machine whose only installed root is one that nobody signs with here.
#[cfg(not(any(windows, target_os = "macos")))]
fn test_trust(roots: impl IntoIterator<Item = Vec<u8>>) -> SystemTrust {
    let file = straumr_test_base::pem::TEST_ROOT;
    let plan = crate::RootPlan::with_overrides(Some(file.as_ref()), Some(&[])).unwrap();
    SystemTrust::built_in(super::collect_extras(roots).unwrap(), &plan).unwrap()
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
            basic_constraints(crate::x509::DeclaredRole::Ca {
                path_len: path_len.map(crate::x509::CertificateCount),
            }),
            usage,
        ];
        extensions.extend(limit);
        let root = root_with(&ca_name, &ca, &extensions);
        let middle = Certificate::fixture(
            &CertSigner::Ecdsa(&ca),
            &Name::common_name(&ca_name),
            Ok(crate::issue::Profile::from_extensions(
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
            Ok(crate::issue::Profile::from_extensions(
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
    chain: &'a crate::CertChain,
    name: &'a crate::ReferenceName,
    exempt: bool,
    time: &'a Time,
) -> crate::system::ServerInput<'a> {
    crate::system::ServerInput {
        chain,
        name: if exempt {
            crate::ExpectedName::Exempt(name)
        } else {
            crate::ExpectedName::Required(name)
        },
        time,
        judgement: crate::pki::Judgement::begin(),
    }
}

/// The same as a system is asked about it.
fn server<'a>(peer: &crate::system::ServerInput<'a>) -> Server<'a> {
    Server::of(peer, CheckedTime::new(peer.time).unwrap()).unwrap()
}

fn machine_path(
    sent: &crate::CertChain,
    chains: Vec<Vec<Vec<u8>>>,
) -> Result<PlatformPath<'static>, VerifierError> {
    let peer = crate::pki::Presentation::peer(sent).map_err(CertificateError::from)?;
    Ok(PlatformPath::Machine(crate::pki::bounded::Paths::check(
        chains, &peer,
    )?))
}

fn judge(
    server: &Server<'_>,
    path: &PlatformPath<'_>,
    rules: &crate::pki::ChainRules,
) -> Result<(), VerifierError> {
    let leaf = crate::pki::platform_leaf(
        server.chain().leaf(),
        crate::ExpectedName::Exempt(server.name()),
        crate::pki::LeafSource::Extra,
        rules.signatures(),
    )?;
    super::judge(server, path, leaf, rules)
}

#[cfg(any(windows, target_os = "macos"))]
fn modern_rules(issuers: &IssuerPolicy) -> crate::pki::ChainRules {
    crate::pki::ChainRules::new(
        crate::signature_registry::SignaturePolicy::modern(),
        Some(issuers.clone()),
    )
    .unwrap()
}

/// Asks the platform below the roots given.
#[cfg(any(windows, target_os = "macos"))]
fn platform(
    peer: &crate::system::ServerInput<'_>,
    extras: &[&Certificate],
    issuers: &IssuerPolicy,
) -> Result<(), VerifierError> {
    let extras = extras
        .iter()
        .map(|c| Extra::parse(c.to_der().to_vec()).unwrap())
        .collect();
    #[cfg(windows)]
    let machine = Machine::new(
        super::windows::binding::Verifier,
        super::Extras::new(extras),
    );
    #[cfg(target_os = "macos")]
    let machine = Machine::new(super::macos::binding::Verifier, super::Extras::new(extras));
    let server = Server::of(peer, CheckedTime::new(peer.time)?)?;
    let leaf = crate::pki::platform_leaf(
        peer.chain.leaf(),
        peer.name,
        machine.leaf_source(peer.chain.leaf()),
        &crate::signature_registry::SignaturePolicy::modern(),
    )?;
    let path = machine.accepted_path(&server)?;
    super::judge(&server, &path, leaf, &modern_rules(issuers))
}

/// What the machine says about a chain below a private root, as in a handshake: through
/// its verifier on Windows and macOS, and the built-in one elsewhere.
fn ask(chain: &[Vec<u8>], name: &str, extras: &[&Certificate]) -> Result<(), Option<Class>> {
    ask_exempting(chain, name, false, extras)
}

fn ask_exempting(
    chain: &[Vec<u8>],
    name: &str,
    exempt: bool,
    extras: &[&Certificate],
) -> Result<(), Option<Class>> {
    ask_under(chain, name, exempt, extras, &IssuerPolicy::accept_p256())
        .map_err(|refusal| refusal.map(|refusal| refusal.classification()))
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
    let name = crate::ReferenceName::parse(name).map_err(|_| None)?;
    #[cfg(any(windows, target_os = "macos"))]
    {
        let sent = crate::CertChain::new(chain.to_vec()).ok_or(None)?;
        let now = wall();
        let peer = peer(&sent, &name, exempt, &now);
        platform(&peer, extras, issuers).map_err(|e| match e {
            VerifierError::Refused(refusal) => Some(refusal),
            VerifierError::Unavailable(cause) => panic!("{cause:?}"),
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let ders = extras.iter().map(|c| c.to_der().to_vec());
        let trust = test_trust(ders);
        let crate::system::SystemVerifier::Installed { roots, .. } = trust.verifier() else {
            panic!("expected installed roots")
        };
        let policy = crate::CertificatePolicy::new(roots)
            .with_issuer_policy(issuers.clone())
            .unwrap();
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
        Err(Some(Class::Untrusted))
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
    assert_eq!(refused, Err(Some(Class::Validity)));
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
            Ok(crate::issue::Profile::from_extensions(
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
        let host = crate::ReferenceName::parse(name).unwrap();
        let ours = crate::pki::platform_leaf(
            leaf.to_der(),
            crate::ExpectedName::Required(&host),
            crate::pki::LeafSource::Peer,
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
        assert_eq!(ask(&good, name, &[]), Err(Some(Class::Untrusted)), "{name}");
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
    let (cert, _) =
        Certificate::loopback_server(&now, &[crate::ReferenceName::parse("localhost").unwrap()])
            .unwrap();
    let pinned = [cert.to_der().to_vec()];
    assert_eq!(ask(&pinned, "elsewhere", &[&cert]), Ok(()));
    assert_eq!(ask(&pinned, "elsewhere", &[]), Err(Some(Class::Untrusted)));
}

#[test]
fn system_self_signed_server() {
    let (cert, _) = Certificate::loopback_server(
        &current(),
        &[crate::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let chain = [cert.to_der().to_vec()];
    for name in ["localhost", "127.0.0.1"] {
        assert_eq!(ask(&chain, name, &[&cert]), Ok(()));
    }
    assert_eq!(ask(&chain, "localhost", &[]), Err(Some(Class::Untrusted)));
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

/// `revoked` or `good` for `cert` from `now` on, by the CA that issued it.
fn response(
    now: &Time,
    cert: &Certificate,
    ca: &Certificate,
    key: &EcdsaPrivateKey,
    good: bool,
) -> Vec<u8> {
    use crate::issue::fixtures::ResponseData;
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
    let name = || Some(Reason::NameConstraint(crate::NameForm::Dns));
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
                    require_explicit: Some(crate::x509::CertificateCount(0)),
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
    position: impl Into<Option<crate::ChainIndex>>,
) -> Result<(), VerifierError> {
    Err(VerifierError::Refused(Fault::at(reason, position).into()))
}

/// A revocation stapled on the leaf or on the intermediate refuses, on either
/// platform, and a good response does no harm.
#[cfg(any(windows, target_os = "macos"))]
#[test]
fn system_stapled_response() {
    let now = wall();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    for (leaf_good, middle_good) in [(true, true), (false, true), (true, false)] {
        // A platform may remember the answer for a serial number, so each case
        // has an issuer of its own.
        let pki = Pki::new();
        let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
        let sent = crate::CertChain::new(pki.chain(&leaf)).unwrap();
        let ocsp = [
            Some(response(&now, &leaf, &pki.middle, &pki.issuer, leaf_good)),
            Some(response(&now, &pki.middle, &pki.root, &pki.ca, middle_good)),
        ];
        let verdict = platform(
            &peer(&sent.with_responses(&ocsp), &name, false, &now),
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
    /// a chain good today is refused at a time past its notAfter, and at one
    /// that it cannot be given nothing is asked.
    #[test]
    fn system_verification_time() {
        let pki = Pki::new();
        let chain = pki.chain(&pki.leaf(&validity(), oid::ID_KP_SERVER_AUTH));
        let chain = crate::CertChain::new(chain).unwrap();
        let name = crate::ReferenceName::parse("server.example").unwrap();
        let at = |time: &Time| {
            platform(
                &peer(&chain, &name, false, time),
                &[&pki.root],
                &IssuerPolicy::accept_p256(),
            )
        };
        assert_eq!(at(&wall()), Ok(()));
        let later = Time::utc(2050, 1, 1, 0, 0, 0);
        // Windows picks which fault to name, as in `system_private_root`.
        assert!(at(&later).is_err());
        let never = Time::from_unix(UnixSecond::MAX);
        assert!(matches!(at(&never), Err(VerifierError::Unavailable(_))));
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
    use crate::roots::limits::ROOT_BUNDLE_BYTES;
    use crate::system::limits::EXTRA_ROOTS;
    let der = root("extra", &key(), true, Ku::KEY_CERT_SIGN)
        .to_der()
        .to_vec();
    assert_eq!(
        collect_extras([der.clone(), der.clone()])
            .unwrap()
            .roots
            .len(),
        1
    );
    let failure = |result: Result<super::Extras, ExtraRootError>| result.err().unwrap();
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
    let chain = crate::CertChain::new(vec![vec![1], vec![2], vec![3]]).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let time = wall();
    use crate::model::ResponseRoute::{Separately, WithEntry};
    for separate in [WithEntry, Separately] {
        let (_, events) = observed_as::<crate::telemetry::Event, _>(|| {
            let responses = [None, Some(vec![4])];
            let with_status = chain.with_responses(&responses);
            let peer = peer(&with_status, &name, false, &time);
            let server = server(&peer);
            assert_eq!(
                server
                    .import(crate::ChainIndex(1), separate, |_| Ok(None::<u8>))
                    .unwrap(),
                None
            );
            assert_eq!(
                server
                    .import(crate::ChainIndex(2), separate, |der| Ok(Some(der[0])))
                    .unwrap(),
                Some(3)
            );
        });
        assert!(
            matches!(events.as_slice(),[Event::PkiSystemDetail{detail:crate::model::PkiSystemDetail::IntermediateOmitted{index:crate::ChainIndex(1),response:Some(route)},..}] if *route==separate)
        );
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn skipped_total_survives_sampling() {
    let scratch = straumr_test_base::Scratch::new("system-sample");
    let file = scratch.path().join("roots.pem");
    let good = root("good", &key(), true, Ku::KEY_CERT_SIGN).to_pem();
    let bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&file, good + &bad.repeat(65)).unwrap();
    let plan = crate::RootPlan::with_overrides(Some(&file), Some(&[])).unwrap();
    let trust = SystemTrust::built_in(super::Extras::default(), &plan).unwrap();
    assert!(!trust.blocks());
    assert!(matches!(
        trust.verifier(),
        super::SystemVerifier::Installed { .. }
    ));
    let report = trust.installed_report().unwrap();
    assert_eq!((report.skipped().len(), report.skipped_count()), (64, 65));
}

/// Extra roots neither stand in for the installed ones nor are in their way.
#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn extra_roots_need_usable_installed_ones_beside_them() {
    use alloc::string::ToString;
    let scratch = straumr_test_base::Scratch::new("system-extras");
    let file = scratch.path().join("roots.pem");
    let extra = root("extra", &key(), true, Ku::KEY_CERT_SIGN);
    let plan = crate::RootPlan::with_overrides(Some(&file), Some(&[])).unwrap();
    let load = || {
        let extras = super::collect_extras([extra.to_der().to_vec()]).unwrap();
        SystemTrust::built_in(extras, &plan)
    };
    std::fs::write(&file, extra.to_pem()).unwrap();
    assert_eq!(load().unwrap().installed_report().unwrap().usable(), 1);

    std::fs::write(&file, "nothing").unwrap();
    let error = load().unwrap_err();
    let message = error.to_string();
    let error = super::SystemTrustError::from(error);
    assert_eq!(error.to_string(), message);
    // It is the message of the one error, so that one is no cause besides.
    let cause = core::error::Error::source(&error).unwrap();
    assert!(cause.is::<crate::SkipReason>());
    let error = std::io::Error::from(error);
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.get_ref().unwrap().is::<crate::RootsError>());
}

#[test]
fn a_digest_bucket_does_not_identify_a_root() {
    let mut other = stand_in(2, true);
    other.anchor.cert_sha256 = crate::CertSha256::of_der(&[1]);
    let extras = super::extra::Extras::new(vec![other]);
    assert!(extras.exact(&[1]).is_none());
}

#[test]
fn native_extra_refusal_keeps_the_original_index_and_cause() {
    use super::{ExtraRootFault, PlatformCall, PlatformError};
    let first = root("first", &key(), true, Ku::KEY_CERT_SIGN)
        .to_der()
        .to_vec();
    let second = root("second", &key(), true, Ku::KEY_CERT_SIGN)
        .to_der()
        .to_vec();
    let refusal = PlatformError::Call {
        call: PlatformCall::CertAddEncodedCertificateToStoreExtraRoot,
        code: Some(crate::PlatformCode::Windows(code::ASN1)),
    };
    let mut calls = 0;
    let result = super::extra::collect_with([first.clone(), first, second.clone()], |der| {
        calls += 1;
        if der == second { Err(refusal) } else { Ok(()) }
    });
    let error = result.err().unwrap();
    assert_eq!(calls, 2);
    assert_eq!(error.index(), crate::ExtraRootIndex(2));
    assert_eq!(error.fault(), &ExtraRootFault::Platform(refusal));
    assert_eq!(
        core::error::Error::source(&error).unwrap().downcast_ref(),
        Some(&refusal)
    );
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn platform_import_failure_identifies_the_native_operation() {
    use super::{PlatformCall, PlatformError};
    #[cfg(windows)]
    let failure = super::windows::binding::importer()(&[0x30, 0]).unwrap_err();
    #[cfg(target_os = "macos")]
    let failure = super::macos::binding::import(&[0x30, 0]).unwrap_err();
    #[cfg(windows)]
    assert!(matches!(
        failure,
        PlatformError::Call {
            call: PlatformCall::CertAddEncodedCertificateToStoreExtraRoot,
            code: Some(crate::PlatformCode::Windows(_)),
        }
    ));
    #[cfg(target_os = "macos")]
    assert_eq!(
        failure,
        PlatformError::Call {
            call: PlatformCall::SecCertificateCreateWithDataExtraRoot,
            code: None,
        }
    );
}
