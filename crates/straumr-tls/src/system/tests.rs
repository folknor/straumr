use super::{
    Extra, SystemTrust,
    decide::{self, Allowed, Answer, Report, code, trust, verdict},
};
use crate::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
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

fn key() -> BoxedEcdsaPrivateKey {
    BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap()
}
fn years(from: u64, to: u64) -> Validity {
    Validity::new(Time::utc(from, 1, 1, 0, 0, 0), Time::utc(to, 1, 1, 0, 0, 0))
}
/// Valid now, and for no longer than macOS lets a server certificate be: 825
/// days below a root the caller supplied.
fn current() -> Validity {
    const DAY: u64 = 86_400;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Validity::new(Time::from_unix(now - DAY), Time::from_unix(now + 90 * DAY))
}
/// A root that calls itself `name`.
fn root(name: &str, key: &BoxedEcdsaPrivateKey, ca: bool, usage: Ku) -> Certificate {
    Certificate::self_signed_with_extensions(
        &CertSigner::Ecdsa(key),
        &Name::common_name(name),
        &years(2024, 2044),
        1,
        &[basic_constraints(ca, None), key_usage(usage)],
    )
    .unwrap()
}

#[test]
fn platform_backend_reports_blocking_without_skipped_files() {
    struct Platform;
    impl crate::tls::config::PathVerifier for Platform {
        fn accepted_path(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<Vec<Vec<Vec<u8>>>, VerifierError> {
            Err(Alert::UnknownCa.into())
        }
    }
    let trust = SystemTrust(super::Backend::Platform(alloc::sync::Arc::new(Platform)));
    assert!(trust.blocks());
    assert!(trust.skipped().is_empty());
}

#[test]
fn system_extra_roots_are_checked() {
    let k = key();
    let parse = |c: &Certificate| Extra::parse(c.to_der().to_vec());
    assert!(
        parse(&root("ca", &k, true, Ku::KEY_CERT_SIGN))
            .unwrap()
            .issues
    );
    assert!(
        !parse(&root("ca", &k, true, Ku::DIGITAL_SIGNATURE))
            .unwrap()
            .issues
    );
    assert!(
        !parse(&root("leaf", &k, false, Ku::DIGITAL_SIGNATURE))
            .unwrap()
            .issues
    );
    let issued = Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(&k),
        &Name::common_name("ca"),
        &Name::common_name("sub"),
        &CertSigner::Ecdsa(&key()).public_key(),
        &years(2024, 2044),
        2,
        &[basic_constraints(true, None)],
    )
    .unwrap();
    assert!(parse(&issued).is_err());
    for bad in [issued.to_der().to_vec(), vec![0x30, 0], vec![]] {
        let e = SystemTrust::with_extra_roots([bad]).unwrap_err(); // machine trust
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }
}

/// What the store refuses as an anchor no platform is given either, for the same
/// reason, whether it could issue or stand for itself alone.
#[test]
fn system_extra_roots_are_what_a_store_takes() {
    use crate::{mldsa, tls::StoreError, x509::KeyUsageBit};
    let ec = key();
    let ml = mldsa::PrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[4; 32]);
    let (ec, ml) = (CertSigner::Ecdsa(&ec), CertSigner::MlDsa(&ml));
    let critical = |arcs: &[u64], value: &[u8]| Extension {
        oid: arcs.to_vec(),
        critical: true,
        value: value.to_vec(),
    };
    // One policy, 1.2.3. A certificate that a peer sends may have it.
    let policies = critical(oid::CERTIFICATE_POLICIES, &[48, 6, 48, 4, 6, 2, 42, 3]);
    let unknown = critical(&[1, 2, 3, 4], &[5, 0]);
    let good = root("good", &key(), true, Ku::KEY_CERT_SIGN);
    for ca in [true, false] {
        let usage = if ca {
            Ku::KEY_CERT_SIGN
        } else {
            Ku::DIGITAL_SIGNATURE
        };
        let make = |signer: &CertSigner<'_>, usage, more: Option<Extension>| {
            let mut extensions = vec![basic_constraints(ca, None), key_usage(usage)];
            extensions.extend(more);
            let name = Name::common_name("extra");
            let valid = years(2024, 2044);
            Certificate::self_signed_with_extensions(signer, &name, &valid, 1, &extensions)
                .unwrap()
                .to_der()
                .to_vec()
        };
        for fine in [make(&ec, usage, None), make(&ml, usage, None)] {
            assert_eq!(Extra::parse(fine).unwrap().issues, ca);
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
                    assert_eq!(found.arcs(), oid);
                }
                (StoreError::ForbiddenKeyUsage(KeyUsageBit::KeyAgreement), None) => {}
                other => panic!("{other:?}"),
            }
            let refused = super::ExtraRootFault::Refused(refusal);
            assert_eq!(Extra::parse(der.clone()).err(), Some(refused.clone()));
            let roots = [good.to_der().to_vec(), der.clone()];
            let error = SystemTrust::with_extra_roots(roots).unwrap_err(); // machine trust
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            let error = error.downcast::<super::ExtraRootError>().unwrap();
            assert_eq!((error.index(), error.fault()), (1, &refused));
        }
    }
}

fn says(code: u32) -> Answer {
    Answer { code, place: None }
}

fn unavailable() -> VerifierError {
    VerifierError::unavailable("broken")
}

fn report(policy: u32, status: u32, length: usize, last: &[u8]) -> Report {
    Report {
        policy: says(policy),
        status,
        chains: 1,
        length,
        last: last.to_vec(),
    }
}

#[test]
fn system_verdict_forgives_only_a_supplied_root() {
    let extras = [
        Extra {
            der: vec![1],
            validity: years(2024, 2044),
            issues: true,
        },
        Extra {
            der: vec![2],
            validity: years(2024, 2044),
            issues: false,
        },
    ];
    // Without an exemption, which `system_verdict_forgives_the_name_only_if_exempt`
    // covers.
    let verdict = |report: &Report, extras: &[Extra], again: &dyn Fn(Allowed) -> _| {
        verdict(report, extras, false, again)
    };
    let never = &|_: Allowed| -> Result<Answer, VerifierError> { panic!("asked again") };
    let unknown = trust::UNTRUSTED_ROOT;
    let ur = code::UNTRUSTED_ROOT;

    // Windows is content.
    assert_eq!(verdict(&report(0, 0, 3, &[9]), &extras, never), Ok(Ok(())));
    // A supplied root, with or without revocation data, and exact pins.
    for (status, length, last) in [
        (unknown, 3, 1),
        (unknown, 1, 1),
        (unknown | trust::REVOCATION_UNKNOWN, 2, 1),
        (
            unknown | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE,
            2,
            1,
        ),
        (unknown, 1, 2),
    ] {
        let r = report(ur, status, length, &[last]);
        assert_eq!(
            verdict(&r, &extras, &|allowed| {
                assert!(allowed.root && !allowed.name);
                Ok(says(0))
            }),
            Ok(Ok(()))
        );
        // The second answer is final, and so is a failure to give one.
        // It is the one reported, with its place in the path.
        let second = Answer::new(code::NAME_MISMATCH, 0, 0);
        assert_eq!(verdict(&r, &extras, &|_| Ok(second)), Ok(Err(second)));
        let failed = unavailable();
        assert_eq!(
            verdict(&r, &extras, &|_| Err(failed.clone())),
            Err(failed.clone())
        );
        assert_eq!(verdict(&r, &[], never), Ok(Err(says(ur))));
    }
    // Another root, or one that may not issue.
    for (length, last) in [(3, 9), (2, 2)] {
        assert_eq!(
            verdict(&report(ur, unknown, length, &[last]), &extras, never),
            Ok(Err(says(ur)))
        );
    }
    // Any other fault of the path, whatever its bit.
    for bit in (0..32).map(|b| 1u32 << b) {
        if [
            trust::UNTRUSTED_ROOT,
            trust::REVOCATION_UNKNOWN,
            trust::REVOCATION_OFFLINE,
        ]
        .contains(&bit)
        {
            continue;
        }
        let r = report(ur, unknown | bit, 2, &[1]);
        assert_eq!(verdict(&r, &extras, never), Ok(Err(says(ur))));
    }
    // A status that does not match the policy, and a policy error of its own.
    for status in [0, 0x40] {
        assert_eq!(
            verdict(&report(ur, status, 2, &[1]), &extras, never),
            Ok(Err(says(ur)))
        );
    }
    assert_eq!(
        verdict(&report(code::REVOKED, unknown, 2, &[1]), &extras, never),
        Ok(Err(says(code::REVOKED)))
    );
    let mut lists = report(ur, unknown, 2, &[1]);
    lists.chains = 2;
    assert_eq!(verdict(&lists, &extras, never), Ok(Err(says(ur))));
}

/// The name is forgiven only when exempt, only by asking again, and only once.
/// It combines with a supplied root in whichever order Windows names the two.
#[test]
fn system_verdict_forgives_the_name_only_if_exempt() {
    use core::cell::Cell;
    let extras = [Extra {
        der: vec![1],
        validity: years(2024, 2044),
        issues: true,
    }];
    let (name, root) = (code::NAME_MISMATCH, code::UNTRUSTED_ROOT);
    // What Windows answers: the first fault in this order not yet allowed.
    let ask = |faults: &[u32], status, last, exempt| {
        let questions = Cell::new(0);
        let answer = |allowed: Allowed| {
            faults
                .iter()
                .copied()
                .find(|fault| {
                    !(*fault == name && allowed.name) && !(*fault == root && allowed.root)
                })
                .unwrap_or(0)
        };
        let first = report(answer(Allowed::default()), status, 2, &[last]);
        let result = verdict(&first, &extras, exempt, |allowed| {
            questions.set(questions.get() + 1);
            Ok(says(answer(allowed)))
        });
        (result.unwrap().map_err(|a| a.code), questions.get())
    };
    let unknown = trust::UNTRUSTED_ROOT;
    assert_eq!(ask(&[], 0, 9, true), (Ok(()), 0));
    assert_eq!(ask(&[name], 0, 9, true), (Ok(()), 1));
    assert_eq!(ask(&[name], 0, 9, false), (Err(name), 0));
    for faults in [[name, root], [root, name]] {
        assert_eq!(ask(&faults, unknown, 1, true), (Ok(()), 2));
        assert_eq!(ask(&faults, unknown, 1, false).0, Err(name));
        // A root nobody supplied, and a supplied one below another fault.
        for (status, last) in [(unknown, 9), (unknown | 1, 1)] {
            assert_eq!(ask(&faults, status, last, true).0, Err(root));
        }
    }
    // Everything else counts, whether Windows names it before or after.
    for other in [
        code::EXPIRED,
        code::REVOKED,
        code::CHAINING,
        code::WRONG_USAGE,
        code::EXPLICIT_DISTRUST,
        code::INVALID_NAME,
        code::BAD_SIGNATURE,
        code::BASIC_CONSTRAINTS,
        0x8000_4005,
    ] {
        for faults in [[name, other], [other, name]] {
            assert_eq!(ask(&faults, 0, 9, true).0, Err(other));
        }
    }
    // An answer that ignores what was allowed, and none at all.
    let mismatch = report(name, 0, 2, &[9]);
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Ok(says(name))),
        Ok(Err(says(name)))
    );
    let failed = unavailable();
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Err(failed.clone())),
        Err(failed.clone())
    );
    assert_eq!(Allowed::default().checks(), 0);
}

#[test]
fn system_codes_names_and_sizes() {
    // Where a code leaves open what is wrong, it is itself what there is to say.
    let other = |code: u32| Reason::Verifier {
        code: Some(code.into()),
    };
    for (code, reason, alert) in [
        (code::EXPIRED, Reason::Expired, 45),
        (code::VALIDITY_NESTING, other(code::VALIDITY_NESTING), 45),
        (code::REVOKED, Reason::Revoked, 44),
        (code::REVOKED_BY_ISSUER, Reason::Revoked, 44),
        (code::CHAINING, Reason::UnknownIssuer, 48),
        (code::UNTRUSTED_ROOT, Reason::UnknownIssuer, 48),
        (code::WRONG_USAGE, Reason::Purpose, 43),
        (code::WRONG_PURPOSE, Reason::Purpose, 43),
        (code::NAME_MISMATCH, Reason::NameMismatch, 42),
        (code::EXPLICIT_DISTRUST, Reason::Distrusted, 42),
        (code::BAD_SIGNATURE, Reason::InvalidSignature, 42),
        (code::INVALID_NAME, other(code::INVALID_NAME), 42),
        (code::BASIC_CONSTRAINTS, other(code::BASIC_CONSTRAINTS), 42),
        (0x8000_4005, other(0x8000_4005), 46),
    ] {
        let refusal = decide::refusal(code);
        assert_eq!(refusal.reason(), &reason, "{code:#x}");
        assert_eq!(refusal.alert().as_u8(), alert, "{code:#x}");
        assert_eq!(refusal.position(), None);
    }
    // -1 is the path or the chain as a whole.
    for (chain, element, place) in [
        (0, 2, Some((0, 2))),
        (0, -1, None),
        (-1, -1, None),
        (-1, 0, None),
    ] {
        assert_eq!(Answer::new(1, chain, element).place, place);
    }
    assert!(decide::malformed(0x8009_310B) && decide::malformed(0x8009_3202));
    // Out of memory, twice, and access denied.
    for code in [0x8009_3106, 14, 5] {
        assert!(!decide::malformed(code));
    }
    assert_eq!(decide::wide("a.b").unwrap(), [97, 46, 98, 0]);
    assert_eq!(decide::wide("::1").unwrap().len(), 4);
    for name in ["", "a.b.", "a\0b"] {
        // Our own name and our own fault.
        assert!(matches!(
            decide::wide(name),
            Err(VerifierError::Unavailable(_))
        ));
    }
    assert!(decide::check_size(&vec![vec![0]; 64]).is_ok());
    for chain in [
        vec![],
        vec![vec![0]; 65],
        vec![vec![0; 128 * 1024 + 1]],
        vec![vec![0; 120 * 1024]; 5],
    ] {
        assert!(decide::check_size(&chain).is_err());
    }
}

/// The time Windows is asked at, as a `FILETIME`.
#[test]
fn system_filetime() {
    // 116444736000000000 ticks from 1601 to 1970.
    let epoch = Time::from_unix(0);
    assert_eq!(
        decide::filetime(Some(&epoch)),
        Ok((0xD53E_8000, 0x019D_B1DE))
    );
    // 2026-01-01T00:00:00Z, 134116992000000000 ticks.
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(decide::filetime(Some(&now)), Ok((0x9281_0000, 0x01DC_7AB1)));
    let cause = |time: Option<&Time>| {
        let Err(VerifierError::Unavailable(cause)) = decide::filetime(time) else {
            panic!("no time to check at is no fault of the certificate");
        };
        cause
    };
    assert_eq!(
        std::error::Error::source(&cause(None)).unwrap().to_string(),
        Error::NoVerificationTime.to_string()
    );
    let before = cause(Some(&Time::utc(1969, 1, 1, 0, 0, 0)));
    let before = std::error::Error::source(&before)
        .and_then(|cause| cause.downcast_ref::<crate::PlatformError>())
        .unwrap();
    assert_eq!(before.operation(), super::PlatformOperation::FileTime);
}

/// The reason is the same, whoever refuses. The alert can differ, and is each
/// verifier's own.
#[test]
fn system_rejections_read_the_same_everywhere() {
    for (code, built_in) in [
        (code::CHAINING, Reason::UnknownIssuer),
        (code::EXPIRED, Reason::Expired),
        (code::REVOKED, Reason::Revoked),
        (code::NAME_MISMATCH, Reason::NameMismatch),
    ] {
        assert_eq!(decide::refusal(code), CertificateError::new(built_in));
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
    let error = crate::PlatformError::failed(super::PlatformOperation::CertOpenStore, Some(5));
    let VerifierError::Unavailable(cause) = &error else {
        panic!("{error:?}");
    };
    let cause = std::error::Error::source(cause).unwrap();
    let cause = cause.downcast_ref::<crate::PlatformError>().unwrap();
    assert_eq!(
        (cause.operation(), cause.code()),
        (super::PlatformOperation::CertOpenStore, Some(5))
    );
    // Nothing foreign in it, so `Debug` may show it.
    assert!(std::format!("{error:?}").contains("CertOpenStore"));
}

/// Names for a CA and its intermediate. Windows may remember what it has seen,
/// so no two tests share one.
fn names() -> (alloc::string::String, alloc::string::String) {
    use crate::rng::RngCore;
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    Time::from_unix(now.as_secs() - 60)
}

include!("../../tests/support/trust.rs");

/// Setting the system trust replaces earlier roots, on every platform.
#[test]
fn system_trust_replaces_roots() {
    let mut roots = crate::tls::RootCertStore::new();
    let other = Pki::new();
    roots.add_der(other.root.to_der().to_vec()).unwrap();
    let chain = other.chain(&other.leaf(&current(), oid::ID_KP_SERVER_AUTH));
    crate::tls::CertificatePolicy::new(roots.clone())
        .verify_server_path(&chain, &wall())
        .unwrap();
    let config = crate::tls::ClientConfig::builder(crate::tls::ClientPolicy::public())
        .server_name("server.example")
        .roots(roots)
        .system_trust(&test_trust([]))
        .build()
        .unwrap();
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
    ca: BoxedEcdsaPrivateKey,
    issuer: BoxedEcdsaPrivateKey,
}

impl Pki {
    fn new() -> Self {
        let (ca, issuer) = (key(), key());
        let (ca_name, issuer_name) = names();
        let root = root(&ca_name, &ca, true, Ku::KEY_CERT_SIGN | Ku::CRL_SIGN);
        let middle = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&ca),
            &Name::common_name(&ca_name),
            &Name::common_name(&issuer_name),
            &CertSigner::Ecdsa(&issuer).public_key(),
            &years(2024, 2044),
            2,
            &[
                basic_constraints(true, None),
                key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN),
            ],
        )
        .unwrap();
        Self {
            root,
            middle,
            ca,
            issuer,
        }
    }
    fn leaf(&self, valid: &Validity, purpose: &[u64]) -> Certificate {
        self.numbered_leaf(3, valid, purpose)
    }
    fn numbered_leaf(&self, serial: u64, valid: &Validity, purpose: &[u64]) -> Certificate {
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&self.issuer),
            &self.middle.subject().unwrap(),
            &Name::common_name("leaf"),
            &CertSigner::Ecdsa(&key()).public_key(),
            valid,
            serial,
            &[
                basic_constraints(false, None),
                key_usage(Ku::DIGITAL_SIGNATURE),
                extended_key_usage(&[purpose]),
                subject_alt_name(&[San::Dns("server.example".into()), San::IpV4([127, 0, 0, 1])]),
            ],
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
    ocsp: &'a [Option<Vec<u8>>],
    time: Option<&'a Time>,
) -> crate::tls::PeerCertificates<'a> {
    crate::tls::PeerCertificates {
        chain,
        server_name: Some(name),
        verification: crate::tls::CertificateVerification::Unchecked,
        name_exempt: exempt,
        peer_is_server: true,
        stapled: crate::tls::conn::peer::Stapled { ocsp, crl: None },
        verification_time: time,
    }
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
        .collect::<Vec<_>>();
    #[cfg(windows)]
    let path = super::windows::check(peer, &extras)?;
    #[cfg(target_os = "macos")]
    let path = {
        use crate::tls::config::PathVerifier;
        super::macos::Verifier(extras).accepted_path(peer)?
    };
    super::judge(
        peer,
        &path,
        issuers,
        &crate::signature_registry::SignaturePolicy::modern(),
    )
}

/// What the machine says about a chain below a private root, through the same
/// `check` a handshake uses on Windows and the built-in verifier elsewhere.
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
    let name = crate::tls::ReferenceName::parse(name).ok_or(None)?;
    #[cfg(any(windows, target_os = "macos"))]
    {
        let sent = crate::tls::CertChain::new(chain.to_vec()).ok_or(None)?;
        let now = wall();
        let peer = peer(&sent, &name, exempt, &[], Some(&now));
        platform(&peer, extras, issuers).map_err(|e| match e {
            VerifierError::Refused(refusal) => Some(refusal),
            VerifierError::Unavailable(cause) => panic!("{cause:?}"),
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let ders = extras.iter().map(|c| c.to_der().to_vec());
        let trust = test_trust(ders);
        let config = crate::tls::ClientConfig::builder(crate::tls::ClientPolicy::public())
            .issuers(issuers.clone())
            .system_trust(&trust)
            .build()
            .unwrap();
        let policy = config.server_policy().unwrap();
        if exempt {
            policy.verify_server_path(chain, &wall())
        } else {
            policy.verify_server_chain(chain, &name, &wall())
        }
        .map_err(|e| e.certificate().cloned())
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
    let old = pki.chain(&pki.leaf(&years(2020, 2021), server));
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
    let name = pki.root.subject().unwrap();
    let imposter = Certificate::self_signed_with_extensions(
        &CertSigner::Ecdsa(&key()),
        &name,
        &now,
        1,
        &[basic_constraints(true, None), key_usage(Ku::KEY_CERT_SIGN)],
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
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&pki.issuer),
            &pki.middle.subject().unwrap(),
            &Name::common_name("leaf"),
            &CertSigner::Ecdsa(&key()).public_key(),
            &current(),
            4,
            &[
                basic_constraints(false, None),
                key_usage(Ku::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[San::Dns(san.into())]),
            ],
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
        let ours = crate::tls::pki::platform_leaf(leaf.to_der(), &host, check, false);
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
            ("expired", pki.chain(&pki.leaf(&years(2020, 2021), server))),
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
    let (cert, _) = Certificate::loopback_server(&now, &["localhost"]).unwrap();
    let pinned = [cert.to_der().to_vec()];
    assert_eq!(ask(&pinned, "elsewhere", &[&cert]), Ok(()));
    assert_eq!(ask(&pinned, "elsewhere", &[]), Err(Some(Alert::UnknownCa)));
}

#[test]
fn system_self_signed_server() {
    let (cert, _) = Certificate::loopback_server(&current(), &["localhost"]).unwrap();
    let chain = [cert.to_der().to_vec()];
    for name in ["localhost", "127.0.0.1"] {
        assert_eq!(ask(&chain, name, &[&cert]), Ok(()));
    }
    assert_eq!(ask(&chain, "localhost", &[]), Err(Some(Alert::UnknownCa)));
    assert!(ask(&chain, "elsewhere", &[&cert]).is_err());
}

/// A self-signed server whose certificate says CA, as those of `openssl req -x509` do.
fn own_ca(key: &BoxedEcdsaPrivateKey) -> Certificate {
    Certificate::self_signed_with_extensions(
        &CertSigner::Ecdsa(key),
        &Name::common_name(&names().0),
        &current(),
        1,
        &[
            basic_constraints(true, None),
            key_usage(Ku::DIGITAL_SIGNATURE | Ku::KEY_CERT_SIGN),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            subject_alt_name(&[San::Dns("localhost".into())]),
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
    };
    struct Accepts {
        leaf: Vec<u8>,
        supplied: bool,
    }
    impl crate::tls::config::PathVerifier for Accepts {
        fn accepted_path(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<Vec<Vec<Vec<u8>>>, VerifierError> {
            Ok(vec![vec![self.leaf.clone()]])
        }
        fn supplied(&self, cert: &[u8]) -> bool {
            self.supplied && cert == self.leaf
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
        let verifier = Accepts {
            leaf: leaf.clone(),
            supplied,
        };
        let trust = SystemTrust(super::Backend::Platform(alloc::sync::Arc::new(verifier)));
        let client = ClientConfig::builder(ClientPolicy::public())
            .system_trust(&trust)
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
    key: &BoxedEcdsaPrivateKey,
    good: bool,
) -> Vec<u8> {
    use crate::x509::OcspResponseBuilder;
    let (now, until) = (now.clone(), Some(Time::utc(2044, 1, 1, 0, 0, 0)));
    let builder = if good {
        OcspResponseBuilder::good(cert, ca, now, until)
    } else {
        OcspResponseBuilder::revoked(cert, ca, now.clone(), until, now, None)
    };
    let signed = builder.unwrap().sign(&CertSigner::Ecdsa(key)).unwrap();
    signed.to_der().to_vec()
}

/// The veto on a platform's accept: a revocation counts on every certificate
/// of the path that has an issuer there, wherever and however often the server
/// sent that certificate, and nothing else does.
#[test]
fn system_staples_veto_a_revoked_path() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle), der(&pki.root)];
    let now = wall();
    let of_leaf = |good| Some(response(&now, &leaf, &pki.middle, &pki.issuer, good));
    let of_middle = |good| Some(response(&now, &pki.middle, &pki.root, &pki.ca, good));
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let revoked = |sent: &[Vec<u8>], ocsp: &[Option<Vec<u8>>], path: &[Vec<u8>]| {
        let sent = crate::tls::CertChain::new(sent.to_vec()).unwrap();
        let refusal = super::staples::revocation(
            &peer(&sent, &name, false, ocsp, Some(&now)),
            path,
            &now,
            &crate::signature_registry::SignaturePolicy::modern(),
        )?;
        assert_eq!(refusal.reason(), &Reason::Revoked);
        Some((
            refusal.position().unwrap(),
            refusal.ocsp_position().unwrap(),
        ))
    };
    let sent = &path[..2];
    assert_eq!(revoked(sent, &[], &path), None);
    assert_eq!(
        revoked(sent, &[of_leaf(true), of_middle(true)], &path),
        None
    );
    assert_eq!(
        revoked(sent, &[of_leaf(false), of_middle(true)], &path),
        Some((0, 0))
    );
    assert_eq!(
        revoked(sent, &[of_leaf(true), of_middle(false)], &path),
        Some((1, 1))
    );
    // Where a certificate of the path was sent first, if it was.
    let shuffled = [
        der(&leaf),
        vec![0x30, 0],
        der(&pki.middle),
        der(&pki.middle),
    ];
    let sent_at = |cert: &Certificate| super::staples::position(&shuffled, cert.to_der());
    assert_eq!((sent_at(&pki.middle), sent_at(&pki.root)), (Some(2), None));
    // Sent twice, or behind something else.
    let twice = [der(&leaf), der(&pki.middle), der(&pki.middle)];
    assert_eq!(
        revoked(&twice, &[None, None, of_middle(false)], &path),
        Some((1, 2))
    );
    assert_eq!(
        revoked(&twice, &[None, of_middle(true), of_middle(false)], &path),
        Some((1, 2))
    );
    // On another certificate, off the path or without an issuer on it.
    assert_eq!(revoked(sent, &[of_middle(false), None], &path), None);
    assert_eq!(revoked(sent, &[None, of_middle(false)], &path[..2]), None);
    assert_eq!(
        revoked(
            sent,
            &[None, of_middle(false)],
            &[der(&leaf), der(&pki.root)]
        ),
        None
    );
    // Without a nextUpdate it counts for a day, since a hold can be lifted.
    let endless = |from: Time| {
        crate::x509::OcspResponseBuilder::revoked(
            &leaf,
            &pki.middle,
            from.clone(),
            None,
            from,
            None,
        )
        .unwrap()
        .sign(&CertSigner::Ecdsa(&pki.issuer))
        .unwrap()
        .to_der()
        .to_vec()
    };
    let long_ago = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(
        revoked(sent, &[Some(endless(now.clone()))], &path),
        Some((0, 0))
    );
    assert_eq!(revoked(sent, &[Some(endless(long_ago))], &path), None);
    // By somebody else, or unreadable.
    let forged = Some(response(&now, &pki.middle, &pki.root, &pki.issuer, false));
    assert_eq!(revoked(sent, &[None, forged], &path), None);
    assert_eq!(
        revoked(sent, &[Some(vec![0x30, 0]), Some(vec![0])], &path),
        None
    );
}

/// The issuers of the path a platform chose are judged after its verdict, in each
/// of its chains below the anchor of that one.
#[test]
fn system_judges_the_issuers_of_the_path() {
    let sha = |cert: &[u8]| crate::hash::sha256(cert);
    let (weak, strong) = (key(), crate::test_util::p384_key(b"system issuer"));
    let der = |c: Certificate| c.to_der().to_vec();
    let usage = Ku::KEY_CERT_SIGN | Ku::CRL_SIGN;
    let weak_root = der(root("weak", &weak, true, usage));
    let strong_root = der(root("strong", &strong, true, usage));
    // Only its key matters here.
    let leaf = der(root("leaf", &weak, false, Ku::DIGITAL_SIGNATURE));
    let sent = crate::tls::CertChain::new(vec![leaf.clone(), weak_root.clone()]).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    let judge = |path: &[&[&Vec<u8>]], issuers: &IssuerPolicy| {
        let path: Vec<Vec<Vec<u8>>> = path
            .iter()
            .map(|chain| chain.iter().copied().cloned().collect())
            .collect();
        super::judge(
            &peer(&sent, &name, false, &[], Some(&now)),
            &path,
            issuers,
            &crate::signature_registry::SignaturePolicy::modern(),
        )
    };
    let refused = |position: Option<usize>| {
        let refusal = CertificateError::new(Reason::P256Issuer);
        Err(VerifierError::Refused(match position {
            Some(position) => refusal.at(position),
            None => refusal,
        }))
    };
    let strict = IssuerPolicy::refuse_p256();
    let private = |anchor: &[u8]| IssuerPolicy::only_private_p256([crate::CertSha256(sha(anchor))]);
    let unsent = der(root("unsent", &weak, true, usage));

    // The server's own certificate, trusted as itself or not, is no issuer.
    assert_eq!(judge(&[&[&leaf]], &strict), Ok(()));
    assert_eq!(judge(&[&[&leaf, &strong_root]], &strict), Ok(()));
    let denied = super::judge(
        &peer(&sent, &name, false, &[], Some(&now)),
        &[vec![leaf.clone(), strong_root.clone()]],
        &strict,
        &crate::signature_registry::SignaturePolicy::empty(),
    );
    assert!(denied.is_err());
    for path in [
        &[&leaf, &weak_root][..],
        &[&leaf, &weak_root, &strong_root],
        &[&leaf, &strong_root, &weak_root],
    ] {
        assert_eq!(judge(&[path], &IssuerPolicy::accept_p256()), Ok(()));
        assert_eq!(judge(&[path], &strict), refused(Some(1)));
        assert_eq!(judge(&[path], &private(&unsent)), refused(Some(1)));
        // The last one is the anchor, and only that can be named.
        let anchor = path.last().unwrap();
        assert_eq!(judge(&[path], &private(anchor)), Ok(()));
        assert_eq!(
            judge(&[path], &private(path[1])).is_ok(),
            path[1] == *anchor
        );
    }
    assert_eq!(judge(&[&[&leaf, &unsent]], &strict), refused(None));

    // A chain that vouches for the anchor of the first has no certificate of the
    // server, and an anchor of its own.
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &strong_root], &[&unsent, &strong_root]];
    assert_eq!(judge(&two, &strict), refused(None));
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &weak_root], &[&unsent]];
    assert_eq!(judge(&two, &private(&weak_root)), refused(None));
    assert_eq!(judge(&two, &private(&unsent)), refused(Some(1)));
    let both = IssuerPolicy::only_private_p256([
        crate::CertSha256(sha(&weak_root)),
        crate::CertSha256(sha(&unsent)),
    ]);
    assert_eq!(judge(&two, &both), Ok(()));
    // Not even if it goes on with that anchor: the exemption was for the first.
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &unsent], &[&unsent, &strong_root]];
    assert_eq!(judge(&two, &private(&unsent)), refused(None));
    let both = IssuerPolicy::only_private_p256([
        crate::CertSha256(sha(&strong_root)),
        crate::CertSha256(sha(&unsent)),
    ]);
    assert_eq!(judge(&two, &both), Ok(()));

    // What cannot be read could have any key, whatever the rule for P-256 says, also
    // where it stands alone.
    let junk = vec![0x30, 0];
    let any = IssuerPolicy::accept_p256();
    for issuers in [&strict, &any, &private(&strong_root)] {
        let within: [&[&Vec<u8>]; 1] = [&[&leaf, &junk, &strong_root]];
        let alone: [&[&Vec<u8>]; 2] = [&[&leaf, &strong_root], &[&junk]];
        for path in [&within[..], &alone] {
            assert_eq!(judge(path, issuers), Err(Reason::DisallowedKey.into()));
        }
    }
    // No path at all is a fault of the platform, not of the server.
    for path in [&[][..], &[&[][..]], &[&[&leaf][..], &[]]] {
        let said = judge(path, &any);
        assert!(
            matches!(said, Err(VerifierError::Unavailable(_))),
            "{said:?}"
        );
    }
}

/// A revocation says more than the key of an issuer, wherever on the path it is.
#[test]
fn system_reports_a_revocation_before_an_issuer() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let now = wall();
    let sent = crate::tls::CertChain::new(pki.chain(&leaf)).unwrap();
    let ocsp = [
        None,
        Some(response(&now, &pki.middle, &pki.root, &pki.ca, false)),
    ];
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let path = [
        vec![der(&leaf), der(&pki.middle)],
        vec![der(&pki.middle), der(&pki.root)],
    ];
    let strict = IssuerPolicy::refuse_p256();
    let said = super::judge(
        &peer(&sent, &name, false, &ocsp, Some(&now)),
        &path,
        &strict,
        &crate::signature_registry::SignaturePolicy::modern(),
    );
    let Err(VerifierError::Refused(refusal)) = said else {
        panic!("{said:?}");
    };
    assert_eq!(refusal.reason(), &Reason::Revoked);
}

/// The rule reaches the verdict of whatever `SystemTrust` is here: the platform's
/// on Windows and macOS, the built-in one elsewhere.
#[test]
fn system_applies_the_issuer_policy() {
    let pki = Pki::new();
    let chain = pki.chain(&pki.leaf(&current(), oid::ID_KP_SERVER_AUTH));
    let ask = |issuers: &IssuerPolicy, extras: &[&Certificate]| {
        ask_under(&chain, "server.example", false, extras, issuers)
    };
    let refusal = ask(&IssuerPolicy::refuse_p256(), &[&pki.root]).unwrap_err();
    let refusal = refusal.unwrap();
    assert_eq!(refusal.reason(), &Reason::P256Issuer);
    assert_eq!(refusal.position(), Some(1));
    let private =
        IssuerPolicy::only_private_p256([crate::CertSha256(pki.root.sha256_thumbprint())]);
    assert_eq!(ask(&private, &[&pki.root]), Ok(()));
    // Named, and still not trusted.
    let unknown = ask(&private, &[]).unwrap_err().unwrap();
    assert_eq!(unknown.alert(), Alert::UnknownCa);
}

/// `SystemTrust` can be combined with the rule, whose verdict the handshake gets.
#[test]
fn system_trust_applies_the_rule_in_a_handshake() {
    use crate::tls::{
        ClientConfig, ClientPolicy, Connection, Identity, ProtocolVersion::*, ServerConfig,
        ServerPolicy, SigningKey,
    };
    /// Accepts the server on the path given.
    struct Accepts(Vec<Vec<Vec<u8>>>);
    impl crate::tls::config::PathVerifier for Accepts {
        fn accepted_path(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<Vec<Vec<Vec<u8>>>, VerifierError> {
            Ok(self.0.clone())
        }
    }
    let (cert, key) = Certificate::loopback_server(&years(2024, 2044), &["localhost"]).unwrap();
    let der = cert.to_der().to_vec();
    let above = root("weak", &self::key(), true, Ku::KEY_CERT_SIGN);
    let path = vec![vec![der.clone(), above.to_der().to_vec()]];
    let trust = SystemTrust(super::Backend::Platform(alloc::sync::Arc::new(Accepts(
        path,
    ))));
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
            // In either order: replacing the trust keeps the rule.
            let first = ClientConfig::builder(ClientPolicy::public())
                .issuers(issuers.clone())
                .system_trust(&trust);
            let last = ClientConfig::builder(ClientPolicy::public())
                .system_trust(&trust)
                .issuers(issuers);
            for client in [first, last] {
                let client = client
                    .policy(|p| p.between(version, version))
                    .server_name("localhost")
                    .build()
                    .unwrap();
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server);
                assert!(client.verifier_blocks());
                let out = crate::tls::pair::run(&mut client, &mut server);
                assert_eq!(out.client, expected, "{version:?}");
            }
        }
    }
}

/// Explicit sources replace the environment's: the named file is read, and
/// one that is missing is an error rather than a fall back to other paths.
#[cfg(not(windows))]
#[test]
fn system_from_sources() {
    let (cert, _) = Certificate::loopback_server(&years(2024, 2044), &["localhost"]).unwrap();
    let dir = straumr_test_support::Scratch::new("system-sources");
    let file = dir.path().join("roots.pem");
    std::fs::write(&file, crate::der::pem_encode("CERTIFICATE", cert.to_der())).unwrap();
    let none = Vec::<Vec<u8>>::new;
    let trust = SystemTrust::from_sources(Some(&file), Some(&[]), none()).unwrap();
    crate::tls::ClientConfig::builder(crate::tls::ClientPolicy::public())
        .system_trust(&trust)
        .build()
        .unwrap()
        .server_policy()
        .unwrap()
        .verify_server_chain(
            &[cert.to_der().to_vec()],
            &crate::tls::ReferenceName::parse("localhost").unwrap(),
            &wall(),
        )
        .unwrap();
    let absent = dir.path().join("absent.pem");
    let missing = SystemTrust::from_sources(Some(&absent), Some(&[]), none());
    assert_eq!(
        missing.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::NotFound)
    );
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
            &peer(&sent, &name, false, &ocsp, Some(&now)),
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
        let chain = pki.chain(&pki.leaf(&years(2024, 2044), oid::ID_KP_SERVER_AUTH));
        let chain = crate::tls::CertChain::new(chain).unwrap();
        let name = crate::tls::ReferenceName::parse("server.example").unwrap();
        let at = |time: Option<&Time>| {
            platform(
                &peer(&chain, &name, false, &[], time),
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
        let chain = pki.chain(&pki.leaf(&years(2024, 2044), oid::ID_KP_SERVER_AUTH));
        for _ in 0..500 {
            assert_eq!(ask(&chain, "server.example", &[&pki.root]), Ok(()));
        }
    }
}
