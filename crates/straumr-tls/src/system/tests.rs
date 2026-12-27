use super::{
    Extra, SystemTrust,
    decide::{self, Allowed, Answer, Report, code, trust},
    machine::{AcceptedPath, CheckedTime, Machine, PathVerifier, Server},
};
use crate::{
    observed::observed,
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
use straumr_crypto::{
    der::Oid,
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
};
use straumr_diagnostics::{Event, TlsSystemVerdict};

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
    root_with(
        name,
        key,
        &[
            basic_constraints(ca, None).unwrap(),
            key_usage(usage).unwrap(),
        ],
    )
}
fn root_with(name: &str, key: &BoxedEcdsaPrivateKey, extensions: &[Extension]) -> Certificate {
    let (signer, name) = (CertSigner::Ecdsa(key), Name::common_name(name));
    Certificate::self_signed_with_extensions(&signer, &name, &years(2024, 2044), 1, extensions)
        .unwrap()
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
        ) -> Result<AcceptedPath<'a>, VerifierError> {
            Err(Alert::UnknownCa.into())
        }
    }
    let trust = trusting(Platform, Vec::new());
    assert!(trust.blocks());
    assert!(trust.skipped().is_empty());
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
    let issued = Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(&k),
        &Name::common_name("ca"),
        &Name::common_name("sub"),
        &CertSigner::Ecdsa(&key()).public_key(),
        &years(2024, 2044),
        2,
        &[basic_constraints(true, None).unwrap()],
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
                basic_constraints(ca, None).unwrap(),
                key_usage(usage).unwrap(),
            ];
            extensions.extend(more);
            let name = Name::common_name("extra");
            let valid = years(2024, 2044);
            Certificate::self_signed_with_extensions(signer, &name, &valid, 1, &extensions)
                .unwrap()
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

/// A supplied root that calls itself `der`, for decisions that look at no more than
/// that and whether it may issue.
pub(super) fn stand_in(der: u8, issues: bool) -> Extra {
    let usage = if issues {
        Ku::KEY_CERT_SIGN
    } else {
        Ku::DIGITAL_SIGNATURE
    };
    let real = root("stand-in", &key(), issues, usage);
    Extra {
        der: vec![der],
        ..Extra::parse(real.to_der().to_vec()).unwrap()
    }
}

/// An accept with the supplied root that it rests on.
fn verdict(
    report: &Report,
    extras: &[Extra],
    exempt: bool,
    again: impl FnMut(Allowed) -> Result<Answer, VerifierError>,
) -> Result<Result<Option<u8>, Answer>, VerifierError> {
    let verdict = decide::verdict(report, extras, exempt, again)?;
    Ok(verdict.map(|extra| extra.map(|extra| extra.der[0])))
}

#[test]
fn system_verdict_forgives_only_a_supplied_root() {
    let extras = [stand_in(1, true), stand_in(2, false)];
    // Without an exemption, which `system_verdict_forgives_the_name_only_if_exempt`
    // covers.
    let verdict = |report: &Report, extras: &[Extra], again: &dyn Fn(Allowed) -> _| {
        verdict(report, extras, false, again)
    };
    let never = &|_: Allowed| -> Result<Answer, VerifierError> { panic!("asked again") };
    let unknown = trust::UNTRUSTED_ROOT;
    let ur = code::UNTRUSTED_ROOT;

    // Windows is content.
    for last in [9, 1] {
        let content = report(0, 0, 3, &[last]);
        assert_eq!(verdict(&content, &extras, never), Ok(Ok(None)));
    }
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
            Ok(Ok(Some(last)))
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
    let extras = [stand_in(1, true)];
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
    assert_eq!(ask(&[], 0, 9, true), (Ok(None), 0));
    // The name alone is no reason to look for a supplied root.
    for last in [9, 1] {
        assert_eq!(ask(&[name], 0, last, true), (Ok(None), 1));
    }
    assert_eq!(ask(&[name], 0, 9, false), (Err(name), 0));
    for faults in [[name, root], [root, name]] {
        assert_eq!(ask(&faults, unknown, 1, true), (Ok(Some(1)), 2));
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
        (code::BAD_SIGNATURE, Reason::InvalidSignature(None), 42),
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
}

/// The time Windows is asked at, as a `FILETIME`.
#[test]
fn system_filetime() {
    let words = |time: &Time| decide::filetime(CheckedTime::new(time).unwrap());
    // 116444736000000000 ticks from 1601 to 1970.
    assert_eq!(words(&Time::from_unix(0)), (0xD53E_8000, 0x019D_B1DE));
    // 2026-01-01T00:00:00Z, 134116992000000000 ticks.
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(words(&now), (0x9281_0000, 0x01DC_7AB1));
    let (low, high) = words(&Time::utc(9999, 12, 31, 23, 59, 59));
    let ticks = u64::from(high) << 32 | u64::from(low);
    assert_eq!(ticks, 2_650_467_743_990_000_000);
}

/// What no system can be asked about, in one order: first what is wrong here, and last what
/// the server sent.
#[test]
fn a_system_is_asked_about_servers_only_that_it_can_judge() {
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let chain = |chain| crate::tls::CertChain::new(chain).unwrap();
    let (good, long) = (chain(vec![vec![0]; 64]), chain(vec![vec![0]; 65]));
    let (now, late) = (wall(), Time::from_unix(253_402_300_800));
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
    let mut wrong = peer(&long, &name, false, &[], None);
    wrong.peer_is_server = false;
    wrong.server_name = None;
    says(&wrong, Error::InappropriateState);
    wrong.peer_is_server = true;
    says(&wrong, Error::MissingServerName);
    wrong.server_name = Some(&name);
    says(&wrong, Error::NoVerificationTime);
    let before = Time::utc(1969, 12, 31, 23, 59, 59);
    let never = Time::from_unix(u64::MAX);
    for outside in [&before, &late, &never] {
        wrong.verification_time = Some(outside);
        let cause = unavailable(&wrong);
        let cause = std::error::Error::source(&cause)
            .and_then(|cause| cause.downcast_ref::<crate::PlatformError>())
            .unwrap();
        let operation = super::PlatformOperation::VerificationTime;
        assert_eq!((cause.operation(), cause.code()), (operation, None));
    }
    let (first, last) = (Time::from_unix(0), Time::utc(9999, 12, 31, 23, 59, 59));
    for within in [&first, &now, &last] {
        wrong.verification_time = Some(within);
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
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    Time::from_unix(now.as_secs() - 60)
}

/// The trust of a machine whose only installed root is one that nobody signs with here.
/// Windows and macOS are asked themselves.
fn test_trust(roots: impl IntoIterator<Item = Vec<u8>>) -> SystemTrust {
    #[cfg(any(windows, target_os = "macos"))]
    return SystemTrust::with_extra_roots(roots).unwrap(); // machine trust
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ed25519_refusal_root.pem"
        );
        SystemTrust::built_in(roots, |store| {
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
    roots.add_der(other.root.to_der().to_vec()).unwrap();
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
    ca: BoxedEcdsaPrivateKey,
    issuer: BoxedEcdsaPrivateKey,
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
        let mut extensions = vec![basic_constraints(true, path_len).unwrap(), usage];
        extensions.extend(limit);
        let root = root_with(&ca_name, &ca, &extensions);
        let middle = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&ca),
            &Name::common_name(&ca_name),
            &Name::common_name(&issuer_name),
            &CertSigner::Ecdsa(&issuer).public_key(),
            &years(2024, 2044),
            2,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(Ku::KEY_CERT_SIGN | Ku::CRL_SIGN).unwrap(),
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
    fn leaf(&self, valid: &Validity, purpose: Oid<'_>) -> Certificate {
        self.numbered_leaf(3, valid, purpose)
    }
    fn numbered_leaf(&self, serial: u64, valid: &Validity, purpose: Oid<'_>) -> Certificate {
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&self.issuer),
            &self.middle.subject().unwrap(),
            &Name::common_name("leaf"),
            &CertSigner::Ecdsa(&key()).public_key(),
            valid,
            serial,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[purpose]).unwrap(),
                subject_alt_name(&[
                    San::Dns("server.example".into()),
                    San::Ip([127, 0, 0, 1].into()),
                ])
                .unwrap(),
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
        judgement: crate::tls::pki::Judgement::begin(),
    }
}

/// The same as a system is asked about it.
fn server<'a>(peer: &crate::tls::PeerCertificates<'a>) -> Server<'a> {
    Server::of(peer).unwrap()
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
    let machine = Machine::new(super::windows::Verifier, extras);
    #[cfg(target_os = "macos")]
    let machine = Machine::new(super::macos::Verifier, extras);
    let server = Server::of(peer)?;
    let path = machine.accepted_path(&server)?;
    super::judge(
        &server,
        &path,
        issuers,
        &crate::signature_registry::SignaturePolicy::modern(),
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
        let config = crate::tls::ClientConfig::builder(
            crate::tls::ClientPolicy::public(),
            crate::tls::Trust::system(&trust),
        )
        .issuers(issuers.clone())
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
        &[
            basic_constraints(true, None).unwrap(),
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
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&pki.issuer),
            &pki.middle.subject().unwrap(),
            &Name::common_name("leaf"),
            &CertSigner::Ecdsa(&key()).public_key(),
            &current(),
            4,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(Ku::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[San::Dns(san.into())]).unwrap(),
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
            basic_constraints(true, None).unwrap(),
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
        ) -> Result<AcceptedPath<'a>, VerifierError> {
            let path = vec![server.chain().leaf().to_vec()];
            Ok(match extras {
                [] => AcceptedPath::Machine(vec![path]),
                [extra, ..] => AcceptedPath::Supplied {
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
    key: &BoxedEcdsaPrivateKey,
    good: bool,
) -> Vec<u8> {
    use crate::x509::OcspResponseBuilder;
    let (now, until) = (*now, Some(Time::utc(2044, 1, 1, 0, 0, 0)));
    let builder = if good {
        OcspResponseBuilder::good(cert, ca, now, until)
    } else {
        OcspResponseBuilder::revoked(cert, ca, now, until, now, None)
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
        let policy = crate::signature_registry::SignaturePolicy::modern();
        let peer = peer(&sent, &name, false, ocsp, Some(&now));
        let refusal = super::staples::refusal(&server(&peer), &[path.to_vec()], &policy)?;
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
        crate::x509::OcspResponseBuilder::revoked(&leaf, &pki.middle, from, None, from, None)
            .unwrap()
            .sign(&CertSigner::Ecdsa(&pki.issuer))
            .unwrap()
            .to_der()
            .to_vec()
    };
    let long_ago = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(revoked(sent, &[Some(endless(now))], &path), Some((0, 0)));
    assert_eq!(revoked(sent, &[Some(endless(long_ago))], &path), None);
    // By somebody else, or unreadable.
    let forged = Some(response(&now, &pki.middle, &pki.root, &pki.issuer, false));
    assert_eq!(revoked(sent, &[None, forged], &path), None);
    assert_eq!(
        revoked(sent, &[Some(vec![0x30, 0]), Some(vec![0])], &path),
        None
    );
}

/// What is made of the responses `ocsp` to a server that sent `sent` and was accepted on `path`:
/// the refusal, the causes for which responses were passed over, by their entry, and how many
/// signatures were checked.
type Vetted = (
    Result<(), Fault>,
    Vec<(usize, straumr_diagnostics::StapleRejection)>,
    usize,
);

fn vet_under(
    policy: &crate::signature_registry::SignaturePolicy,
    sent: &[Vec<u8>],
    ocsp: &[Option<Vec<u8>>],
    path: &[&[Vec<u8>]],
) -> Vetted {
    let chain = crate::tls::CertChain::new(sent.to_vec()).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let path: Vec<_> = path.iter().map(|chain| chain.to_vec()).collect();
    let now = wall();
    let ((verdict, spent), events) = observed(|| {
        let peer = peer(&chain, &name, false, ocsp, Some(&now));
        let mut checks = crate::tls::pki::StapleChecks::of(&server(&peer), policy).unwrap();
        let verdict = super::staples::judge(&mut checks, sent, &path, policy);
        (verdict, checks.spent())
    });
    let skipped = events.into_iter().map(|event| match event {
        Event::TlsStapleSkipped { index, cause, .. } => (index, cause),
        other => panic!("{other:?}"),
    });
    (verdict, skipped.collect(), spent)
}

fn vet(sent: &[Vec<u8>], ocsp: &[Option<Vec<u8>>], path: &[&[Vec<u8>]]) -> Vetted {
    let policy = crate::signature_registry::SignaturePolicy::modern();
    vet_under(&policy, sent, ocsp, path)
}

fn revoked_by(position: usize, entry: usize) -> Result<(), Fault> {
    Err(Fault {
        ocsp_position: Some(entry),
        ..Fault::at(Reason::Revoked, position)
    })
}

/// A responder of the CA that signs leaves.
fn responder(pki: &Pki, key: &BoxedEcdsaPrivateKey, valid: &Validity) -> Vec<u8> {
    Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(&pki.issuer),
        &pki.middle.subject().unwrap(),
        &Name::common_name("responder"),
        &CertSigner::Ecdsa(key).public_key(),
        valid,
        9,
        &[
            basic_constraints(false, None).unwrap(),
            extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
        ],
    )
    .unwrap()
    .to_der()
    .to_vec()
}

/// All responses on all chains of the path share one allowance. With too much to verify nobody
/// knows what the rest would say, so a revocation cannot be hidden behind it.
#[test]
fn the_staples_of_a_path_share_one_allowance() {
    use crate::x509::OcspResponseBuilder;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let (first, second) = (
        [der(&leaf), der(&pki.middle)],
        [der(&pki.middle), der(&pki.root)],
    );
    let now = wall();
    let theirs = key();
    let good = || OcspResponseBuilder::good(&leaf, &pki.middle, now, None).unwrap();
    let signed = |builder: OcspResponseBuilder| {
        let signed = builder.sign(&CertSigner::Ecdsa(&theirs)).unwrap();
        signed.to_der().to_vec()
    };
    let named = responder(&pki, &theirs, &current());
    let delegated = signed(good().delegated_responder_cert(named.clone()));
    let direct = response(&now, &leaf, &pki.middle, &pki.issuer, true);
    // The leaf so often, by a responder and by its issuer, and then the intermediate.
    let ask = |twos: usize, ones: usize, last: &[u8]| {
        let mut sent = vec![der(&leaf); twos + ones];
        let mut ocsp = vec![Some(delegated.clone()); twos];
        ocsp.extend(vec![Some(direct.clone()); ones]);
        sent.push(der(&pki.middle));
        ocsp.push(Some(last.to_vec()));
        vet(&sent, &ocsp, &[&first, &second])
    };
    let of_middle = |good| response(&now, &pki.middle, &pki.root, &pki.ca, good);
    let limit = || Err(Reason::Limit(crate::tls::PathLimit::Signatures).into());
    assert_eq!(ask(1, 1, &of_middle(true)), (Ok(()), vec![], 4));
    assert_eq!(ask(31, 1, &of_middle(true)), (Ok(()), vec![], 64));
    assert_eq!(
        ask(31, 1, &of_middle(false)),
        (revoked_by(32, 32), vec![], 64)
    );
    for last in [of_middle(true), of_middle(false)] {
        assert_eq!(ask(32, 0, &last), (limit(), vec![], 64));
    }
    // What needs no signature is told as what it is.
    let skipped = vec![(32, straumr_diagnostics::StapleRejection::Unsuccessful)];
    assert_eq!(ask(32, 0, &[0x30, 3, 0x0a, 1, 3]), (Ok(()), skipped, 64));

    // One signature is left when the response has two certificates for its signer. The second
    // is no use, and that takes nothing from the limit.
    let old = responder(&pki, &theirs, &years(2020, 2021));
    let two = signed(good().delegated_responder_cert(old).embed(named));
    let sent = vec![der(&leaf); 33];
    let mut ocsp = vec![Some(delegated.clone()); 31];
    ocsp.extend([Some(direct), Some(two)]);
    assert_eq!(vet(&sent, &ocsp, &[&first]), (limit(), vec![], 64));

    // The whole judgement refuses by it.
    let sent = crate::tls::CertChain::new(vec![der(&leaf); 33]).unwrap();
    let ocsp = vec![Some(delegated); 33];
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let said = super::judge(
        &server(&peer(&sent, &name, false, &ocsp, Some(&now))),
        &AcceptedPath::Machine(vec![first.to_vec(), second.to_vec()]),
        &IssuerPolicy::accept_p256(),
        &crate::signature_registry::SignaturePolicy::modern(),
    );
    let limit = Reason::Limit(crate::tls::PathLimit::Signatures);
    assert_eq!(said, refused_at(limit, None));
}

/// `der` with the one place that has `old` changed.
#[track_caller]
fn patched(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let places: Vec<_> = (0..der.len())
        .filter(|&at| der[at..].starts_with(old))
        .collect();
    let [at] = places[..] else {
        panic!("{places:?}");
    };
    let mut der = der.to_vec();
    der.splice(at..at + old.len(), new.iter().copied());
    der
}

/// The platform accepted the certificates, so one in which this crate minds something else does
/// not switch off the check.
#[test]
fn a_revocation_counts_below_an_issuer_that_only_the_platform_reads() {
    use crate::{signature_registry::AlgorithmId, x509::OcspResponseBuilder};
    use straumr_crypto::mldsa;
    use straumr_diagnostics::StapleRejection as Cause;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let now = wall();
    let odd_time = |cert: &Certificate| {
        let der = patched(cert.to_der(), b"240101000000Z", b"24010100000xZ");
        let read = Certificate::from_der(der.clone()).unwrap();
        assert!(read.spki_der().is_err());
        der
    };
    let (leaf_der, root) = (leaf.to_der().to_vec(), pki.root.to_der().to_vec());
    let of_leaf = Some(response(&now, &leaf, &pki.middle, &pki.issuer, false));
    let odd = odd_time(&pki.middle);
    let path = [leaf_der.clone(), odd, root.clone()];
    let vetted = vet(&path[..1], std::slice::from_ref(&of_leaf), &[&path]);
    assert_eq!(vetted, (revoked_by(0, 0), vec![], 1));

    // Its serial number is negative, which only matters to a response about itself.
    let serial = [0xa0, 3, 2, 1, 2, 2, 1];
    let odd = patched(
        pki.middle.to_der(),
        &[&serial[..], &[2]].concat(),
        &[&serial[..], &[0x82]].concat(),
    );
    let path = [leaf_der, odd, root];
    let of_middle = Some(response(&now, &pki.middle, &pki.root, &pki.ca, false));
    let vetted = vet(&path[..2], &[None, of_middle.clone()], &[&path]);
    assert_eq!(vetted, (Ok(()), vec![(1, Cause::Certificate)], 0));
    let vetted = vet(&path[..2], &[of_leaf, of_middle], &[&path]);
    assert_eq!(vetted, (revoked_by(0, 0), vec![], 1));

    // An ML-DSA key may sign a response only if its certificate says so.
    let policy = crate::signature_registry::SignaturePolicy::modern().permit(AlgorithmId::MlDsa44);
    let key = mldsa::PrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[7; 32]);
    let signer = CertSigner::MlDsa(&key);
    let name = Name::common_name("ml-dsa");
    let vet_below = |usage: Ku, change: &dyn Fn(&Certificate) -> Vec<u8>| {
        let valid = years(2024, 2044);
        let extensions = [
            basic_constraints(true, None).unwrap(),
            key_usage(usage).unwrap(),
        ];
        let ca = Certificate::self_signed_with_extensions(&signer, &name, &valid, 1, &extensions)
            .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &signer,
            &name,
            &Name::common_name("leaf"),
            &CertSigner::Ecdsa(&pki.issuer).public_key(),
            &valid,
            2,
            &[],
        )
        .unwrap();
        let response = OcspResponseBuilder::revoked(&leaf, &ca, now, None, now, None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let path = [leaf.to_der().to_vec(), change(&ca)];
        vet_under(
            &policy,
            &path[..1],
            &[Some(response.to_der().to_vec())],
            &[&path],
        )
    };
    let both = Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE;
    let same = |cert: &Certificate| cert.to_der().to_vec();
    assert_eq!(vet_below(both, &same), (revoked_by(0, 0), vec![], 1));
    assert_eq!(vet_below(both, &odd_time), (revoked_by(0, 0), vec![], 1));
    let issues = vet_below(Ku::KEY_CERT_SIGN, &same);
    assert_eq!(issues, (Ok(()), vec![(0, Cause::Signer)], 0));
    // Not to be read is not the same as absent, which would permit it.
    let odd_usage = |cert: &Certificate| {
        let id = [6, 3, 0x55, 0x1d, 0x0f, 1, 1, 0xff, 4, 4, 3, 2];
        patched(
            cert.to_der(),
            &[&id[..], &[2, 0x84]].concat(),
            &[&id[..], &[9, 0x84]].concat(),
        )
    };
    let unreadable = vet_below(both, &odd_usage);
    assert_eq!(unreadable, (Ok(()), vec![(0, Cause::Certificate)], 0));
}

/// A response that cannot say whether the certificate is revoked is left to the platform, and
/// somebody who listens learns of it, also about a server that is accepted.
#[test]
fn a_staple_that_is_passed_over_is_told() {
    use crate::x509::{OcspCertStatus, OcspResponseBuilder};
    use straumr_diagnostics::StapleRejection as Cause;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let other = pki.numbered_leaf(4, &current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle), der(&pki.root)];
    let now = wall();
    let revoked = |cert: &Certificate, from: Time, until: Option<Time>| {
        OcspResponseBuilder::revoked(cert, &pki.middle, from, until, from, None).unwrap()
    };
    let sign = |builder: OcspResponseBuilder, key: &BoxedEcdsaPrivateKey| {
        let signed = builder.sign(&CertSigner::Ecdsa(key)).unwrap();
        signed.to_der().to_vec()
    };
    let current = || revoked(&leaf, now, None);
    let expired = responder(&pki, &pki.ca, &years(2020, 2021));
    let month = |month| Time::utc(2026, month, 1, 0, 0, 0);
    let unknown = OcspCertStatus::Unknown;
    let unknown = OcspResponseBuilder::with_status(&leaf, &pki.middle, now, None, unknown).unwrap();
    let cases = [
        (vec![0x30, 0], Cause::Unreadable),
        (vec![0x30, 3, 0x0a, 1, 3], Cause::Unsuccessful),
        (
            sign(current().delegated_responder_cert(expired), &pki.ca),
            Cause::Signer,
        ),
        (sign(current(), &pki.ca), Cause::Signature),
        (
            sign(revoked(&other, now, None), &pki.issuer),
            Cause::NoMatchingEntry,
        ),
        (
            sign(revoked(&leaf, month(1), Some(month(2))), &pki.issuer),
            Cause::NotCurrent,
        ),
        (sign(unknown, &pki.issuer), Cause::StatusUnknown),
    ];
    let (responses, causes): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    let ocsp: Vec<_> = responses.into_iter().map(Some).collect();
    let sent = crate::tls::CertChain::new(vec![der(&leaf); ocsp.len()]).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let (said, events) = observed(|| {
        super::judge(
            &server(&peer(&sent, &name, false, &ocsp, Some(&now))),
            // The second time around there is nothing new to tell.
            &AcceptedPath::Machine(vec![path.to_vec(), path.to_vec()]),
            &IssuerPolicy::accept_p256(),
            &crate::signature_registry::SignaturePolicy::modern(),
        )
    });
    assert_eq!(said, Ok(()));
    let Some(Event::TlsStapleSkipped {
        judgement, search, ..
    }) = events.first().copied()
    else {
        panic!("{events:?}");
    };
    let expected = causes.into_iter().enumerate();
    let expected = expected.map(|(index, cause)| Event::TlsStapleSkipped {
        judgement,
        search,
        index,
        cause,
    });
    assert_eq!(events, expected.collect::<Vec<_>>());
    // The last one that speaks of the certificate counts, whatever came before it.
    let mut ocsp = ocsp;
    ocsp.push(Some(sign(current(), &pki.issuer)));
    let last = ocsp.len() - 1;
    let (verdict, skipped, _) = vet(&vec![der(&leaf); ocsp.len()], &ocsp, &[&path]);
    assert_eq!((verdict, skipped.len()), (revoked_by(0, last), last));
}

/// Nobody can tell what a malformed response says, though it is signed and says "revoked". A
/// certificate in it that cannot be read is another matter if somebody else signed.
#[test]
fn a_malformed_revocation_does_not_count_and_junk_beside_the_signer_does_no_harm() {
    use crate::x509::OcspResponseBuilder;
    use straumr_crypto::der::{
        encode_bit_string, encode_context, encode_octet_string, encode_oid, encode_sequence,
    };
    use straumr_diagnostics::StapleRejection as Cause;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle)];
    let now = wall();
    let revoked = || {
        let (from, at) = (now, now);
        OcspResponseBuilder::revoked(&leaf, &pki.middle, from, None, at, None).unwrap()
    };
    let ask = |response: Vec<u8>| vet(&path[..1], &[Some(response)], &[&path]);

    let signer = CertSigner::Ecdsa(&pki.issuer);
    let extension = [48, 6, 6, 2, 42, 3, 4, 0];
    let with_extensions = |count: usize| {
        let prepared = revoked()
            .prepare(crate::x509::SignatureAlgId::Ecdsa(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
        let mut fields = straumr_crypto::der::Reader::new(prepared.tbs())
            .read_sequence()
            .unwrap()
            .remaining()
            .to_vec();
        fields.extend(encode_context(
            1,
            &encode_sequence(&extension.repeat(count)),
        ));
        let tbs = encode_sequence(&fields);
        let signature = signer.sign(&tbs).unwrap();
        let algorithm = signer.algorithm_identifier();
        let basic = [tbs, algorithm, encode_bit_string(&signature)].concat();
        let bytes = [
            encode_oid(oid::ID_PKIX_OCSP_BASIC),
            encode_octet_string(&encode_sequence(&basic)),
        ];
        let bytes = encode_context(0, &encode_sequence(&bytes.concat()));
        encode_sequence(&[&[0x0a, 1, 0][..], &bytes].concat())
    };
    assert_eq!(ask(with_extensions(1)), (revoked_by(0, 0), vec![], 1));
    let twice = ask(with_extensions(2));
    assert_eq!(twice, (Ok(()), vec![(0, Cause::Unreadable)], 0));

    let junk = vec![0x30, 0];
    let direct = revoked().embed(junk.clone()).sign(&signer).unwrap();
    assert_eq!(ask(direct.to_der().to_vec()), (revoked_by(0, 0), vec![], 1));
    let theirs = key();
    let delegated = revoked()
        .delegated_responder_cert(responder(&pki, &theirs, &current()))
        .embed(junk)
        .sign(&CertSigner::Ecdsa(&theirs))
        .unwrap();
    assert_eq!(
        ask(delegated.to_der().to_vec()),
        (revoked_by(0, 0), vec![], 2)
    );
}

/// The issuers of the path a platform chose are judged after its verdict, in each
/// of its chains below the anchor of that one.
#[test]
fn system_judges_the_issuers_of_the_path() {
    let sha = |cert: &[u8]| straumr_crypto::hash::sha256(cert);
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
            &server(&peer(&sent, &name, false, &[], Some(&now))),
            &AcceptedPath::Machine(path),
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
        &server(&peer(&sent, &name, false, &[], Some(&now))),
        &AcceptedPath::Machine(vec![vec![leaf.clone(), strong_root.clone()]]),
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
    // Nor is that of another server one.
    for path in [
        &[][..],
        &[&[][..]],
        &[&[&leaf][..], &[]],
        &[&[&weak_root, &strong_root]],
    ] {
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
    let path = AcceptedPath::Machine(vec![
        vec![der(&leaf), der(&pki.middle)],
        vec![der(&pki.middle), der(&pki.root)],
    ]);
    let strict = IssuerPolicy::refuse_p256();
    let said = super::judge(
        &server(&peer(&sent, &name, false, &ocsp, Some(&now))),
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
            Some(name_constraints(&[], &dns("other.example")).unwrap()),
            None,
        ),
        (
            None,
            Some(name_constraints(&[], &dns("server.example")).unwrap()),
            name(),
        ),
        (
            None,
            Some(name_constraints(&dns("other.example"), &[]).unwrap()),
            name(),
        ),
        (
            None,
            Some(policy_constraints(Some(0), None).unwrap()),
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

/// What this crate says to a server that sent `sent` and that a platform accepted on
/// `path`, for the root it was given and for one of its own.
struct Judged {
    supplied: Result<(), VerifierError>,
    machine: Result<(), VerifierError>,
}

fn judge_both(
    sent: &[&Certificate],
    ocsp: &[Option<Vec<u8>>],
    path: &[&Certificate],
    issuers: &IssuerPolicy,
) -> Judged {
    let ders = |certs: &[&Certificate]| -> Vec<Vec<u8>> {
        certs.iter().map(|c| c.to_der().to_vec()).collect()
    };
    let sent = crate::tls::CertChain::new(ders(sent)).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    // The name is not checked here, exempt or not.
    let peer = peer(&sent, &name, true, ocsp, Some(&now));
    let policy = crate::signature_registry::SignaturePolicy::modern();
    let judge = |accepted| super::judge(&server(&peer), &accepted, issuers, &policy);
    let extra = Extra::parse(ders(&path[path.len() - 1..]).remove(0)).unwrap();
    Judged {
        supplied: judge(AcceptedPath::Supplied {
            path: ders(path),
            anchor: &extra.anchor,
        }),
        machine: judge(AcceptedPath::Machine(vec![ders(path)])),
    }
}

fn refused_at(reason: Reason, position: impl Into<Option<usize>>) -> Result<(), VerifierError> {
    Err(VerifierError::Refused(Fault::at(reason, position).into()))
}

/// What our own check of a signature by another key says.
fn not_by_the_issuer() -> Reason {
    Reason::InvalidSignature(Some(crate::x509::Error::Ec(
        straumr_crypto::ec::Error::Verification,
    )))
}

/// The platform is told to take a supplied root, so what it grants is ours to say, and the
/// platform need not have read its limits. One that the machine trusts is the machine's.
#[test]
fn a_supplied_root_is_held_to_its_own_limits() {
    let any = IssuerPolicy::accept_p256();
    let within = name_constraints(&[San::Dns("server.example".into())], &[]).unwrap();
    let mut limits = limits();
    limits.push((None, Some(within), None));
    limits.push((None, Some(inhibit_any_policy(0)), None));
    for (path_len, limit, refusal) in limits {
        let pki = Pki::limited(path_len, limit);
        let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
        let path = [&leaf, &pki.middle, &pki.root];
        let judged = judge_both(&path[..2], &[], &path, &any);
        assert_eq!(judged.machine, Ok(()));
        match (judged.supplied, refusal) {
            (Ok(()), None) => {}
            (Err(VerifierError::Refused(said)), Some(reason)) => {
                assert_eq!(said.reason(), &reason);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The path that the platform chose is the one that has to hold, with every certificate on
/// it. A search among the same certificates finds a shorter one here.
#[test]
fn a_supplied_root_vouches_for_the_whole_path() {
    let any = IssuerPolicy::accept_p256();
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let issuer = pki.middle.subject().unwrap();
    // The intermediate once more, by its own key.
    let detour = |serial, more: Extension| {
        Certificate::self_signed_with_extensions(
            &CertSigner::Ecdsa(&pki.issuer),
            &issuer,
            &years(2024, 2044),
            serial,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(Ku::KEY_CERT_SIGN).unwrap(),
                more,
            ],
        )
        .unwrap()
    };
    let purpose = |id| extended_key_usage(&[id]).unwrap();
    let fine = detour(4, purpose(oid::ID_KP_SERVER_AUTH));
    let path = [&leaf, &fine, &pki.middle, &pki.root];
    assert_eq!(judge_both(&path[..3], &[], &path, &any).supplied, Ok(()));

    let narrow = detour(4, purpose(oid::ID_KP_CLIENT_AUTH));
    let path = [&leaf, &narrow, &pki.middle, &pki.root];
    let ders: Vec<_> = path[..3].iter().map(|c| c.to_der().to_vec()).collect();
    let mut roots = crate::tls::RootCertStore::new();
    roots.add_der(pki.root.to_der().to_vec()).unwrap();
    let search = crate::tls::CertificatePolicy::new(roots);
    assert_eq!(search.verify_server_path(&ders, &wall()), Ok(()));
    let judged = judge_both(&path[..3], &[], &path, &any);
    assert_eq!(judged.supplied, refused_at(Reason::Purpose, 1));
    assert_eq!(judged.machine, Ok(()));

    // Those that the server did not send count as well, and have no place to name.
    let judged = judge_both(&[&leaf], &[], &path, &any);
    assert_eq!(judged.supplied, refused_at(Reason::Purpose, None));
    let path = [&leaf, &pki.middle, &pki.root];
    assert_eq!(judge_both(&[&leaf], &[], &path, &any).supplied, Ok(()));
    let mut forged = leaf.to_der().to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let forged = Certificate::from_der(forged).unwrap();
    let judged = judge_both(&[&forged], &[], &[&forged, &pki.middle, &pki.root], &any);
    assert_eq!(judged.supplied, refused_at(not_by_the_issuer(), 0));
    // One that is not the issuer by its name.
    let judged = judge_both(&[&leaf], &[], &[&leaf, &pki.root], &any);
    assert_eq!(judged.supplied, refused_at(Reason::UnknownIssuer, 0));

    // The bounds of the search hold too for what the server did not send. What it did send is
    // held to them before the platform is asked.
    let bulk = Extension {
        oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
        critical: false,
        value: vec![0; 128 * 1024],
    };
    let bulky = detour(4, bulk);
    let long = [&leaf, &bulky, &pki.middle, &pki.root];
    let too_big = Reason::Limit(crate::tls::PathLimit::CertificateBytes);
    let judged = judge_both(&long[..1], &[], &long, &any);
    assert_eq!(judged.supplied, refused_at(too_big, None));
    let more: Vec<_> = (10..19)
        .map(|serial| detour(serial, purpose(oid::ID_KP_SERVER_AUTH)))
        .collect();
    for (count, expected) in [(8, Ok(())), (9, refused_at(Reason::PathDepth, None))] {
        let mut deep = vec![&leaf];
        deep.extend(&more[..count]);
        deep.extend([&pki.middle, &pki.root]);
        assert_eq!(judge_both(&[&leaf], &[], &deep, &any).supplied, expected);
    }

    // The rule for issuers is part of it.
    let strict = IssuerPolicy::refuse_p256();
    for (sent, position) in [(&path[..2], Some(1)), (&path[..1], None)] {
        let judged = judge_both(sent, &[], &path, &strict);
        assert_eq!(judged.supplied, refused_at(Reason::P256Issuer, position));
    }
}

/// Something that is no path from the server to the root is a fault of the platform.
#[test]
fn a_supplied_root_needs_a_path() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let sent = crate::tls::CertChain::new(pki.chain(&leaf)).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let extra = Extra::parse(pki.root.to_der().to_vec()).unwrap();
    let now = wall();
    let (leaf, middle, root) = (&leaf, &pki.middle, &pki.root);
    let judge = |path: &[&Certificate]| {
        super::judge(
            &server(&peer(&sent, &name, false, &[], Some(&now))),
            &AcceptedPath::Supplied {
                path: path.iter().map(|c| c.to_der().to_vec()).collect(),
                anchor: &extra.anchor,
            },
            &IssuerPolicy::accept_p256(),
            &crate::signature_registry::SignaturePolicy::modern(),
        )
    };
    let good = [leaf, middle, root];
    assert_eq!(judge(&good), Ok(()));
    for path in [
        &[][..],
        &[leaf],
        &[root],
        &[leaf, middle],
        &[middle, root],
        &[leaf, middle, middle, root],
        &[leaf, middle, leaf, root],
        &[leaf, middle, root, root],
    ] {
        let said = judge(path);
        assert!(
            matches!(said, Err(VerifierError::Unavailable(_))),
            "{said:?}"
        );
    }
}

/// Every response that the server stapled to a certificate of the path has to vouch for it,
/// as in a handshake that the built-in verifier decides. The machine's own trust leaves
/// what cannot be verified to the platform.
#[test]
fn a_supplied_root_asks_for_good_staples() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let now = wall();
    let path = [&leaf, &pki.middle, &pki.root];
    let judge = |sent: &[&Certificate], ocsp: &[_]| {
        judge_both(sent, ocsp, &path, &IssuerPolicy::accept_p256())
    };
    let of_middle = |good| Some(response(&now, &pki.middle, &pki.root, &pki.ca, good));
    let of_leaf = Some(response(&now, &leaf, &pki.middle, &pki.issuer, true));
    let judged = judge(&path[..2], &[of_leaf, of_middle(true)]);
    assert_eq!((judged.supplied, judged.machine), (Ok(()), Ok(())));

    // By somebody else, out of date, and unreadable.
    let forged = response(&now, &leaf, &pki.middle, &pki.ca, true);
    let month = |month| Time::utc(2026, month, 1, 0, 0, 0);
    let stale =
        crate::x509::OcspResponseBuilder::good(&leaf, &pki.middle, month(1), Some(month(2)))
            .unwrap()
            .sign(&CertSigner::Ecdsa(&pki.issuer))
            .unwrap();
    for (response, is_stale) in [
        (forged, false),
        (stale.to_der().to_vec(), true),
        (vec![0x30, 0], false),
    ] {
        let judged = judge(&path[..2], &[Some(response)]);
        assert_eq!(judged.machine, Ok(()));
        let Err(VerifierError::Refused(refusal)) = judged.supplied else {
            panic!("{:?}", judged.supplied);
        };
        let Reason::OcspResponse(cause) = refusal.reason() else {
            panic!("{refusal:?}");
        };
        let stale = crate::tls::OcspRefusal::Check(crate::x509::ocsp::OcspCheckError::Stale);
        assert_eq!(*cause == stale, is_stale);
        assert_eq!(
            (refusal.position(), refusal.ocsp_position()),
            (Some(0), Some(0))
        );
    }

    // The intermediate sent twice: all responses count, each by its own place.
    let twice = [&leaf, &pki.middle, &pki.middle];
    let judged = judge(&twice, &[None, of_middle(true), of_middle(false)]);
    for said in [judged.supplied, judged.machine] {
        let Err(VerifierError::Refused(refusal)) = said else {
            panic!("{said:?}");
        };
        assert_eq!(refusal.reason(), &Reason::Revoked);
        assert_eq!(
            (refusal.position(), refusal.ocsp_position()),
            (Some(1), Some(2))
        );
    }
}

/// A pinned server is its own issuer, and its responses are judged by its own key.
#[test]
fn a_supplied_pin_asks_for_good_staples() {
    let (now, key) = (wall(), key());
    let pin = root("pin", &key, false, Ku::DIGITAL_SIGNATURE);
    let stranger = self::key();
    for (staple, reason) in [
        (None, None),
        (Some(response(&now, &pin, &pin, &key, true)), None),
        (
            Some(response(&now, &pin, &pin, &key, false)),
            Some("revoked"),
        ),
        (
            Some(response(&now, &pin, &pin, &stranger, true)),
            Some("forged"),
        ),
    ] {
        let any = IssuerPolicy::accept_p256();
        let said = match judge_both(&[&pin], &[staple], &[&pin], &any).supplied {
            Ok(()) => None,
            Err(VerifierError::Refused(refusal)) => Some(match refusal.reason() {
                Reason::Revoked => "revoked",
                Reason::OcspResponse(_) => "forged",
                other => panic!("{other:?}"),
            }),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(said, reason);
    }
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
        ) -> Result<AcceptedPath<'a>, VerifierError> {
            let [extra] = extras else {
                return Err(CertificateError::new(Reason::UnknownIssuer).into());
            };
            Ok(AcceptedPath::Supplied {
                path: vec![server.chain().leaf().to_vec(), extra.der.clone()],
                anchor: &extra.anchor,
            })
        }
    }
    let (cert, key) = Certificate::loopback_server(&current(), &["localhost"]).unwrap();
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
        let (out, events) = observed(|| crate::tls::pair::run(&mut client, &mut server));
        assert_eq!(out.client, Err(Fault::at(reason, 0).into()));
        assert_eq!(system_verdict(&events, &out.client.unwrap_err()), told);
    }
}

/// A root whose name is that of its issuer, but which another key signed. As an issuer it is
/// trusted for its key. Shown by a server it does not hold, as in a `RootCertStore`.
#[test]
fn a_supplied_root_that_did_not_sign_itself() {
    let any = IssuerPolicy::accept_p256();
    let pki = Pki::new();
    let name = pki.root.subject().unwrap();
    let by_another_key = |more: &[Extension]| {
        let usage = Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE;
        let mut extensions = vec![
            basic_constraints(true, None).unwrap(),
            key_usage(usage).unwrap(),
        ];
        extensions.extend_from_slice(more);
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&key()),
            &name,
            &name,
            &CertSigner::Ecdsa(&pki.ca).public_key(),
            &current(),
            5,
            &extensions,
        )
        .unwrap()
    };
    let root = by_another_key(&[]);
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let path = [&leaf, &pki.middle, &root];
    assert_eq!(judge_both(&path[..2], &[], &path, &any).supplied, Ok(()));

    let server = by_another_key(&[subject_alt_name(&[San::Dns("server.example".into())]).unwrap()]);
    let judged = judge_both(&[&server], &[], &[&server], &any);
    assert_eq!(judged.supplied, refused_at(not_by_the_issuer(), 0));
    let server = own_ca(&key());
    assert_eq!(
        judge_both(&[&server], &[], &[&server], &any).supplied,
        Ok(())
    );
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
        ) -> Result<AcceptedPath<'a>, VerifierError> {
            Ok(AcceptedPath::Machine(self.0.clone()))
        }
    }
    let (cert, key) = Certificate::loopback_server(&years(2024, 2044), &["localhost"]).unwrap();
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
            // In either order: replacing the trust keeps the rule.
            let first = ClientConfig::builder(ClientPolicy::public(), Trust::system(&trust))
                .issuers(issuers.clone());
            let last = ClientConfig::builder(ClientPolicy::public(), Trust::system(&trust))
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
                let (out, events) = observed(|| crate::tls::pair::run(&mut client, &mut server));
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
