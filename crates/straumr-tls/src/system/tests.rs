use super::{
    Extra, SystemTrust,
    decide::{self, Allowed, Report, code, trust, verdict},
};
use crate::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
    tls::{AlertDescription as Alert, Error},
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, GeneralName as San, KeyUsageBits as Ku,
        Time, Validity, extension::*, oid,
    },
};
use alloc::{vec, vec::Vec};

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
    impl crate::tls::CertificateVerifier for Platform {
        fn verify(&self, _: &crate::tls::PeerCertificates<'_>) -> Result<(), Alert> {
            Err(Alert::UnknownCa)
        }
        fn blocks(&self) -> bool {
            true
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
        let e = SystemTrust::with_extra_roots([bad]).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }
}

fn report(policy: u32, status: u32, length: usize, last: &[u8]) -> Report {
    Report {
        policy,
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
    let never = &|_: Allowed| -> Result<u32, Alert> { panic!("asked again") };
    let unknown = trust::UNTRUSTED_ROOT;
    let ur = code::UNTRUSTED_ROOT;

    // Windows is content.
    assert_eq!(verdict(&report(0, 0, 3, &[9]), &extras, never), Ok(()));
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
                Ok(0)
            }),
            Ok(())
        );
        // The second answer is final, and so is a failure to give one.
        assert_eq!(
            verdict(&r, &extras, &|_| Ok(code::NAME_MISMATCH)),
            Err(Alert::BadCertificate)
        );
        assert_eq!(
            verdict(&r, &extras, &|_| Err(Alert::InternalError)),
            Err(Alert::InternalError)
        );
        assert_eq!(verdict(&r, &[], never), Err(Alert::UnknownCa));
    }
    // Another root, or one that may not issue.
    for (length, last) in [(3, 9), (2, 2)] {
        assert_eq!(
            verdict(&report(ur, unknown, length, &[last]), &extras, never),
            Err(Alert::UnknownCa)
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
        assert_eq!(verdict(&r, &extras, never), Err(Alert::UnknownCa));
    }
    // A status that does not match the policy, and a policy error of its own.
    assert!(verdict(&report(ur, 0, 2, &[1]), &extras, never).is_err());
    assert!(verdict(&report(ur, 0x40, 2, &[1]), &extras, never).is_err());
    assert_eq!(
        verdict(&report(code::REVOKED, unknown, 2, &[1]), &extras, never),
        Err(Alert::CertificateRevoked)
    );
    let mut lists = report(ur, unknown, 2, &[1]);
    lists.chains = 2;
    assert!(verdict(&lists, &extras, never).is_err());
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
            Ok(answer(allowed))
        });
        (result, questions.get())
    };
    let unknown = trust::UNTRUSTED_ROOT;
    assert_eq!(ask(&[], 0, 9, true), (Ok(()), 0));
    assert_eq!(ask(&[name], 0, 9, true), (Ok(()), 1));
    assert_eq!(ask(&[name], 0, 9, false), (Err(Alert::BadCertificate), 0));
    for faults in [[name, root], [root, name]] {
        assert_eq!(ask(&faults, unknown, 1, true), (Ok(()), 2));
        assert_eq!(ask(&faults, unknown, 1, false).0, Err(decide::alert(name)));
        // A root nobody supplied, and a supplied one below another fault.
        for (status, last) in [(unknown, 9), (unknown | 1, 1)] {
            assert_eq!(ask(&faults, status, last, true).0, Err(Alert::UnknownCa));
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
            assert_eq!(ask(&faults, 0, 9, true).0, Err(decide::alert(other)));
        }
    }
    // An answer that ignores what was allowed, and none at all.
    let mismatch = report(name, 0, 2, &[9]);
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Ok(name)),
        Err(Alert::BadCertificate)
    );
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Err(Alert::InternalError)),
        Err(Alert::InternalError)
    );
    assert_eq!(Allowed::default().checks(), 0);
}

#[test]
fn system_codes_names_and_sizes() {
    for (code, alert) in [
        (code::EXPIRED, Alert::CertificateExpired),
        (code::REVOKED, Alert::CertificateRevoked),
        (code::CHAINING, Alert::UnknownCa),
        (code::WRONG_USAGE, Alert::UnsupportedCertificate),
        (code::WRONG_PURPOSE, Alert::UnsupportedCertificate),
        (code::EXPLICIT_DISTRUST, Alert::BadCertificate),
        (0x8000_4005, Alert::CertificateUnknown),
    ] {
        assert_eq!(decide::alert(code), alert);
    }
    assert!(decide::malformed(0x8009_310B) && decide::malformed(0x8009_3202));
    // Out of memory, twice, and access denied.
    for code in [0x8009_3106, 14, 5] {
        assert!(!decide::malformed(code));
    }
    assert_eq!(decide::wide("a.b"), Ok(vec![97, 46, 98, 0]));
    assert_eq!(decide::wide("::1").unwrap().len(), 4);
    for name in ["", "a.b.", "a\0b"] {
        assert!(decide::wide(name).is_err());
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
        Ok((&epoch, 0xD53E_8000, 0x019D_B1DE))
    );
    // 2026-01-01T00:00:00Z, 134116992000000000 ticks.
    let now = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(
        decide::filetime(Some(&now)),
        Ok((&now, 0x9281_0000, 0x01DC_7AB1))
    );
    assert_eq!(decide::filetime(None), Err(Alert::InternalError));
    assert_eq!(
        decide::filetime(Some(&Time::utc(1969, 1, 1, 0, 0, 0))),
        Err(Alert::InternalError)
    );
}

#[test]
fn system_rejections_read_the_same_everywhere() {
    for (here, there) in [
        (Error::UnknownIssuer, Alert::UnknownCa),
        (Error::CertificateExpired, Alert::CertificateExpired),
        (Error::CertificateRevoked, Alert::CertificateRevoked),
        (Error::BadCertificate, Alert::BadCertificate),
    ] {
        assert_eq!(here.certificate_rejection(), Some(there));
        let windows = Error::CertificateRejected(there);
        assert_eq!(windows.certificate_rejection(), Some(there));
    }
    let failed = Error::CertificateRejected(Alert::InternalError);
    assert!(!failed.is_certificate_error());
    for e in [failed, Error::HandshakeFailure] {
        assert_eq!(e.certificate_rejection(), None);
    }
}

/// Names for a CA and its intermediate. Windows may remember what it has seen,
/// so no two tests share one.
fn names() -> (alloc::string::String, alloc::string::String) {
    use crate::rng::RngCore;
    let mut id = [0; 8];
    OsRng.fill_bytes(&mut id);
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
    let config = crate::tls::Config::builder()
        .os_rng()
        .server_name("server.example")
        .roots(roots)
        .system_trust(&SystemTrust::new().unwrap())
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

/// What the machine says about a chain below a private root, through the same
/// `check` a handshake uses on Windows and the built-in verifier elsewhere.
fn ask(chain: &[Vec<u8>], name: &str, extras: &[&Certificate]) -> Result<(), Option<Alert>> {
    ask_exempting(chain, name, false, extras)
}

/// [`ask`], with or without the hostname exemption.
// The Windows and macOS arms unwrap inside a closure, where the lint does not
// look.
#[cfg_attr(
    not(any(windows, target_os = "macos")),
    expect(
        clippy::unwrap_in_result,
        reason = "The fixture anchors must load before the platform verdict is compared"
    )
)]
fn ask_exempting(
    chain: &[Vec<u8>],
    name: &str,
    exempt: bool,
    extras: &[&Certificate],
) -> Result<(), Option<Alert>> {
    let name = crate::tls::ReferenceName::parse(name).ok_or(None)?;
    let ders = extras.iter().map(|c| c.to_der().to_vec());
    #[cfg(windows)]
    {
        let extras: Vec<_> = ders.map(|d| Extra::parse(d).unwrap()).collect();
        super::windows::check(chain, &name, exempt, None, Some(&wall()), &extras).map_err(Some)
    }
    #[cfg(target_os = "macos")]
    {
        use crate::tls::{CertificateVerifier, PeerCertificates};
        let verifier = super::macos::Verifier(ders.map(|d| Extra::parse(d).unwrap()).collect());
        let now = wall();
        verifier
            .verify(&PeerCertificates {
                chain: &crate::tls::CertChain::new(chain.to_vec()).ok_or(None)?,
                server_name: Some(&name),
                verification: crate::tls::CertificateVerification::Unchecked,
                name_exempt: exempt,
                peer_is_server: true,
                stapled: Default::default(),
                verification_time: Some(&now),
            })
            .map_err(Some)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let trust = SystemTrust::with_extra_roots(ders).unwrap();
        let config = crate::tls::Config::builder()
            .system_trust(&trust)
            .build()
            .unwrap();
        let policy = config.server_policy().unwrap();
        if exempt {
            policy.verify_server_path(chain, &wall())
        } else {
            policy.verify_server_chain(chain, &name, &wall())
        }
        .map_err(|e| e.certificate_rejection())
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
    crate::tls::Config::builder()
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

#[cfg(windows)]
mod on_windows {
    use super::*;
    use crate::x509::OcspResponseBuilder;

    /// The response reaches CryptoAPI, which refuses on the strength of it.
    #[test]
    fn system_stapled_response() {
        let pki = Pki::new();
        let leaf = pki.leaf(&years(2024, 2044), oid::ID_KP_SERVER_AUTH);
        let chain = pki.chain(&leaf);
        let extras = [Extra::parse(pki.root.to_der().to_vec()).unwrap()];
        let now = wall();
        let until = Some(Time::utc(2044, 1, 1, 0, 0, 0));
        let sign = |b: OcspResponseBuilder| {
            b.sign(&CertSigner::Ecdsa(&pki.issuer))
                .unwrap()
                .to_der()
                .to_vec()
        };
        let revoked = sign(
            OcspResponseBuilder::revoked(
                &leaf,
                &pki.middle,
                now.clone(),
                until.clone(),
                now.clone(),
                None,
            )
            .unwrap(),
        );
        let at = wall();
        let check = |staple| {
            super::super::windows::check(
                &chain,
                &crate::tls::ReferenceName::parse("server.example").unwrap(),
                false,
                staple,
                Some(&at),
                &extras,
            )
        };
        assert_eq!(check(Some(&revoked)), Err(Alert::CertificateRevoked));
        // Windows may remember the answer for a serial number. This half only
        // shows that a good response does no harm: none would do as well.
        let leaf = pki.numbered_leaf(4, &years(2024, 2044), oid::ID_KP_SERVER_AUTH);
        let good = sign(OcspResponseBuilder::good(&leaf, &pki.middle, now, until).unwrap());
        let chain = pki.chain(&leaf);
        assert_eq!(
            super::super::windows::check(
                &chain,
                &crate::tls::ReferenceName::parse("server.example").unwrap(),
                false,
                Some(&good),
                Some(&at),
                &extras
            ),
            Ok(())
        );
    }

    /// Windows checks validity at the time it is given, not its own clock:
    /// a chain good today is refused at a time past its notAfter, and with
    /// no time at all nothing is asked.
    #[test]
    fn system_verification_time() {
        let pki = Pki::new();
        let chain = pki.chain(&pki.leaf(&years(2024, 2044), oid::ID_KP_SERVER_AUTH));
        let extras = [Extra::parse(pki.root.to_der().to_vec()).unwrap()];
        let at = |time: Option<&Time>| {
            super::super::windows::check(
                &chain,
                &crate::tls::ReferenceName::parse("server.example").unwrap(),
                false,
                None,
                time,
                &extras,
            )
        };
        assert_eq!(at(Some(&wall())), Ok(()));
        let later = Time::utc(2050, 1, 1, 0, 0, 0);
        // Windows picks which fault to name, as in `system_private_root`.
        assert!(at(Some(&later)).is_err());
        assert_eq!(at(None), Err(Alert::InternalError));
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
