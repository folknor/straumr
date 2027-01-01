//! The verifier against the x509-limbo corpus, which is not part of this repository:
//! `docs/test-environment.md` says where it is from. The other tests here are of the comparison
//! itself, with cases made up for them, and need no corpus.
#[path = "limbo/corpus.rs"]
mod corpus;
#[path = "limbo/judge.rs"]
mod judge;
#[path = "limbo/ledger.rs"]
mod ledger;
#[path = "limbo/run.rs"]
mod run;

use corpus::{Expected, PIN, hex, instant};
use judge::{Ledger, Refusal, Report, compare, input};
use run::{Cause, Input};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use straumr_base::entropy::OsRng;
use straumr_crypto::{
    der,
    ec::{CurveId, EcdsaPrivateKey},
    hash::sha256,
};
use straumr_pki::{
    x509::{CertSigner, DistinguishedName, GeneralName, KeyUsageBits, Time, extension, oid},
    {CertificateReason, PathLimit, StoreError},
};

fn supplied() -> Vec<u8> {
    #[cfg(not(feature = "public-suffix"))]
    panic!("x509-limbo comparisons require the public-suffix feature");
    #[cfg(feature = "public-suffix")]
    std::fs::read(straumr_test_support::limbo_json()).unwrap()
}

fn pinned_instant() -> Time {
    instant(PIN.instant).unwrap()
}

/// `label` says what was compared, so that no output passes for that of another comparison.
fn run_corpus(label: &str, bytes: &[u8], digest: &str, clock: &Time) {
    std::eprintln!("{label}, SHA-256 {digest}, cases without a time at {clock}");
    let entries = corpus::read(bytes)
        .unwrap_or_else(|problems| panic!("{label}: unsupported cases:\n{}", problems.join("\n")));
    let report = compare(&entries, clock, &ledger::pinned());
    std::eprintln!("{label}: {}", report.summary);
    assert!(
        report.findings.is_empty(),
        "{label}: {} findings:\n{}",
        report.findings.len(),
        report.findings.join("\n")
    );
}

#[test]
#[ignore = "requires the external x509-limbo corpus"]
fn compare_limbo() {
    let bytes = supplied();
    let digest = PIN.check(&bytes).unwrap_or_else(|error| panic!("{error}"));
    run_corpus("the pinned corpus", &bytes, &digest, &pinned_instant());
}

/// What another revision would change. It is no evidence for a release.
#[test]
#[ignore = "requires the external x509-limbo corpus, of any revision"]
fn limbo_unpinned() {
    let bytes = supplied();
    let digest = hex(&sha256(&bytes));
    run_corpus(
        "UNPINNED corpus, no evidence for a release",
        &bytes,
        &digest,
        &pinned_instant(),
    );
}

/// Whether the answers still hold today. The date is that of this machine.
#[test]
#[ignore = "requires the external x509-limbo corpus"]
fn limbo_live() {
    let bytes = supplied();
    let digest = PIN.check(&bytes).unwrap_or_else(|error| panic!("{error}"));
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = Time::from_unix(now.expect("the clock is after 1970").as_secs());
    run_corpus(
        "the pinned corpus at the PRESENT TIME, no evidence for a release",
        &bytes,
        &digest,
        &now,
    );
}

#[test]
fn the_documents_name_the_pinned_corpus() {
    let docs = include_str!("../../../docs/test-environment.md");
    assert!(docs.contains(&format!("[limbo.json]({})", PIN.url())));
    assert_eq!(docs.matches("/C2SP/x509-limbo/").count(), 1);
    let notice = include_str!("../NOTICE").replace("\r\n", "\n");
    let source = format!(
        "\nhttps://github.com/C2SP/x509-limbo\ncommit {}, ",
        PIN.revision
    );
    assert!(notice.contains(&source));
    assert_eq!(notice.matches("C2SP/x509-limbo").count(), 1);
}

/// What a run needs the corpus for is held to it there. This much shows without it.
#[test]
fn the_ledgers_fit_together() {
    let ledger = ledger::pinned();
    let once = |ids: Vec<&str>| {
        let all: std::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(all.len(), ids.len(), "{ids:?}");
    };
    once(ledger.policy.iter().map(|(id, _)| *id).collect());
    once(ledger.depths.iter().map(|(id, _)| *id).collect());
    once(ledger.answers.iter().map(|(id, _)| *id).collect());
    for (index, row) in ledger.inputs.iter().enumerate() {
        assert!(!ledger.inputs[..index].contains(row), "{row:?}");
    }
    for (index, (count, refusal)) in ledger.census.iter().enumerate() {
        let twice = ledger.census[..index].iter().any(|(_, row)| row == refusal);
        assert!(*count > 0 && !twice, "{refusal:?}");
    }
    let answer = |id| {
        let mut rows = ledger.answers.iter();
        rows.find(|(known, _)| *known == id)
            .map(|(_, answer)| answer)
    };
    for (id, verdict) in &ledger.policy {
        match verdict {
            // We refuse it for a reason of our own, so that reason is part of the row.
            Expected::Failure => assert!(matches!(answer(*id), Some(Some(_))), "{id}"),
            Expected::Success => assert!(!matches!(answer(*id), Some(Some(_))), "{id}"),
        }
    }
    for (id, refusal) in &ledger.answers {
        let Some(refusal) = refusal else { continue };
        let counted = ledger.census.iter().find(|(_, row)| row == refusal);
        let rows = ledger.answers.iter();
        let rows = rows
            .filter(|(_, row)| row.as_ref() == Some(refusal))
            .count();
        assert!(counted.is_some_and(|(count, _)| *count >= rows), "{id}");
    }
}

#[test]
fn only_the_pinned_bytes_are_the_pinned_corpus() {
    let error = PIN.check(b"{}").unwrap_err();
    assert!(error.contains(PIN.sha256) && error.contains(PIN.revision));
    assert!(error.contains("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"));
    let pin = corpus::Pin {
        sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        ..PIN
    };
    assert_eq!(pin.check(b"{}").as_deref(), Ok(pin.sha256));
}

/// A server and a client under one root.
struct Fixture {
    root: String,
    server: String,
    client: String,
}

const MAIL: &str = "folk@example.com";

impl Fixture {
    fn new() -> Self {
        let key = || EcdsaPrivateKey::try_generate(CurveId::P384, &mut OsRng).unwrap();
        let ca = key();
        let ca = CertSigner::Ecdsa(&ca);
        let name = DistinguishedName::common_name;
        let root = Issuer::self_signed(
            ca,
            Profile::from_extensions(
                &name("Root"),
                &ca.public_key(),
                &straumr_pki::x509::Validity::new(
                    Time::from_unix(straumr_test_support::VALID_FROM),
                    Time::from_unix(straumr_test_support::VALID_UNTIL),
                )
                .unwrap(),
                1,
                &[
                    extension::basic_constraints(straumr_pki::x509::DeclaredRole::Ca {
                        path_len: None,
                    }),
                    extension::key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
                ],
            ),
        );
        let root = root.unwrap();
        let leaf = |serial, purpose, san| {
            let leaf =
                Issuer::from_certificate(&root, ca)
                    .unwrap()
                    .issue(Profile::from_extensions(
                        &name("Leaf"),
                        &CertSigner::Ecdsa(&key()).public_key(),
                        &straumr_pki::x509::Validity::new(
                            Time::from_unix(straumr_test_support::VALID_FROM),
                            Time::from_unix(straumr_test_support::VALID_UNTIL),
                        )
                        .unwrap(),
                        serial,
                        &[
                            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                            extension::extended_key_usage(&[purpose]).unwrap(),
                            extension::subject_alt_name(&[san]).unwrap(),
                        ],
                    ));
            leaf.unwrap().to_pem()
        };
        let host = GeneralName::dns("example.com").unwrap();
        Self {
            root: root.to_pem(),
            server: leaf(2, oid::ID_KP_SERVER_AUTH, host),
            client: leaf(3, oid::ID_KP_CLIENT_AUTH, GeneralName::email(MAIL).unwrap()),
        }
    }

    /// A case that the verifier and the corpus both accept, with every member it has to have.
    fn of_server(&self) -> Value {
        json!({
            "id": "made::up",
            "conflicts_with": [],
            "features": [],
            "importance": "undetermined",
            "description": "A sound chain",
            "validation_kind": "SERVER",
            "trusted_certs": [self.root],
            "untrusted_intermediates": [],
            "peer_certificate": self.server,
            "peer_certificate_key": null,
            "validation_time": null,
            "signature_algorithms": [],
            "key_usage": [],
            "extended_key_usage": [],
            "expected_result": "SUCCESS",
            "expected_peer_name": {"kind": "DNS", "value": "example.com"},
            "expected_peer_names": [],
            "max_chain_depth": null,
            "crls": [],
        })
    }

    fn of_client(&self) -> Value {
        with(
            self.of_server(),
            &[
                ("validation_kind", json!("CLIENT")),
                ("peer_certificate", json!(self.client)),
                ("expected_peer_name", Value::Null),
                (
                    "expected_peer_names",
                    json!([{"kind": "RFC822", "value": MAIL}]),
                ),
                ("extended_key_usage", json!(["clientAuth"])),
            ],
        )
    }
}

fn with(mut case: Value, members: &[(&str, Value)]) -> Value {
    for (member, value) in members {
        case[*member] = value.clone();
    }
    case
}

fn document(cases: &[Value]) -> String {
    json!({"version": 1, "testcases": cases}).to_string()
}

/// What is wrong with one case.
fn problem(text: &str) -> String {
    match corpus::read(text.as_bytes()) {
        Ok(_) => panic!("accepted: {text}"),
        Err(problems) => problems.join("\n"),
    }
}

/// The rows of a corpus without exceptions.
fn no_exceptions() -> Ledger<'static> {
    Ledger {
        policy: Vec::new(),
        inputs: Vec::new(),
        depths: Vec::new(),
        answers: Vec::new(),
        census: Vec::new(),
        // Of nothing.
        excepted: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
}

/// Without the finding on the fingerprint of the cases with rows, which has a test of its own.
fn report(cases: &[Value], ledger: &Ledger<'_>) -> Report {
    let text = document(cases);
    let entries = corpus::read(text.as_bytes()).unwrap();
    let mut report = compare(&entries, &pinned_instant(), ledger);
    let findings = &mut report.findings;
    findings.retain(|finding| !finding.starts_with("the cases that have rows"));
    report
}

#[track_caller]
fn finds(case: &Value, ledger: &Ledger<'_>, expected: &[&str]) {
    let found = report(std::slice::from_ref(case), ledger).findings;
    let alike = found.iter().zip(expected);
    assert!(
        found.len() == expected.len() && { alike }.all(|(found, part)| found.contains(part)),
        "{found:#?} instead of {expected:#?}"
    );
}

#[test]
fn a_case_has_every_member_in_its_own_type() {
    let fixture = Fixture::new();
    let sound = fixture.of_server();
    assert_eq!(
        corpus::read(document(std::slice::from_ref(&sound)).as_bytes()).map(|c| c.len()),
        Ok(1)
    );
    for member in sound.as_object().unwrap().keys() {
        let mut missing = sound.clone();
        missing.as_object_mut().unwrap().remove(member);
        let said = problem(&document(&[missing]));
        assert!(
            said.contains(&format!("missing field `{member}`")),
            "{said}"
        );
        // No member is a list of numbers, or a boolean.
        for mistyped in [json!([1]), json!(true)] {
            let said = problem(&document(&[with(sound.clone(), &[(member, mistyped)])]));
            assert!(
                said.starts_with("case 0, ") && said.contains("invalid type"),
                "{said}"
            );
        }
        // Only these can be null.
        let null = document(&[with(sound.clone(), &[(member, Value::Null)])]);
        let nullable = [
            "peer_certificate_key",
            "validation_time",
            "expected_peer_name",
            "max_chain_depth",
        ];
        assert_eq!(
            corpus::read(null.as_bytes()).is_ok(),
            nullable.contains(&member.as_str()),
            "{member}"
        );
    }
    let said = problem(&document(&[with(sound, &[("new_member", Value::Null)])]));
    assert!(
        said.contains("made::up") && said.contains("unknown field `new_member`"),
        "{said}"
    );
}

/// Serde alone lets a list pass for an object and an object for a word.
#[test]
fn json_that_only_looks_like_a_case_is_refused() {
    let sound = Fixture::new().of_server();
    let values = |object: &Value| object.as_object().unwrap().values().cloned().collect();
    let positional = |object| Value::Array(values(object));
    let name = json!(["DNS", "example.com"]);
    for (case, why) in [
        (positional(&sound), "expected an object"),
        (
            with(sound.clone(), &[("expected_peer_name", name)]),
            "expected an object",
        ),
        (
            with(
                sound.clone(),
                &[("expected_result", json!({"SUCCESS": null}))],
            ),
            "expected a string",
        ),
        (
            with(sound.clone(), &[("peer_certificate_key", json!({}))]),
            "expected a string",
        ),
    ] {
        let said = problem(&document(&[case]));
        assert!(said.contains(why), "{said}");
    }
    let envelope = format!("[1, [{sound}]]");
    assert!(problem(&envelope).contains("expected an object"));

    let text = document(&[sound]);
    for (once, twice) in [
        (
            r#""expected_result":"SUCCESS""#,
            r#""expected_result":"FAILURE","expected_result":"SUCCESS""#,
        ),
        (r#""kind":"DNS""#, r#""kind":"IP","kind":"DNS""#),
        (r#""version":1"#, r#""version":1,"version":1"#),
        (r#""id":"made::up""#, r#""id":"made::up","id":"other""#),
    ] {
        assert!(text.contains(once), "{once}");
        let said = problem(&text.replace(once, twice));
        assert!(said.contains("duplicate field"), "{said}");
    }
}

#[test]
fn what_the_comparison_cannot_ask_is_refused_by_id() {
    let fixture = Fixture::new();
    let (server, client) = (fixture.of_server(), fixture.of_client());
    let name = |kind: &str, value: &str| json!({"kind": kind, "value": value});
    for (case, member, value, why) in [
        (&server, "validation_kind", json!("PEER"), "is no Kind"),
        (
            &server,
            "expected_result",
            json!("success"),
            "is no Expected",
        ),
        (
            &server,
            "expected_result",
            json!("SKIPPED"),
            "is no Expected",
        ),
        (
            &server,
            "expected_peer_name",
            name("URI", "x"),
            "is no NameKind",
        ),
        (
            &server,
            "expected_peer_name",
            name("IP", "example.com"),
            "is no Ip",
        ),
        (
            &server,
            "expected_peer_name",
            name("DNS", "::1"),
            "is no Dns",
        ),
        (
            &server,
            "expected_peer_name",
            name("RFC822", MAIL),
            "asked of a server",
        ),
        (
            &server,
            "expected_peer_names",
            json!([name("DNS", "x")]),
            "asked of a server",
        ),
        (
            &client,
            "expected_peer_name",
            name("DNS", "x"),
            "asked of a client",
        ),
        (
            &client,
            "expected_peer_names",
            json!([name("DNS", "x")]),
            "asked of a client",
        ),
        (
            &server,
            "signature_algorithms",
            json!(["ED25519"]),
            "is not supported",
        ),
        (
            &server,
            "key_usage",
            json!(["keyAgreement"]),
            "is not supported",
        ),
        (
            &server,
            "key_usage",
            json!(["digitalSignature", "digitalSignature"]),
            "is not supported",
        ),
        (
            &server,
            "extended_key_usage",
            json!(["clientAuth"]),
            "is not supported",
        ),
        (
            &client,
            "extended_key_usage",
            json!(["serverAuth"]),
            "is not supported",
        ),
        (
            &server,
            "validation_time",
            json!("tomorrow"),
            "is no UTC time",
        ),
    ] {
        // The case after it is sound, and does not hide it.
        let bad = with(case.clone(), &[(member, value)]);
        let said = problem(&document(&[
            bad,
            with(server.clone(), &[("id", json!("another"))]),
        ]));
        assert!(
            said.starts_with("case 0, made::up: ") && said.contains(why),
            "{said}"
        );
    }
    let twice = problem(&document(&[server.clone(), client]));
    assert_eq!(twice, "case 1, made::up: the ID is taken");
    let version = json!({"version": 2, "testcases": [server]}).to_string();
    assert_eq!(problem(&version), "version 2 is not 1");
}

#[test]
fn the_times_of_the_corpus_are_read_in_full() {
    let time = Time::utc_checked(2024, 3, 1, 23, 59, 58).expect("valid fixture date");
    for text in [
        "2024-03-01T23:59:58+00:00",
        "2024-03-01T23:59:58.000+00:00",
        "2024-03-01T23:59:58.999+00:00",
    ] {
        assert_eq!(instant(text), Ok(time), "{text}");
    }
    for text in [
        "",
        "+00:00",
        "2024-03-01",
        "2024-03-01T23:59:58",
        "2024-03-01T23:59:58Z",
        "2024-03-01T23:59:58+01:00",
        "2024-03-01 23:59:58+00:00",
        "2024-03-01T23:59:58.+00:00",
        "2024-03-01T23:59:58.99+00:00",
        "2024-03-01T23:59:58.9x9+00:00",
        "2024-03-01T23:59:58,999+00:00",
        "2024-03-01T23:59:58junk+00:00",
        "2024-3-001T23:59:58+00:00",
        "2024-02-30T00:00:00+00:00",
        "2024-03-01T24:00:00+00:00",
        "2024-03-01T23:59:60+00:00",
        "0000-03-01T23:59:58+00:00",
        "2024-03-01T23:59:5\u{e9}+00:00",
    ] {
        assert!(instant(text).is_err(), "{text}");
    }
}

/// The time of the case counts, and only without one the clock does.
#[test]
fn a_case_is_judged_at_its_own_time() {
    let sound = Fixture::new().of_server();
    let (valid, late) = ("2027-01-01T00:00:00+00:00", "2050-01-01T00:00:00+00:00");
    for (own, clock, expired) in [
        (None, valid, false),
        (None, late, true),
        (Some(valid), late, false),
        (Some(late), valid, true),
    ] {
        let result = if expired { "FAILURE" } else { "SUCCESS" };
        let case = with(
            sound.clone(),
            &[
                ("validation_time", json!(own)),
                ("expected_result", json!(result)),
            ],
        );
        let mut known = no_exceptions();
        if expired {
            known.census = vec![(1, (CertificateReason::Expired, Some(0)))];
        }
        let text = document(&[case]);
        let entries = corpus::read(text.as_bytes()).unwrap();
        let report = compare(&entries, &instant(clock).unwrap(), &known);
        assert_eq!(report.findings, [""; 0], "{own:?} {clock}");
    }
}

/// An ID stands for one line of a report and one row of a ledger.
#[test]
fn a_case_has_an_id_of_the_corpus() {
    let sound = Fixture::new().of_server();
    for (id, usable) in [
        ("webpki::san::exact-dns-san", true),
        ("cve::cve-2024-0567", true),
        ("online::s3.amazonaws.com", true),
        ("", false),
        ("a", false),
        ("made::", false),
        ("made:up", false),
        ("made up", false),
        ("made::up\n", false),
        ("made::1up", false),
    ] {
        let text = document(&[with(sound.clone(), &[("id", json!(id))])]);
        assert_eq!(corpus::read(text.as_bytes()).is_ok(), usable, "{id:?}");
    }
}

/// The point of the ledgers: that a case ends in a refusal, and ought to, is not enough.
#[test]
fn an_input_that_cannot_be_read_is_no_agreement() {
    let fixture = Fixture::new();
    let (server, client) = (fixture.of_server(), fixture.of_client());
    let failure = |case: &Value, member, value| {
        with(
            case.clone(),
            &[("expected_result", json!("FAILURE")), (member, value)],
        )
    };
    let junk = json!(["junk"]);
    let name = json!({"kind": "DNS", "value": "xn--a--a"});
    for (case, what) in [
        (failure(&server, "peer_certificate", json!("junk")), "Peer"),
        (
            failure(&server, "untrusted_intermediates", junk.clone()),
            "Intermediate(0)",
        ),
        (failure(&server, "crls", junk.clone()), "Crl(0)"),
        (failure(&server, "expected_peer_name", name), "Name"),
        (failure(&client, "peer_certificate", json!("junk")), "Peer"),
    ] {
        finds(&case, &no_exceptions(), &[what]);
    }
    // Known failures do not hide a new one, and whoever could not ask has no verdict.
    let pem = Cause::Pem(der::Error::Pem(der::PemError::NoBlock));
    let mut known = no_exceptions();
    known.inputs = vec![input("made::up", Input::Peer, pem.clone())];
    let case = failure(&server, "peer_certificate", json!("junk"));
    finds(&case, &known, &[]);
    finds(
        &with(case.clone(), &[("crls", junk.clone())]),
        &known,
        &["Crl(0)"],
    );
    let success = with(case, &[("expected_result", json!("SUCCESS"))]);
    finds(&success, &known, &["could not be asked"]);
    // The place counts as well as the cause.
    known.inputs = vec![input("made::up", Input::Intermediate(0), pem)];
    finds(
        &failure(&server, "peer_certificate", json!("junk")),
        &known,
        &["Peer", "no case meets the row"],
    );
}

#[test]
fn a_refused_root_leaves_the_others() {
    let fixture = Fixture::new();
    let case = with(
        fixture.of_server(),
        &[("trusted_certs", json!([fixture.root, "junk"]))],
    );
    finds(&case, &no_exceptions(), &["Root(1)"]);
    let junk = StoreError::Certificate(straumr_pki::x509::Error::Der(der::Error::Pem(
        der::PemError::NoBlock,
    )));
    let mut known = no_exceptions();
    known.inputs = vec![input(
        "made::up",
        Input::Root(1),
        Cause::Store(junk.clone()),
    )];
    finds(&case, &known, &[]);

    // With no root left the verifier is asked all the same, and refuses.
    known.inputs = vec![input("made::up", Input::Root(0), Cause::Store(junk))];
    known.census = vec![(1, (CertificateReason::UnknownIssuer, Some(0)))];
    let rootless = with(
        case,
        &[
            ("trusted_certs", json!(["junk"])),
            ("expected_result", json!("FAILURE")),
        ],
    );
    let judged = report(std::slice::from_ref(&rootless), &known);
    assert_eq!(judged.findings, [""; 0]);
    assert!(
        judged.summary.contains(" 1 judged without"),
        "{}",
        judged.summary
    );

    // Unless something else is missing: then it is not judged at all.
    let pem = Cause::Pem(der::Error::Pem(der::PemError::NoBlock));
    known.inputs.push(input("made::up", Input::Peer, pem));
    known.census.clear();
    let blocked = with(rootless, &[("peer_certificate", json!("junk"))]);
    let blocked = report(&[blocked], &known);
    assert_eq!(blocked.findings, [""; 0]);
    assert!(
        blocked.summary.contains(" 1 not put to") && blocked.summary.contains(" 0 judged without"),
        "{}",
        blocked.summary
    );
}

#[test]
fn the_mail_addresses_of_a_client_are_looked_at_after_the_chain() {
    let client = Fixture::new().of_client();
    finds(&client, &no_exceptions(), &[]);
    let name = |mail| json!({"kind": "RFC822", "value": mail});
    let both = json!([name(MAIL), name("other@example.com")]);
    let both = with(client.clone(), &[("expected_peer_names", both)]);
    finds(&both, &no_exceptions(), &[r#"["other@example.com"]"#]);
    let other = json!([{"kind": "RFC822", "value": "other@example.com"}]);
    let other = with(client, &[("expected_peer_names", other)]);
    finds(&other, &no_exceptions(), &["it does not certify"]);
    // The verifier did accept it, and no address that is missing makes that a refusal.
    finds(
        &with(other.clone(), &[("expected_result", json!("FAILURE"))]),
        &no_exceptions(),
        &["it does not certify", "Success instead of Failure"],
    );
    // If the chain is refused, nobody asks.
    let expired = with(
        other,
        &[
            ("expected_result", json!("FAILURE")),
            ("validation_time", json!("2050-01-01T00:00:00+00:00")),
        ],
    );
    let known = Ledger {
        census: vec![(1, (CertificateReason::Expired, Some(0)))],
        ..no_exceptions()
    };
    finds(&expired, &known, &[]);
}

/// A verdict alone would let one refusal stand in for another.
#[test]
fn a_refusal_is_held_to_its_reason() {
    let mismatch = || (CertificateReason::NameMismatch, Some(0));
    let case = with(
        Fixture::new().of_server(),
        &[
            ("expected_result", json!("FAILURE")),
            (
                "expected_peer_name",
                json!({"kind": "DNS", "value": "other.example"}),
            ),
        ],
    );
    let ledger = |census: &[(usize, Refusal)], answer: Option<Refusal>| Ledger {
        census: census.to_vec(),
        answers: answer
            .into_iter()
            .map(|row| ("made::up", Some(row)))
            .collect(),
        ..no_exceptions()
    };
    finds(&case, &ledger(&[(1, mismatch())], None), &[]);
    finds(&case, &ledger(&[(1, mismatch())], Some(mismatch())), &[]);
    finds(
        &case,
        &ledger(&[(2, mismatch())], None),
        &["1 instead of 2"],
    );
    let expired = (CertificateReason::Expired, Some(0));
    finds(
        &case,
        &ledger(&[(1, expired.clone())], None),
        &["none any more is", "1 instead of 0"],
    );
    for other in [expired, (CertificateReason::NameMismatch, Some(1))] {
        finds(
            &case,
            &ledger(&[(1, mismatch())], Some(other)),
            &["another answer", "no case meets the row"],
        );
    }
    let accepts = Ledger {
        answers: vec![("made::up", None)],
        ..ledger(&[(1, mismatch())], None)
    };
    finds(
        &case,
        &accepts,
        &["another answer", "no case meets the row"],
    );
}

/// To give up is not to refuse, also where a refusal is right.
#[test]
fn a_verifier_that_gives_up_needs_a_row() {
    let fixture = Fixture::new();
    let many = vec![fixture.root.clone(); 200];
    let case = with(
        fixture.of_server(),
        &[
            ("untrusted_intermediates", json!(many)),
            ("expected_result", json!("FAILURE")),
        ],
    );
    let limit = || {
        let reason = CertificateReason::Limit(PathLimit::CertificateCount);
        (reason, None)
    };
    let mut known = no_exceptions();
    known.census = vec![(1, limit())];
    finds(&case, &known, &["no answer to the case"]);
    known.answers = vec![("made::up", Some(limit()))];
    finds(&case, &known, &[]);

    use straumr_pki::x509::{Error, ParseLimit};
    let parse =
        CertificateReason::Malformed(Some(Error::LimitExceeded(ParseLimit::CertificatePolicies)));
    let nested = |reason| CertificateReason::RejectedIssuerCandidate(Box::new(reason));
    for (reason, gave_up) in [
        (parse.clone(), true),
        (nested(parse), true),
        (
            CertificateReason::Malformed(Some(Error::ExtensionLimit(
                straumr_pki::x509::fault::ExtensionsField::Certificate,
                64,
            ))),
            true,
        ),
        (
            CertificateReason::Malformed(Some(Error::DocumentLimit(
                straumr_pki::x509::DocumentLimit::DerBytes(1),
            ))),
            true,
        ),
        (CertificateReason::PathDepth, true),
        (CertificateReason::Malformed(None), true),
        (nested(CertificateReason::NotCa), false),
        (CertificateReason::Expired, false),
    ] {
        assert_eq!(run::is_no_answer(&reason), gave_up, "{reason:?}");
    }
}

#[test]
fn rows_are_met_once_and_by_the_case_they_were_written_for() {
    let sound = Fixture::new().of_server();
    let deep = with(sound.clone(), &[("max_chain_depth", json!(1))]);
    finds(&deep, &no_exceptions(), &["asks for a depth of 1"]);
    let depths = |depths: &[(&'static str, u64)]| Ledger {
        depths: depths.to_vec(),
        ..no_exceptions()
    };
    finds(&deep, &depths(&[("made::up", 1)]), &[]);
    finds(
        &deep,
        &depths(&[("made::up", 1), ("made::up", 1)]),
        &["is there twice", "no case meets the row"],
    );
    finds(
        &sound,
        &depths(&[("made::up", 1)]),
        &["no case meets the row"],
    );
    let policy = |verdict| Ledger {
        policy: vec![("made::up", verdict)],
        ..no_exceptions()
    };
    finds(
        &sound,
        &policy(Expected::Success),
        &["no case meets the row"],
    );
    let wrong = with(sound, &[("expected_result", json!("FAILURE"))]);
    finds(&wrong, &no_exceptions(), &["Success instead of Failure"]);
    finds(&wrong, &policy(Expected::Success), &[]);
    finds(
        &wrong,
        &policy(Expected::Failure),
        &["Success instead of Failure", "no case meets the row"],
    );

    // A row is for its own case, however alike another one is.
    let other = with(deep.clone(), &[("id", json!("made::other"))]);
    let two = with(deep.clone(), &[("max_chain_depth", json!(2))]);
    let right = [("made::up", 2), ("made::other", 1)];
    let cases = [two, other];
    assert_eq!(report(&cases, &depths(&right)).findings, [""; 0]);
    let swapped = [("made::up", 1), ("made::other", 2)];
    assert_eq!(report(&cases, &depths(&swapped)).findings.len(), 4);

    // A case that the verifier did not get has no verdict that a row could explain.
    let blocked = with(wrong, &[("peer_certificate", json!("junk"))]);
    finds(
        &blocked,
        &policy(Expected::Failure),
        &["an input is refused", "no case meets the row"],
    );
}

/// The text of a case is part of what its rows are about, whichever ledger they are in.
#[test]
fn a_row_goes_with_the_text_of_its_case() {
    let sound = Fixture::new().of_server();
    let text = document(std::slice::from_ref(&sound));
    let digest = hex(&sha256(format!("{sound}\n").as_bytes()));
    let known = || Ledger {
        excepted: &digest,
        ..no_exceptions()
    };
    let expired = (CertificateReason::Expired, Some(0));
    let reads_again = |text: &str, ledger: &Ledger<'_>| {
        let entries = corpus::read(text.as_bytes()).unwrap();
        let findings = compare(&entries, &pinned_instant(), ledger).findings;
        findings.iter().any(|one| one.contains("Read them again"))
    };
    for ledger in [
        Ledger {
            policy: vec![("made::up", Expected::Success)],
            ..known()
        },
        Ledger {
            inputs: vec![input("made::up", Input::Name, Cause::Name)],
            ..known()
        },
        Ledger {
            depths: vec![("made::up", 1)],
            ..known()
        },
        Ledger {
            answers: vec![("made::up", Some(expired))],
            ..known()
        },
    ] {
        assert!(!reads_again(&text, &ledger));
        let changed = text.replace("A sound chain", "Another chain");
        assert!(reads_again(&changed, &ledger));
    }
    assert!(!reads_again(&text, &no_exceptions()));
}

use straumr_pki::issue::{Issuer, Profile};
