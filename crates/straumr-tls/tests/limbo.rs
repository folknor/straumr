//! Offline x509-limbo comparison. Supply a local copy of limbo.json.
use serde_json::Value;
use std::collections::BTreeMap;
use straumr_crypto::der::pem_decode;
use straumr_tls::{
    signature_registry::{AlgorithmId, SignaturePolicy},
    tls::{
        CertificatePolicy, CertificateReason, CrlStore, Error, ReferenceName, RootCertStore,
        StoreError,
    },
    x509::{Certificate, CrlError, KeyUsageBit, Time},
};

/// Every root and CRL of the corpus that a store refuses to load: the case,
/// the input and the reason. A case whose input was refused says nothing
/// about the checks behind it, so a loader that began refusing more would
/// pass for a verifier that rejects well. Pinned in both directions, like the
/// verdicts in `limbo-policy.txt`.
const REFUSED: &[(&str, &str, &str)] = &[
    ("rfc5280::aki::critical-aki", "root 0", "critical 2.5.29.35"),
    (
        "rfc5280::crl::crlnumber-critical",
        "crl 0",
        "Crl(Invalid(Malformed(CriticalCrlNumber)))",
    ),
    (
        "rfc5280::crl::crl-unknown-critical-extension",
        "crl 0",
        "list extension 1.3.6.1.4.1.55738.666.1",
    ),
    (
        "rfc5280::crl::entry-unknown-critical-extension",
        "crl 0",
        "entry extension 1.3.6.1.4.1.55738.666.1",
    ),
    (
        "rfc5280::nc::invalid-ipv4-address",
        "root 0",
        "Certificate(Malformed(Constraint(Permitted, Mask)))",
    ),
    (
        "rfc5280::nc::invalid-ipv6-address",
        "root 0",
        "Certificate(Malformed(Constraint(Permitted, Mask)))",
    ),
    (
        "rfc5280::serial::negative",
        "root 0",
        "Certificate(Der(Malformed))",
    ),
    ("rfc5280::ski::critical-ski", "root 0", "critical 2.5.29.14"),
    (
        "rfc5280::ca-empty-subject",
        "root 0",
        "Certificate(Malformed(EmptySubject))",
    ),
    (
        "rfc5280::unknown-critical-extension-root",
        "root 0",
        "critical 1.3.6.1.4.1.55738.666.1",
    ),
    (
        "rfc5280::unknown-critical-extension-unrelated-root",
        "root 1",
        "critical 1.3.6.1.4.1.55738.666.1",
    ),
    (
        "rfc5280::root-inconsistent-ca-extensions",
        "root 0",
        "Certificate(Malformed(KeyUsageEmpty))",
    ),
    (
        "webpki::crl::crl-duplicate-revoked-serial",
        "crl 0",
        "Crl(Invalid(Malformed(CrlDuplicateSerial)))",
    ),
    (
        "webpki::explicit-curve",
        "root 0",
        "Certificate(UnsupportedAlgorithm)",
    ),
    (
        "webpki::forbidden-p192-root",
        "root 0",
        "Certificate(UnsupportedAlgorithm)",
    ),
    (
        "webpki::forbidden-dsa-root",
        "root 0",
        "Certificate(UnsupportedAlgorithm)",
    ),
];

fn refusal(error: &StoreError) -> String {
    match error {
        // Its `Debug` leaves the identifier out.
        StoreError::UnsupportedCritical(extension) => format!("critical {}", extension.oid()),
        StoreError::Crl(CrlError::UnsupportedExtension(extension)) => {
            format!("list extension {}", extension.oid())
        }
        StoreError::Crl(CrlError::UnsupportedEntryExtension(extension)) => {
            format!("entry extension {}", extension.oid())
        }
        error => format!("{error:?}"),
    }
}

/// What fails before, or besides, the verification of the chain.
fn bad() -> Error {
    Error::Certificate(CertificateReason::Malformed(None).into())
}

fn validate(t: &Value, refused: &mut Vec<(String, String, String)>) -> Result<(), Error> {
    let mut refuse = |input: String, error: &StoreError| {
        refused.push((t["id"].as_str().unwrap().into(), input, refusal(error)));
    };
    // The bundled and the installed roots load this way too: a refused root
    // is left out, and the chain is judged on the others.
    let mut roots = RootCertStore::new();
    for (index, a) in t["trusted_certs"].as_array().unwrap().iter().enumerate() {
        if let Err(error) = roots.add_pem(a.as_str().unwrap()) {
            refuse(format!("root {index}"), &error);
        }
    }
    // Going on without a CRL would accept what it revokes.
    let mut complete = true;
    let mut crls = CrlStore::new();
    for (index, c) in t["crls"].as_array().unwrap().iter().enumerate() {
        if let Err(error) = crls.add_pem(c.as_str().unwrap()) {
            refuse(format!("crl {index}"), &error);
            complete = false;
        }
    }
    if !complete {
        return Err(bad());
    }
    let der = |c: &Value| pem_decode(c.as_str().unwrap(), "CERTIFICATE").map_err(|_| bad());
    let mut chain = vec![der(&t["peer_certificate"])?];
    for c in t["untrusted_intermediates"].as_array().unwrap() {
        chain.push(der(c)?);
    }
    let pinned = t["validation_time"].as_str().map(|s| {
        assert!(s.ends_with("+00:00"));
        let mut parts = s[..19].split(['-', 'T', ':']);
        let year = parts.next().unwrap().parse().unwrap();
        let mut part = || parts.next().unwrap().parse().unwrap();
        Time::utc_checked(year, part(), part(), part(), part(), part()).unwrap()
    });
    let server = t["validation_kind"] == "SERVER";
    let time = pinned.unwrap_or_else(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        Time::from_unix(now.unwrap().as_secs())
    });
    // Offline path validation also exercises RFC 9881. TLS profiles have their own lists.
    let signatures = SignaturePolicy::modern()
        .permit(AlgorithmId::MlDsa44)
        .permit(AlgorithmId::MlDsa65)
        .permit(AlgorithmId::MlDsa87);
    let policy = CertificatePolicy::new(roots)
        .with_crls(crls)
        .with_signature_policy(signatures);
    let name = t["expected_peer_name"]["value"].as_str();
    if let Some(name) = name
        && (t["expected_peer_name"]["kind"] == "IP") != name.parse::<core::net::IpAddr>().is_ok()
    {
        return Err(bad());
    }
    if server {
        if let Some(name) = name {
            policy.verify_server_chain(
                &chain,
                &ReferenceName::parse(name).ok_or_else(bad)?,
                &time,
            )?;
        } else {
            policy.verify_server_path(&chain, &time)?;
        }
    } else {
        policy.verify_client_chain(&chain, &time)?;
    }
    let leaf = Certificate::parse_der(&chain[0]).map_err(|_| bad())?;
    if !server {
        let emails = leaf.subject_alt_emails().map_err(|_| bad())?;
        for n in t["expected_peer_names"].as_array().unwrap() {
            if n["kind"] != "RFC822" || !emails.iter().any(|e| n["value"] == *e) {
                return Err(bad());
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the external x509-limbo corpus"]
fn compare_limbo() {
    let data = std::fs::read(straumr_test_support::limbo_json()).unwrap();
    let json: Value = serde_json::from_slice(&data).unwrap();
    // Pin every disagreement in both directions. A resolved discrepancy
    // also requires review, so stale exceptions cannot accumulate.
    let mut known = BTreeMap::new();
    for (index, line) in include_str!("limbo-policy.txt").lines().enumerate() {
        let number = index + 1;
        let mut fields = line.splitn(3, ' ');
        let (Some(outcome @ ("accept" | "reject")), Some(id), Some(reason)) =
            (fields.next(), fields.next(), fields.next())
        else {
            panic!("invalid limbo-policy.txt line {number}: {line}");
        };
        assert!(
            !id.is_empty() && !reason.trim().is_empty(),
            "invalid limbo-policy.txt line {number}: {line}"
        );
        assert!(
            known.insert(id, (outcome, reason)).is_none(),
            "duplicate case on limbo-policy.txt line {number}: {id}"
        );
    }
    use CertificateReason::{ForbiddenKeyUsage, InvalidSignature};
    let wrong = straumr_tls::x509::Error::MlDsa(straumr_crypto::mldsa::Error::Verification);
    let mut mldsa = BTreeMap::from([
        ("rfc9881::ml-dsa-44", None),
        ("rfc9881::ml-dsa-65", None),
        ("rfc9881::ml-dsa-87", None),
        (
            "rfc9881::ml-dsa-44-bad-signature",
            Some(InvalidSignature(Some(wrong))),
        ),
        (
            "rfc9881::ml-dsa-44-key-encipherment",
            Some(ForbiddenKeyUsage(KeyUsageBit::KeyEncipherment)),
        ),
        (
            "rfc9881::ml-dsa-44-key-agreement",
            Some(ForbiddenKeyUsage(KeyUsageBit::KeyAgreement)),
        ),
    ]);
    let mut unexpected = Vec::new();
    let mut refused = Vec::new();
    let mut accepted = 0;
    let mut rejected = 0;
    let cases = json["testcases"].as_array().unwrap();
    for t in cases {
        let id = t["id"].as_str().unwrap();
        let got = validate(t, &mut refused);
        if let Some(expected) = mldsa.remove(id) {
            match expected {
                None => assert_eq!(got, Ok(()), "{id}"),
                Some(reason) => {
                    let refusal = got.as_ref().unwrap_err().certificate().unwrap();
                    assert_eq!(refusal.position(), Some(0), "{id}");
                    assert_eq!(refusal.reason(), &reason, "{id}");
                }
            }
        }
        if got.is_ok() != (t["expected_result"] == "SUCCESS") {
            let outcome = if got.is_ok() {
                accepted += 1;
                "accept"
            } else {
                rejected += 1;
                "reject"
            };
            if !matches!(known.remove(id), Some((expected, _)) if expected == outcome) {
                std::eprintln!("{id} {got:?} {}", t["features"]);
                unexpected.push(id);
            }
        }
    }
    std::eprintln!(
        "{} cases, {accepted} extra accepts, {rejected} extra rejects",
        cases.len()
    );
    let refused: Vec<_> = refused
        .iter()
        .map(|(id, input, reason)| (id.as_str(), input.as_str(), reason.as_str()))
        .collect();
    let mut new_refusals = refused.clone();
    new_refusals.retain(|entry| !REFUSED.contains(entry));
    let mut gone = REFUSED.to_vec();
    gone.retain(|entry| !refused.contains(entry));
    assert!(unexpected.is_empty(), "{unexpected:?}");
    assert!(mldsa.is_empty(), "missing cases: {mldsa:?}");
    assert!(known.is_empty(), "unobserved differences: {known:?}");
    assert!(new_refusals.is_empty(), "newly refused: {new_refusals:#?}");
    assert!(gone.is_empty(), "no longer refused: {gone:#?}");
}
