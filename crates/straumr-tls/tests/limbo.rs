//! Offline x509-limbo comparison. Supply a local copy of limbo.json.
use serde_json::Value;
use std::collections::BTreeMap;
use straumr_tls::{
    der::pem_decode,
    tls::{CertificatePolicy, CrlStore, Error, ReferenceName, RootCertStore},
    x509::{Certificate, Time},
};

fn validate(t: &Value) -> Result<(), Error> {
    let mut roots = RootCertStore::new();
    for a in t["trusted_certs"].as_array().unwrap() {
        roots
            .add_pem(a.as_str().unwrap())
            .inspect_err(|error| {
                std::eprintln!("{} trusted certificate refused: {error:?}", t["id"]);
            })
            .map_err(|_| Error::BadCertificate)?;
    }
    let mut crls = CrlStore::new();
    for c in t["crls"].as_array().unwrap() {
        crls.add_pem(c.as_str().unwrap())
            .map_err(|_| Error::BadCertificate)?;
    }
    let der = |c: &Value| {
        pem_decode(c.as_str().unwrap(), "CERTIFICATE").map_err(|_| Error::BadCertificate)
    };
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
    let policy = CertificatePolicy::new(roots).with_crls(crls);
    let name = t["expected_peer_name"]["value"].as_str();
    if let Some(name) = name
        && (t["expected_peer_name"]["kind"] == "IP") != name.parse::<core::net::IpAddr>().is_ok()
    {
        return Err(Error::BadCertificate);
    }
    if server {
        if let Some(name) = name {
            policy.verify_server_chain(
                &chain,
                &ReferenceName::parse(name).ok_or(Error::BadCertificate)?,
                &time,
            )?;
        } else {
            policy.verify_server_path(&chain, &time)?;
        }
    } else {
        policy.verify_client_chain(&chain, &time)?;
    }
    let leaf = Certificate::parse_der(&chain[0]).map_err(|_| Error::BadCertificate)?;
    if !server {
        let emails = leaf
            .subject_alt_emails()
            .map_err(|_| Error::BadCertificate)?;
        for n in t["expected_peer_names"].as_array().unwrap() {
            if n["kind"] != "RFC822" || !emails.iter().any(|e| n["value"] == *e) {
                return Err(Error::BadCertificate);
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the external x509-limbo corpus"]
fn compare_limbo() {
    let data =
        std::fs::read(std::env::var_os("LIMBO_JSON").expect("set LIMBO_JSON, see README")).unwrap();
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
    let mut unexpected = Vec::new();
    let mut accepted = 0;
    let mut rejected = 0;
    let cases = json["testcases"].as_array().unwrap();
    for t in cases {
        let id = t["id"].as_str().unwrap();
        let got = validate(t);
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
    assert!(unexpected.is_empty(), "{unexpected:?}");
    assert!(known.is_empty(), "unobserved differences: {known:?}");
}
