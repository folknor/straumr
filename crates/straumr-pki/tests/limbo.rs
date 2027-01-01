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
use std::time::SystemTime;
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
    std::fs::read(settings::limbo_json()).unwrap()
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
    let now = straumr_base::time::UnixTime::from(SystemTime::now());
    let now = Time::from_unix(now.second());
    run_corpus(
        "the pinned corpus at the PRESENT TIME, no evidence for a release",
        &bytes,
        &digest,
        &now,
    );
}

#[path = "limbo/tests.rs"]
mod tests;

#[path = "limbo/settings.rs"]
mod settings;
