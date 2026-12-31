//! Certificate path verification, CRLs and RSA keys.
//!
//! CRL ingestion builds the serial index that verification searches.
//! The alternate path exercises signature memo lookups that reuse the
//! issuer key digest. A clone of an RSA public key takes along
//! its precomputed Montgomery context.
//!
//! * `crl-ingest`: `--crl PATH --count N`. N fresh `CrlStore`s, each
//!   loading the CRL with `add_der` and dropped inside the loop. The DER is
//!   copied into each load (`add_der` takes it by value), a memcpy beside
//!   the parse.
//! * `crl-verify`: `--root --intermediate --leaf --crl --manifest PATH
//!   --case absent|revoked --count N`. One `CertificatePolicy` holding the CRL,
//!   reused for N `verify_server_chain` calls of the leaf and its intermediate at
//!   the manifest's verification instant. `absent` must verify;
//!   `revoked` must fail with `CertificateReason::Revoked` and nothing else.
//! * `chain-verify`: `--roots --chain --crls --manifest PATH --count N`.
//!   N `verify_server_chain` calls of a chain fixture (concatenated DER
//!   files), each expected to verify.
//! * `web-verify` ([`web`]), `x509-parse` ([`parse`]), `roots-load`,
//!   `key-load` and `cert-issue` ([`load`]): the same subjects with inputs that
//!   are shaped as on the public web.
//! * `rsa-public-key`: `--key PATH --bits B --count N`. N clones of
//!   the public half of a key loaded before the window,
//!   each passed through `black_box` and dropped inside the loop.
//!
//! CRL loads and chain verifications must give the expected result once
//! before the window and on every call inside it. The RSA instrument
//! checks the private key's modulus size before opening the window.
//!
//! Which keys issuers may have is said for every verification and never left to
//! the crate's default, which will refuse P-256 one day: `accept_p256` where the
//! fixture has such issuers, `refuse_p256` where it has none.

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use crate::manifest::{Issuers, Manifest, instant, reference};
use std::hint::black_box;
use std::path::Path;
use straumr_bench::figure::field;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_pki::CertificateError;
use straumr_pki::x509::{Certificate, CertificateRevocationList, Time};
use straumr_pki::{
    CertificatePolicy, CertificateReason, CrlStore, IssuerPolicy, ReferenceName, RootCertStore,
    VerifiedPath,
};
use straumr_tls::tls::ClientPolicy;

/// The load fixtures include a P-256 issuer. Keep runs comparable across
/// changes to the TLS default while preserving each driver's version choices.
pub(crate) fn load_client_policy() -> ClientPolicy {
    ClientPolicy::public().issuers(IssuerPolicy::accept_p256())
}

mod load;
mod parse;
mod web;

#[path = "generated/pki.rs"]
mod commands;

/// This family's subcommands. The verifier of `web-verify` keeps the markers.
pub fn run(
    name: &str,
    args: &mut Args,
    report: &mut Report,
    markers: &'static Markers,
) -> Option<Outcome> {
    commands::run(name, args, report, markers)
}

fn refuse_p256(policy: CertificatePolicy) -> CertificatePolicy {
    policy
        .with_issuer_policy(IssuerPolicy::refuse_p256())
        .unwrap()
}

fn accept_p256(policy: CertificatePolicy) -> CertificatePolicy {
    policy
        .with_issuer_policy(IssuerPolicy::accept_p256())
        .unwrap()
}

fn load_key(path: &Path) -> Result<AnyPrivateKey, Failure> {
    PrivateKeyReadOptions::new()
        .read_der(&read_fixture(path)?)
        .map(|loaded| loaded.key)
        .map_err(|e| format!("{}: {e:?}", path.display()))
}

use crate::plan::key_name;

fn crl_ingest(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let path = args.path("crl")?;
    let count = args.u64("count")?;
    args.finish()?;
    let der = read_fixture(&path)?;
    let entries = crl_entries(&der, &path)?;
    // One load before the window, so a CRL the store refuses fails here.
    CrlStore::new()
        .add_der(der.clone())
        .map_err(|e| format!("{}: the store refuses it: {e:?}", path.display()))?;

    phases.open_window();
    for _ in 0..count {
        let mut store = CrlStore::new();
        store
            .add_der(black_box(der.clone()))
            .map_err(|e| format!("{}: the store refuses it: {e:?}", path.display()))?;
        drop(black_box(store));
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.measure(field::CRL_ENTRIES, entries);
    report.measure(field::CRL_BYTES, der.len());
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Absent,
    Revoked,
}

impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::Absent => "verified",
            Self::Revoked => "certificate_revoked",
        }
    }

    /// Whether `result` is this case's one accepted outcome.
    fn accepts(self, result: &Result<VerifiedPath, CertificateError>) -> bool {
        match self {
            Self::Absent => result.is_ok(),
            Self::Revoked => result
                .as_ref()
                .err()
                .is_some_and(|refusal| *refusal.reason() == CertificateReason::Revoked),
        }
    }
}

fn crl_verify(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let root = read_fixture(&args.path("root")?)?;
    let intermediate = read_fixture(&args.path("intermediate")?)?;
    let leaf_path = args.path("leaf")?;
    let leaf = read_fixture(&leaf_path)?;
    let crl_path = args.path("crl")?;
    let crl = read_fixture(&crl_path)?;
    let Manifest::Crl {
        verification_time,
        hostname,
        crl_entries: manifest_entries,
        p256_issuers,
        ..
    } = Manifest::read(&args.path("manifest")?)?
    else {
        return Err("expected crl-v1".into());
    };
    let case = match args.string("case")?.as_str() {
        "absent" => Case::Absent,
        _ => Case::Revoked,
    };
    let count = args.u64("count")?;
    args.finish()?;

    // The leaf must be the one the case names: listed in the CRL exactly
    // when the case is `revoked`.
    let entries = crl_entries(&crl, &crl_path)?;
    let listed = CertificateRevocationList::from_der(crl.clone())
        .and_then(|list| {
            let serial = Certificate::from_der(leaf.clone())?.serial_number();
            Ok(list.contains_serial(&serial))
        })
        .map_err(|e| format!("{}: {e:?}", leaf_path.display()))?;
    if listed != (case == Case::Revoked) {
        return Err(format!(
            "{}: the CRL {} this leaf, but the case expects {}",
            leaf_path.display(),
            if listed { "lists" } else { "does not list" },
            case.name()
        ));
    }
    if manifest_entries != entries {
        return Err(format!(
            "the CRL has {entries} entries, its manifest says {manifest_entries}"
        ));
    }

    let mut roots = RootCertStore::new();
    roots.add_der(root).map_err(|e| format!("root: {e:?}"))?;
    let mut crls = CrlStore::new();
    crls.add_der(crl.clone())
        .map_err(|e| format!("crl: {e:?}"))?;
    let policy = CertificatePolicy::new(roots).with_crls(crls);
    let policy = match p256_issuers {
        Issuers::Accepted => accept_p256(policy),
        Issuers::Refused => refuse_p256(policy),
    };
    let time = instant(&verification_time)?;
    let name = reference(&hostname)?;
    let chain = vec![leaf, intermediate];
    check_once(
        &policy,
        &chain,
        &name,
        &time,
        |r| case.accepts(r),
        case.name(),
    )?;

    phases.open_window();
    for i in 0..count {
        let result = policy.verify_server_chain(black_box(&chain), &name, &time);
        if !case.accepts(&result) {
            return Err(format!(
                "call {i}: expected {}, got {result:?}",
                case.name()
            ));
        }
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.describe(
        field::CASE,
        match case {
            Case::Absent => "absent",
            Case::Revoked => "revoked",
        },
    );
    report.describe(field::OUTCOME, case.name());
    report.measure(field::CRL_ENTRIES, entries);
    report.measure(field::CRL_BYTES, crl.len());
    report.describe(field::LEAF_LISTED, listed);
    report.describe(field::VERIFICATION_TIME, verification_time);
    Ok(())
}

fn chain_verify(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let roots_der = split_der(&read_fixture(&args.path("roots")?)?, "roots")?;
    let chain = split_der(&read_fixture(&args.path("chain")?)?, "chain")?;
    let crls_der = split_der(&read_fixture(&args.path("crls")?)?, "crls")?;
    let Manifest::Chain {
        verification_time,
        hostname,
        roots: declared_roots,
        chain_certs,
        crls: declared_crls,
        fixture,
        cert_signatures_per_verify,
        crl_signatures_per_verify,
        memo_hits_per_verify,
        ..
    } = Manifest::read(&args.path("manifest")?)?
    else {
        return Err("expected chain-v1".into());
    };
    let count = args.u64("count")?;
    args.finish()?;

    for (key, found, declared) in [
        ("roots", roots_der.len(), declared_roots),
        ("chain_certs", chain.len(), chain_certs),
        ("crls", crls_der.len(), declared_crls),
    ] {
        if declared != found {
            return Err(format!(
                "{found} {key} in the files, {declared} in the manifest"
            ));
        }
    }
    let mut roots = RootCertStore::new();
    for der in &roots_der {
        roots
            .add_der(der.clone())
            .map_err(|e| format!("root: {e:?}"))?;
    }
    let mut crls = CrlStore::new();
    for der in &crls_der {
        crls.add_der(der.clone())
            .map_err(|e| format!("crl: {e:?}"))?;
    }
    let policy = accept_p256(CertificatePolicy::new(roots).with_crls(crls));
    let time = instant(&verification_time)?;
    let name = reference(&hostname)?;
    check_once(&policy, &chain, &name, &time, Result::is_ok, "verified")?;

    phases.open_window();
    for i in 0..count {
        let result = policy.verify_server_chain(black_box(&chain), &name, &time);
        if let Err(e) = result {
            return Err(format!("call {i}: expected verified, got {e:?}"));
        }
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.describe(field::FIXTURE, fixture);
    report.describe(field::OUTCOME, "verified");
    report.measure(field::ROOTS, roots_der.len());
    report.measure(field::CHAIN_CERTS, chain.len());
    report.measure(field::CRLS, crls_der.len());
    report.measure(
        field::EXPECTED_CERT_SIGNATURES_PER_VERIFY,
        cert_signatures_per_verify,
    );
    report.measure(
        field::EXPECTED_CRL_SIGNATURES_PER_VERIFY,
        crl_signatures_per_verify,
    );
    report.measure(field::EXPECTED_MEMO_HITS_PER_VERIFY, memo_hits_per_verify);
    Ok(())
}

fn rsa_public_key(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let path = args.path("key")?;
    let bits = args.u64("bits")?;
    let count = args.u64("count")?;
    args.finish()?;
    let pem =
        String::from_utf8(read_fixture(&path)?).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(&pem)
        .map_err(|e| format!("{}: not a PKCS#1 RSA key: {e:?}", path.display()))?;
    let found = key.modulus().bit_len();
    if u64::try_from(found).ok() != Some(bits) {
        return Err(format!("{}: {found} bits, expected {bits}", path.display()));
    }

    phases.open_window();
    for _ in 0..count {
        drop(black_box(black_box(&key).public_key().clone()));
    }
    phases.close_window();
    phases.finish(report);
    report.measure(field::COUNT, count);
    report.measure(field::MODULUS_BITS, found);
    Ok(())
}

/// The entries `der` lists, refusing a CRL whose entries do not decode.
fn crl_entries(der: &[u8], path: &Path) -> Result<usize, Failure> {
    let refused = |e: straumr_pki::x509::CrlError| format!("{}: {e:?}", path.display());
    let crl = CertificateRevocationList::from_der(der.to_vec()).map_err(refused)?;
    Ok(crl.entries().len())
}

/// One verification before the window, so a fixture that does not give the
/// expected outcome fails setup.
fn check_once(
    policy: &CertificatePolicy,
    chain: &[Vec<u8>],
    name: &ReferenceName,
    time: &Time,
    accepts: impl Fn(&Result<VerifiedPath, CertificateError>) -> bool,
    expected: &str,
) -> Outcome {
    let result = policy.verify_server_chain(chain, name, time);
    if accepts(&result) {
        Ok(())
    } else {
        Err(format!("setup: expected {expected}, got {result:?}"))
    }
}

/// Splits a concatenation of whole DER objects, each a SEQUENCE with a
/// definite length.
fn split_der(mut rest: &[u8], what: &str) -> Result<Vec<Vec<u8>>, Failure> {
    let malformed = || format!("{what}: not a concatenation of DER SEQUENCEs");
    let mut out = Vec::new();
    while let [tag, first, tail @ ..] = rest {
        if *tag != 0x30 {
            return Err(malformed());
        }
        let (len, header) = if *first < 0x80 {
            (usize::from(*first), 2)
        } else {
            let octets = usize::from(*first & 0x7f);
            if octets == 0 || octets > 4 {
                return Err(malformed());
            }
            let digits = tail.get(..octets).ok_or_else(malformed)?;
            let len = digits
                .iter()
                .fold(0usize, |len, &b| (len << 8) | usize::from(b));
            (len, 2 + octets)
        };
        let total = header.checked_add(len).ok_or_else(malformed)?;
        let object = rest.get(..total).ok_or_else(malformed)?;
        out.push(object.to_vec());
        rest = rest.get(total..).ok_or_else(malformed)?;
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(malformed())
    }
}
