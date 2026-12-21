//! Certificate path verification, CRLs and RSA keys (PERF-003 to PERF-005).
//!
//! * `crl-ingest`: `--crl PATH --count N`. N fresh `CrlStore`s, each
//!   loading the CRL with `add_der` and dropped inside the loop. The DER is
//!   copied into each load (`add_der` takes it by value), a memcpy beside
//!   the parse.
//! * `crl-verify`: `--root --intermediate --leaf --crl --manifest PATH
//!   --case absent|revoked --count N`. One `Config` holding the CRL, reused
//!   for N `verify_server_chain` calls of the leaf and its intermediate at
//!   the manifest's verification instant. `absent` must verify;
//!   `revoked` must fail with `Error::CertificateRevoked` and nothing else.
//! * `chain-verify`: `--roots --chain --crls --manifest PATH --count N`.
//!   N `verify_server_chain` calls of a chain fixture (concatenated DER
//!   files), each expected to verify.
//! * `rsa-public-key`: `--key PATH --bits B --count N`. N calls of
//!   `BoxedRsaPrivateKey::public_key` on a key loaded before the window,
//!   each result passed through `black_box` and dropped inside the loop.
//!
//! Every outcome is checked once before the window and on every call
//! inside it, so a wrong verdict fails the run rather than timing as a fast
//! one. In the evidence build the report adds `ctr_*`, the deltas of the
//! crate's PKI counters across the window, and `alloc_*`, the counting
//! allocator's; in the timing build those keys are absent.

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::Path;
use straumr_tls::rsa::BoxedRsaPrivateKey;
use straumr_tls::tls::{Config, CrlStore, Error, ReferenceName, RootCertStore};
use straumr_tls::x509::{Certificate, CertificateRevocationList, Time};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    match name {
        "crl-ingest" => Some(crl_ingest(args, report, markers)),
        "crl-verify" => Some(crl_verify(args, report, markers)),
        "chain-verify" => Some(chain_verify(args, report, markers)),
        "rsa-public-key" => Some(rsa_public_key(args, report, markers)),
        _ => None,
    }
}

fn crl_ingest(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let path = args.path("crl")?;
    let count = args.u64("count")?;
    let der = read_fixture(&path)?;
    let entries = crl_entries(&der, &path)?;
    // One load before the window, so a CRL the store refuses fails here.
    CrlStore::new()
        .add_der(der.clone())
        .map_err(|e| format!("{}: the store refuses it: {e:?}", path.display()))?;

    let evidence = Evidence::start();
    phases.open_window();
    for _ in 0..count {
        let mut store = CrlStore::new();
        store
            .add_der(black_box(der.clone()))
            .map_err(|e| format!("{}: the store refuses it: {e:?}", path.display()))?;
        drop(black_box(store));
    }
    phases.close_window();
    evidence.put(report);
    phases.finish(report);
    report.put("count", count);
    report.put("crl_entries", entries);
    report.put("crl_bytes", der.len());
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
    fn accepts(self, result: &Result<(), Error>) -> bool {
        match self {
            Self::Absent => result.is_ok(),
            Self::Revoked => matches!(result, Err(Error::CertificateRevoked)),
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
    let manifest = Manifest::read(&args.path("manifest")?)?;
    let case = match args.choice("case", &["absent", "revoked"])?.as_str() {
        "absent" => Case::Absent,
        _ => Case::Revoked,
    };
    let count = args.u64("count")?;

    // The leaf must be the one the case names: listed in the CRL exactly
    // when the case is `revoked`.
    let entries = crl_entries(&crl, &crl_path)?;
    let listed = CertificateRevocationList::from_der(crl.clone())
        .and_then(|list| {
            let serial = Certificate::from_der(leaf.clone())?.serial_number()?;
            list.contains_serial(&serial)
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
    let manifest_entries = manifest.get("crl_entries")?;
    if manifest_entries.parse::<usize>().ok() != Some(entries) {
        return Err(format!(
            "the CRL has {entries} entries, its manifest says {manifest_entries}"
        ));
    }

    let mut roots = RootCertStore::new();
    roots.add_der(root).map_err(|e| format!("root: {e:?}"))?;
    let mut crls = CrlStore::new();
    crls.add_der(crl.clone()).map_err(|e| format!("crl: {e:?}"))?;
    let config = config(roots, crls, manifest.time()?)?;
    let name = manifest.hostname()?;
    let chain = vec![leaf, intermediate];
    check_once(&config, &chain, &name, |r| case.accepts(r), case.name())?;

    let evidence = Evidence::start();
    phases.open_window();
    for i in 0..count {
        let result = config.verify_server_chain(black_box(&chain), &name);
        if !case.accepts(&result) {
            return Err(format!("call {i}: expected {}, got {result:?}", case.name()));
        }
    }
    phases.close_window();
    evidence.put(report);
    phases.finish(report);
    report.put("count", count);
    report.put(
        "case",
        match case {
            Case::Absent => "absent",
            Case::Revoked => "revoked",
        },
    );
    report.put("outcome", case.name());
    report.put("crl_entries", entries);
    report.put("crl_bytes", crl.len());
    report.put("leaf_listed", listed);
    report.put("verification_time", manifest.get("verification_time")?);
    Ok(())
}

fn chain_verify(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let roots_der = split_der(&read_fixture(&args.path("roots")?)?, "roots")?;
    let chain = split_der(&read_fixture(&args.path("chain")?)?, "chain")?;
    let crls_der = split_der(&read_fixture(&args.path("crls")?)?, "crls")?;
    let manifest = Manifest::read(&args.path("manifest")?)?;
    let count = args.u64("count")?;

    let expect = manifest.get("expect")?;
    if expect != "verified" {
        return Err(format!("the manifest expects {expect:?}; this instrument checks verified"));
    }
    for (key, found) in [
        ("roots", roots_der.len()),
        ("chain_certs", chain.len()),
        ("crls", crls_der.len()),
    ] {
        let declared = manifest.get(key)?;
        if declared.parse::<usize>().ok() != Some(found) {
            return Err(format!("{found} {key} in the files, {declared} in the manifest"));
        }
    }
    let mut roots = RootCertStore::new();
    for der in &roots_der {
        roots.add_der(der.clone()).map_err(|e| format!("root: {e:?}"))?;
    }
    let mut crls = CrlStore::new();
    for der in &crls_der {
        crls.add_der(der.clone()).map_err(|e| format!("crl: {e:?}"))?;
    }
    let config = config(roots, crls, manifest.time()?)?;
    let name = manifest.hostname()?;
    check_once(&config, &chain, &name, Result::is_ok, "verified")?;

    let evidence = Evidence::start();
    phases.open_window();
    for i in 0..count {
        let result = config.verify_server_chain(black_box(&chain), &name);
        if let Err(e) = result {
            return Err(format!("call {i}: expected verified, got {e:?}"));
        }
    }
    phases.close_window();
    evidence.put(report);
    phases.finish(report);
    report.put("count", count);
    report.put("fixture", manifest.get("fixture")?);
    report.put("outcome", "verified");
    report.put("roots", roots_der.len());
    report.put("chain_certs", chain.len());
    report.put("crls", crls_der.len());
    for key in [
        "cert_signatures_per_verify",
        "crl_signatures_per_verify",
        "memo_hits_per_verify",
    ] {
        report.put(&format!("expected_{key}"), manifest.get(key)?);
    }
    Ok(())
}

fn rsa_public_key(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let path = args.path("key")?;
    let bits = args.u64("bits")?;
    let count = args.u64("count")?;
    let pem = String::from_utf8(read_fixture(&path)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let key = BoxedRsaPrivateKey::from_pkcs1_pem(&pem)
        .map_err(|e| format!("{}: not a PKCS#1 RSA key: {e:?}", path.display()))?;
    let found = key.modulus().bit_len();
    if u64::try_from(found).ok() != Some(bits) {
        return Err(format!("{}: {found} bits, expected {bits}", path.display()));
    }

    let evidence = Evidence::start();
    phases.open_window();
    for _ in 0..count {
        drop(black_box(black_box(&key).public_key()));
    }
    phases.close_window();
    evidence.put(report);
    phases.finish(report);
    report.put("count", count);
    report.put("modulus_bits", found);
    Ok(())
}

/// The entries `der` lists, refusing a CRL whose entries do not decode.
fn crl_entries(der: &[u8], path: &Path) -> Result<usize, Failure> {
    let refused = |e: straumr_tls::x509::Error| format!("{}: {e:?}", path.display());
    let crl = CertificateRevocationList::from_der(der.to_vec()).map_err(refused)?;
    Ok(crl.entries().map_err(refused)?.len())
}

/// A configuration verifying against `roots` and `crls` at `at`.
fn config(roots: RootCertStore, crls: CrlStore, at: Time) -> Result<Config, Failure> {
    Config::builder()
        .roots(roots)
        .crls(crls)
        .verification_time(at)
        .build()
        .map_err(|e| format!("config: {e:?}"))
}

/// One verification before the window, so a fixture that does not give the
/// expected outcome fails setup.
fn check_once(
    config: &Config,
    chain: &[Vec<u8>],
    name: &ReferenceName,
    accepts: impl Fn(&Result<(), Error>) -> bool,
    expected: &str,
) -> Outcome {
    let result = config.verify_server_chain(chain, name);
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

/// A fixture manifest: the flat JSON object of string values, one per
/// line, that `straumr-bench fixtures` writes. Anything else is refused.
struct Manifest {
    path: String,
    fields: BTreeMap<String, String>,
}

impl Manifest {
    fn read(path: &Path) -> Result<Self, Failure> {
        let shown = path.display().to_string();
        let text = String::from_utf8(read_fixture(path)?).map_err(|e| format!("{shown}: {e}"))?;
        let mut fields = BTreeMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line == "{" || line == "}" {
                continue;
            }
            let line = line.strip_suffix(',').unwrap_or(line);
            let parsed = line.split_once(": ").and_then(|(key, value)| {
                let key = key.strip_prefix('"')?.strip_suffix('"')?;
                let value = value.strip_prefix('"')?.strip_suffix('"')?;
                Some((key.to_owned(), value.to_owned()))
            });
            let Some((key, value)) = parsed else {
                return Err(format!("{shown}: unexpected line {line:?}"));
            };
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("{shown}: {key} given twice"));
            }
        }
        Ok(Self {
            path: shown,
            fields,
        })
    }

    fn get(&self, key: &str) -> Result<&str, Failure> {
        self.fields
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| format!("{}: no {key}", self.path))
    }

    /// The pinned verification instant, `YYYY-MM-DDTHH:MM:SSZ`.
    fn time(&self) -> Result<Time, Failure> {
        let text = self.get("verification_time")?;
        let bad = || format!("{}: verification_time {text:?}", self.path);
        let bytes = text.as_bytes();
        let shape = bytes.len() == 20
            && bytes.get(4) == Some(&b'-')
            && bytes.get(7) == Some(&b'-')
            && bytes.get(10) == Some(&b'T')
            && bytes.get(13) == Some(&b':')
            && bytes.get(16) == Some(&b':')
            && bytes.get(19) == Some(&b'Z');
        if !shape {
            return Err(bad());
        }
        let field = |range: std::ops::Range<usize>| -> Result<u8, Failure> {
            text.get(range).and_then(|s| s.parse().ok()).ok_or_else(bad)
        };
        let year: u64 = text.get(0..4).and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        Time::utc_checked(
            year,
            field(5..7)?,
            field(8..10)?,
            field(11..13)?,
            field(14..16)?,
            field(17..19)?,
        )
        .map_err(|_| bad())
    }

    fn hostname(&self) -> Result<ReferenceName, Failure> {
        let host = self.get("hostname")?;
        ReferenceName::parse(host).ok_or_else(|| format!("{}: hostname {host:?}", self.path))
    }
}

/// The crate's PKI counters and the counting allocator, read around the
/// window in the evidence build.
#[cfg(straumr_bench_counters)]
struct Evidence {
    counters: [(&'static str, u64); 9],
    alloc: (u64, u64, u64),
}

#[cfg(straumr_bench_counters)]
impl Evidence {
    fn start() -> Self {
        Self {
            counters: straumr_tls::bench_counters::pki::snapshot(),
            alloc: crate::common::alloc::snapshot(),
        }
    }

    /// Puts each counter's change since [`start`](Self::start).
    fn put(self, report: &mut Report) {
        let now = straumr_tls::bench_counters::pki::snapshot();
        for ((name, before), (_, after)) in self.counters.iter().zip(now.iter()) {
            report.put(&format!("ctr_{name}"), after.saturating_sub(*before));
        }
        let (allocs, reallocs, bytes) = crate::common::alloc::snapshot();
        report.put("alloc_count", allocs.saturating_sub(self.alloc.0));
        report.put("alloc_reallocs", reallocs.saturating_sub(self.alloc.1));
        report.put("alloc_bytes", bytes.saturating_sub(self.alloc.2));
    }
}

/// The timing build counts nothing and reports no counter keys.
#[cfg(not(straumr_bench_counters))]
struct Evidence;

#[cfg(not(straumr_bench_counters))]
impl Evidence {
    fn start() -> Self {
        Self
    }

    fn put(self, _report: &mut Report) {}
}
