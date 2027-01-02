//! Run `brokkr run --debug guide_tables` to regenerate, or append `-- --check`
//! to verify the generated regions. Only the delimiters have meaning outside them.
use std::{env, fs, path::Path};
use straumr_base::time::Timeout;

mod http;
mod proxy;
mod server;
mod sftp;
mod tls;
mod ws;

fn main() {
    let check = match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--check" => true,
        _ => panic!("usage: guide_tables [--check]"),
    };
    let mut tables = Vec::new();
    http::tables(&mut tables);
    server::tables(&mut tables);
    sftp::tables(&mut tables);
    tls::tables(&mut tables);
    ws::tables(&mut tables);
    proxy::tables(&mut tables);
    tables.push(("process", process()));
    update("timeouts-and-errors.md", tables, check);
    update("tls-trust.md", vec![("pbes2", tls::pbes2())], check);
    update(
        "proxy-discovery.md",
        vec![("variables", proxy::variables())],
        check,
    );
}

type Tables = Vec<(&'static str, String)>;

fn update(file: &str, tables: Tables, check: bool) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .join(file);
    let original = fs::read_to_string(&path).unwrap();
    let output = render(&original, tables);
    if output != original {
        assert!(
            !check,
            "regenerate {file} with brokkr run --debug guide_tables"
        );
        fs::write(path, output).unwrap();
    }
}

// A region owns the whole table. Copy everything else byte for byte.
// Refuse missing, nested and orphaned markers before writing the file.
fn render(original: &str, mut tables: Tables) -> String {
    let mut output = String::with_capacity(original.len());
    let mut active = None;
    for line in original.split_inclusive('\n') {
        let marker = line.trim_end();
        if let Some(name) = marker
            .strip_prefix("<!-- guide_tables ")
            .and_then(|s| s.strip_suffix(" -->"))
        {
            assert!(active.is_none(), "nested table {name}");
            let at = tables
                .iter()
                .position(|(id, _)| *id == name)
                .unwrap_or_else(|| panic!("unknown or duplicate table {name}"));
            let (_, table) = tables.swap_remove(at);
            let newline = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
            output.push_str(line);
            output.push_str(newline);
            for row in table.lines() {
                output.push_str(row);
                output.push_str(newline);
            }
            output.push_str(newline);
            active = Some(name);
        } else if let Some(name) = marker
            .strip_prefix("<!-- /guide_tables ")
            .and_then(|s| s.strip_suffix(" -->"))
        {
            assert_eq!(active.take(), Some(name), "unexpected end of table {name}");
            output.push_str(line);
        } else if active.is_none() {
            output.push_str(line);
        }
    }
    assert!(active.is_none(), "unclosed table {active:?}");
    if let Some((name, _)) = tables.first() {
        panic!("missing table {name}")
    }
    output
}

fn process() -> String {
    use straumr_dial::{socket::DnsPool, tls::RootPool};
    use straumr_host::process::Reaper;
    let crew = straumr_tls::VerifierStats::current();
    format!("| Resource | Limit | Scope |
| --- | --- | --- |
| Child reservations | {children} | Fixed across the process. |
| Reaper reports | {reports} | Queued independently of child reservations. The last reporter start failure and omission counts are kept separately. |
| Reaper warning | {warning} | Time after a kill request with the child still unreaped. |
| DNS lookups | {dns} | Shared default. `DialOptions::dns` can select an independent pool. |
| DNS waiters | {dns_waiters} | Per pool. |
| Configured root loads | {loads} | Process-wide in dial. `TlsPolicy::lazy` can impose a further group limit. Direct PKI calls are outside these pools. |
| Root waiters | {root_waiters} | Separately for each admission queue and each shared load. |
| TLS workers | {workers} | Async drivers share these threads between blocking verifier checks and signer descriptor waits until the handshake is woken. At capacity a check fails with `Error::VerifierUnavailable` and a signer wait with `Error::Worker`. |
| Guaranteed TLS workers | {guaranteed} each | Neither purpose can take the other's share. At most {checks} workers for checks and {waits} for signer waits. |
| Abandoned checks | {abandoned} | At this threshold new checks fail with `Error::VerifierUnavailable`. |
| Idle TLS workers | {idle} | Retained for up to {retirement}. |",
        children = count(Reaper::CHILD_LIMIT),
        reports = count(Reaper::REPORT_CAPACITY),
        warning = time(Reaper::WARN_AFTER),
        dns = count(DnsPool::DEFAULT_CAPACITY),
        dns_waiters = count(DnsPool::WAITER_LIMIT),
        loads = count(RootPool::PROCESS_LIMIT),
        root_waiters = count(RootPool::WAITER_LIMIT),
        workers = count(crew.thread_limit),
        guaranteed = count(crew.guaranteed),
        checks = count(crew.at_once_limit),
        waits = count(crew.signer_limit),
        abandoned = count(crew.abandoned_limit),
        idle = count(crew.idle_limit),
        retirement = time(crew.idle_timeout),
    )
}

fn time(d: impl Into<Timeout>) -> String {
    let Timeout::After(d) = d.into() else {
        return "off".into();
    };
    if d.as_secs() == 86_400 && d.subsec_nanos() == 0 {
        return "1 day".into();
    }
    if d.subsec_nanos() == 0 {
        return format!("{} s", d.as_secs());
    }
    if d.subsec_nanos().is_multiple_of(1_000_000) {
        return format!("{} ms", d.as_millis());
    }
    if d.subsec_nanos().is_multiple_of(1_000) {
        return format!("{} µs", d.as_micros());
    }
    format!("{} ns", d.as_nanos())
}

fn optional(d: Option<Timeout>) -> String {
    d.map_or_else(|| "`None`".into(), |d| format!("`Some({})`", time(d)))
}

fn count(n: impl ToString + Copy) -> String {
    let mut digits = n.to_string();
    for i in (1..digits.len()).rev().skip(2).step_by(3) {
        digits.insert(i, ',');
    }
    digits
}

fn bytes(n: impl TryInto<u64>) -> String {
    let Ok(n) = n.try_into() else {
        panic!("byte count exceeds u64")
    };
    for (bits, unit) in [(30, "GiB"), (20, "MiB"), (10, "KiB")] {
        if n >= 1 << bits && n.trailing_zeros() >= bits {
            return format!("{} {unit}", n >> bits);
        }
    }
    format!("{} B", count(n))
}
