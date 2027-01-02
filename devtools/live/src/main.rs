//! Release-only foreign peers. No test invokes the dispatcher.
#![forbid(unsafe_code)]

mod crypto;
mod http;
mod pki;
mod proxy;
mod required;
mod server;
mod ssh_exchange;
mod tls;
mod wire;
mod ws;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Error, Write};

struct Evidence {
    version: String,
    recording: Option<Vec<u8>>,
}

type Run = fn() -> io::Result<Evidence>;
type Cases = BTreeMap<&'static str, Run>;

fn registry(groups: &[&[(&'static str, Run)]]) -> io::Result<Cases> {
    let mut cases = Cases::new();
    for group in groups {
        for &(id, run) in *group {
            if cases.insert(id, run).is_some() {
                return Err(Error::other(format!("duplicate case {id}")));
            }
        }
    }
    Ok(cases)
}

fn audit(cases: &Cases, required: &[&str]) -> io::Result<()> {
    let unique = required.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != required.len() || unique.is_empty() {
        return Err(Error::other("empty or duplicate live inventory"));
    }
    let registered = cases.keys().copied().collect();
    let missing = unique.difference(&registered).copied().collect::<Vec<_>>();
    let extra = registered.difference(&unique).copied().collect::<Vec<_>>();
    if missing.is_empty() && extra.is_empty() {
        Ok(())
    } else {
        Err(Error::other(format!(
            "missing {missing:?}, unlisted {extra:?}"
        )))
    }
}

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "report live case progress and peer versions"
)]
fn execute(cases: &Cases, name: &str, destination: Option<&str>) -> io::Result<()> {
    let run = cases
        .get(name)
        .ok_or_else(|| Error::other(format!("unknown live case {name}")))?;
    eprintln!("running {name}");
    let evidence = run()?;
    if evidence.version.trim().is_empty() {
        return Err(Error::other("peer version missing"));
    }
    if let Some(path) = destination {
        let bytes = evidence
            .recording
            .ok_or_else(|| Error::other("live-only case"))?;
        std::fs::File::create_new(path)?.write_all(&bytes)?;
    }
    println!("{name} passed with {}", evidence.version);
    Ok(())
}

#[expect(
    clippy::print_stdout,
    reason = "list available live cases for the operator"
)]
fn main() -> io::Result<()> {
    let cases = registry(&[
        crypto::CASES,
        http::CASES,
        pki::CASES,
        proxy::CASES,
        server::CASES,
        ssh_exchange::CASES,
        tls::CASES,
        ws::CASES,
        &[(wire::INPUTS.case, wire::run)],
    ])?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [op] if op == "list" => {
            for id in cases.keys() {
                println!("{id}");
            }
        }
        [op] if op == "audit" => audit(&cases, required::CASES)?,
        [op] if op == "all" => {
            audit(&cases, required::CASES)?;
            for id in cases.keys() {
                execute(&cases, id, None)?;
            }
        }
        [op, group] if op == "run" && group == "sftp" => {
            for id in required::CASES.iter().filter(|id| id.starts_with("sftp.")) {
                execute(&cases, id, None)?;
            }
        }
        [op, id] if op == "run" => execute(&cases, id, None)?,
        [op, id, path] if op == "record" => execute(&cases, id, Some(path))?,
        _ => {
            return Err(Error::other(
                "expected list | audit | all | run ID | record ID NEW_PATH",
            ));
        }
    }
    Ok(())
}

#[test]
fn release_requires_the_exact_inventory() -> io::Result<()> {
    let group: &[(&str, Run)] = &[("wire.node", wire::run)];
    let cases = registry(&[group])?;
    audit(&cases, &["wire.node"])?;
    assert!(audit(&cases, &["wire.node", "missing"]).is_err());
    assert!(audit(&cases, &["other"]).is_err());
    assert!(audit(&cases, &["wire.node", "wire.node"]).is_err());
    assert!(registry(&[group, group]).is_err());
    Ok(())
}
