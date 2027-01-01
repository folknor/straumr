//! Rust compiler used by Cargo for this test build.
use std::{ffi::OsStr, process::Command};

// embedded: Cargo supplies the target triple for queries about other CPU configurations.
pub const TARGET: &str = include_str!(concat!(env!("OUT_DIR"), "/TARGET"));
// embedded: query the compiler Cargo selected even if PATH has changed.
const COMPILER: &str = include_str!(concat!(env!("OUT_DIR"), "/compiler"));
// embedded: reject a different compiler installed at the same path after the build.
const IDENTITY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/identity"));
// embedded: cfg! checks named features in crypto, but cannot enumerate future features.
const ENABLED: &str = include_str!(concat!(env!("OUT_DIR"), "/CARGO_CFG_TARGET_FEATURE"));

fn output(command: &mut Command) -> Vec<u8> {
    let result = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(result.status.success(), "{command:?}: {result:?}");
    result.stdout
}

fn verify_identity() {
    let current = output(Command::new(COMPILER).arg("-vV"));
    assert!(
        current == IDENTITY,
        "{COMPILER:?} for {TARGET}: built with {}, queried {}",
        String::from_utf8_lossy(IDENTITY),
        String::from_utf8_lossy(&current)
    );
}

fn query(compiler: &OsStr, target: &str, option: &str) -> Command {
    let mut command = Command::new(compiler);
    command.args(["--print", "cfg", "--target", target, option]);
    command
}

pub fn features(target: &str, option: &str) -> Vec<String> {
    static VERIFIED: std::sync::Once = std::sync::Once::new();
    VERIFIED.call_once(verify_identity);
    let result = output(&mut query(COMPILER.as_ref(), target, option));
    String::from_utf8(result)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("target_feature=\"")?.strip_suffix('"'))
        .map(String::from)
        .collect()
}

fn beyond<'a>(enabled: &'a str, approved: &[String]) -> Vec<&'a str> {
    enabled
        .split(',')
        .filter(|name| !name.is_empty() && !approved.iter().any(|item| item == name))
        .collect()
}

/// Compare all target features of the build, including those without a dispatcher.
pub fn check_sandy_bridge() {
    let approved = features(TARGET, "-Ctarget-cpu=sandybridge");
    let extra = beyond(ENABLED, &approved);
    assert!(
        extra.is_empty(),
        "{COMPILER:?} {TARGET} compiled beyond Sandy Bridge: {extra:?}"
    );
}

#[cfg(test)]
mod tests;
