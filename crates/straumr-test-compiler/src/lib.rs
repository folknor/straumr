//! Rust compiler used by Cargo for this test build.
use std::{ffi::OsStr, process::Command};

pub const TARGET: &str = include_str!(concat!(env!("OUT_DIR"), "/TARGET"));
const COMPILER: &str = include_str!(concat!(env!("OUT_DIR"), "/compiler"));
const IDENTITY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/identity"));
const ENABLED: &str = include_str!(concat!(env!("OUT_DIR"), "/CARGO_CFG_TARGET_FEATURE"));

fn output(command: &mut Command) -> Vec<u8> {
    let result = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(result.status.success(), "{command:?}: {result:?}");
    result.stdout
}

pub fn verify_identity() {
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
    verify_identity();
    let approved = features(TARGET, "-Ctarget-cpu=sandybridge");
    let extra = beyond(ENABLED, &approved);
    assert!(
        extra.is_empty(),
        "{COMPILER:?} {TARGET} compiled beyond Sandy Bridge: {extra:?}"
    );
}

#[test]
fn compiler_query_preserves_paths_and_checks_unlisted_features() {
    let command = query(
        OsStr::new("my compiler"),
        "other-target",
        "-Ctarget-feature=+aes",
    );
    assert_eq!(command.get_program(), "my compiler");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "--print",
            "cfg",
            "--target",
            "other-target",
            "-Ctarget-feature=+aes"
        ]
    );
    assert_eq!(beyond("sse2,future", &["sse2".into()]), ["future"]);
}
