use super::*;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[test]
fn freed_memory_evidence_unavailable() {
    skipped("freed-memory inspection requires x86_64 or aarch64");
}

#[test]
fn capture_skip_protocol() {
    use std::io::Write as _;
    writeln!(std::io::stderr(), "capture-v1 {SKIP_PREFIX}").expect("record skip protocol");
}
