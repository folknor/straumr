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

#[cfg(target_os = "linux")]
#[test]
fn only_a_missing_task_excuses_a_procfs_read_error() {
    use rustix::io::Errno;
    let dir = Scratch::new("task");
    let gone = dir.path().join("gone");
    for code in [Errno::NOENT, Errno::SRCH] {
        let error = std::io::Error::from(code);
        assert!(task_vanished(&gone, &error));
        assert!(!task_vanished(dir.path(), &error));
    }
    assert!(!task_vanished(&gone, &Errno::PERM.into()));
}
