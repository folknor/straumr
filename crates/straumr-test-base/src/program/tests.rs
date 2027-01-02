use super::{Action::*, install};
use crate::Scratch;
use std::{
    io::{ErrorKind, Read},
    process::{Command, Stdio},
    time::Duration,
};
use straumr_test_wait::{
    child::{Running, exchange},
    eventually, patience,
};

#[test]
fn product_arguments_and_binary_pipes() {
    let dir = Scratch::new("program");
    let path = install(
        dir.path().join("peer.exe"),
        &[
            RequireLast("--active", 10),
            Env("MARK"),
            Out(b"\xff"),
            Err(b"diagnostic"),
            Echo,
            Exit(3),
        ],
    );
    let mut cmd = Command::new(path);
    cmd.env_clear().env("MARK", "local").arg("product");
    assert_eq!(
        exchange(&mut cmd, &[], 64, patience())
            .unwrap()
            .status()
            .code(),
        Some(10)
    );
    let result = exchange(cmd.arg("--active"), b"\0echo", 64, patience()).unwrap();
    assert_eq!(result.stdout(), b"local\xff\0echo");
    assert!(result.console_contains("diagnostic"));
    assert_eq!(result.status().code(), Some(3));
}

#[test]
fn overflow_stops_a_blocked_program() {
    let dir = Scratch::new("overflow");
    let path = install(dir.path().join("flood.exe"), &[Flood(1_048_577), Block]);
    let error = exchange(&mut Command::new(path), &[], 1_048_576, patience()).unwrap_err();
    assert!(error.to_string().contains("exceeded"));
}

#[test]
fn closed_stdout_does_not_mean_exit_and_timeout_still_reaps() {
    let dir = Scratch::new("blocked");
    let path = install(
        dir.path().join("block.exe"),
        &[Out(b"done"), CloseStdout, PublishPid, Block],
    );
    let mut child = Running::spawn(Command::new(&path).stdout(Stdio::piped())).unwrap();
    let pid = path.with_added_extension("pid");
    eventually("PID after stdout closes", || pid.exists());
    assert_eq!(std::fs::read_to_string(pid).unwrap(), child.label());
    let mut pipe = child.stdout.take().unwrap();
    straumr_test_wait::watched(patience(), move || {
        let mut data = Vec::new();
        pipe.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"done");
    });
    assert_eq!(
        child.wait(Duration::ZERO).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    child.stop().unwrap();
    assert!(!child.try_wait().unwrap().unwrap().success());
    child.stop().unwrap();
}

#[cfg(unix)]
#[test]
fn signal_death_and_fifo_without_a_shell() {
    use std::os::unix::{fs::FileTypeExt, process::ExitStatusExt};
    let dir = Scratch::new("terminate");
    let path = install(dir.path().join("die"), &[Terminate]);
    let result = exchange(&mut Command::new(path), &[], 0, patience()).unwrap();
    assert_eq!(result.status().signal(), Some(9));
    let path = dir.path().join("fifo");
    super::fifo(&path);
    assert!(path.metadata().unwrap().file_type().is_fifo());
}

#[test]
fn successful_exit_after_output_closes() {
    let dir = Scratch::new("early-close");
    let path = install(
        dir.path().join("done.exe"),
        &[Out(b"done"), CloseStdout, DelayMillis(1)],
    );
    let result = exchange(&mut Command::new(path), &[], 4, patience()).unwrap();
    result.success().unwrap();
    assert_eq!(result.stdout(), b"done");
}

#[test]
fn only_the_child_loses_fuzz_coverage() {
    let flags = [
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=3",
        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
        "-Ccodegen-units=1",
        "--cfg=straumr_probe",
        "-C",
        "passes=sancov-module",
        "-C",
        "link-arg=path with spaces",
    ];
    assert_eq!(
        super::flags::child_flags(&flags.join("\x1f")),
        [
            "-Ccodegen-units=1",
            "--cfg=straumr_probe",
            "-C",
            "link-arg=path with spaces"
        ]
    );
}
