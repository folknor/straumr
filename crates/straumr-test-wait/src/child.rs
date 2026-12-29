//! Run a single test with process-wide settings. A second exact filter
//! identifies the invocation without relying on inherited environment.
use crate::{joined, look_until, patience, until};
use std::{
    io::{Read, Write},
    process::{Command, Output, Stdio},
    thread,
    time::Duration,
};

const PREFIX: &str = "@straumr-child=";
const CAP: usize = 128 * 1024;

fn marker(test: &str, case: &str) -> String {
    format!("{PREFIX}{test}={case}")
}

pub fn case(test: &str) -> Option<String> {
    let prefix = marker(test, "");
    std::env::args_os().find_map(|arg| Some(arg.to_str()?.strip_prefix(&prefix)?.to_owned()))
}

pub fn enter(test: &str, case_id: &str) -> bool {
    if case(test).as_deref() != Some(case_id) {
        return false;
    }
    record("start", test, case_id);
    true
}

fn record(phase: &str, test: &str, case: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{phase} {}", marker(test, case)).unwrap();
    out.flush().unwrap();
}

pub fn complete(test: &str, case: &str) {
    record("done", test, case);
}

pub fn command(test: &str, case: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    select(&mut cmd, test, case);
    cmd
}

pub fn select(cmd: &mut Command, test: &str, case: &str) {
    cmd.args(["--exact", test, "--nocapture", "--test-threads=1"])
        .arg(marker(test, case));
}

// Drain even after the diagnostic buffer fills. Keep the tail, including
// completion. Start and completion records are tracked independently.
fn drain(mut pipe: impl Read, token: String) -> (Vec<u8>, [bool; 2]) {
    let records = [format!("start {token}"), format!("done {token}")];
    let mut seen = [false; 2];
    let mut line = Vec::new();
    let mut tail = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = match pipe.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            read => read.unwrap(),
        };
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if b == b'\n' {
                for (record, found) in records.iter().zip(&mut seen) {
                    *found |= line == record.as_bytes();
                }
                line.clear();
            } else if line.len() <= records[0].len() {
                line.push(b);
            }
        }
        tail.extend_from_slice(&buf[..n]);
        if tail.len() > CAP * 2 {
            tail.drain(..tail.len() - CAP);
        }
    }
    tail.drain(..tail.len().saturating_sub(CAP));
    (tail, seen)
}

/// Keep process-wide state separate even when a harness gains other tests.
pub fn isolated(test: &str, work: impl FnOnce()) {
    if enter(test, "isolated") {
        work();
        complete(test, "isolated");
    } else {
        run(&mut command(test, "isolated"), test, "isolated");
    }
}

pub fn run(cmd: &mut Command, test: &str, case: &str) {
    let result = observe(cmd, test, case, patience(), true);
    assert!(result.status.success(), "{test}: {result:?}");
}

pub fn observe(
    cmd: &mut Command,
    test: &str,
    case: &str,
    limit: Duration,
    completes: bool,
) -> Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let token = marker(test, case);
    let stdout = thread::spawn(move || drain(out, token));
    let stderr = thread::spawn(move || drain(err, String::new()).0);
    let status = look_until(until(limit), || child.try_wait().transpose());
    if !matches!(status, Some(Ok(_))) {
        let _ = child.kill();
        child.wait().unwrap();
    }
    let (stdout, seen) = joined("child stdout", patience(), stdout);
    let stderr = joined("child stderr", patience(), stderr);
    let status = status
        .unwrap_or_else(|| panic!("{test} timed out after {limit:?}"))
        .unwrap();
    let result = Output {
        status,
        stdout,
        stderr,
    };
    assert_eq!(seen, [true, completes], "{test}: {result:?}");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const NAME: &str = "child::tests::child_protocol";

    #[test]
    fn child_protocol() {
        if let Some(id) = case(NAME) {
            assert!(enter(NAME, &id));
            match id.as_str() {
                "early" => return,
                "loud" => {
                    let data = vec![b'x'; CAP * 3];
                    std::io::stdout().write_all(&data).unwrap();
                    std::io::stderr().write_all(&data).unwrap();
                }
                "failure" => {
                    complete(NAME, &id);
                    panic!("after completion");
                }
                _ => unreachable!(),
            }
            complete(NAME, &id);
            return;
        }
        for (test, id) in [("absent", "missing"), (NAME, "early"), (NAME, "failure")] {
            assert!(std::panic::catch_unwind(|| run(&mut command(test, id), test, id)).is_err());
        }
        let result = observe(&mut command(NAME, "loud"), NAME, "loud", patience(), true);
        assert!(result.status.success());
        assert_eq!(result.stdout.len(), CAP);
        assert_eq!(result.stderr.len(), CAP);
    }
}
