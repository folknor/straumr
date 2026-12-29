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
fn drain(
    mut pipe: impl Read,
    token: &str,
    step: Option<&std::sync::mpsc::SyncSender<()>>,
) -> (Vec<u8>, [bool; 2]) {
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
                if !token.is_empty()
                    && line == b"@step"
                    && let Some(step) = step
                {
                    let _result = step.try_send(());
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
    supervise(cmd, test, case, limit, Some(completes), &[])
}

/// Synchronize one change of a fixture with a child blocked on stdin.
pub fn step() {
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n@step").unwrap();
    out.flush().unwrap();
    drop(out);
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line, "done\n");
}

pub fn run_steps(cmd: &mut Command, test: &str, case: &str, steps: &[&dyn Fn()]) {
    let result = supervise(cmd, test, case, patience(), Some(true), steps);
    assert!(result.status.success(), "{test}: {result:?}");
}

/// A peer may emit private binary material. Never format its stdout.
pub fn checked(cmd: &mut Command, label: &str, max: usize) -> Vec<u8> {
    // A truncated tail always exceeds the caller's maximum.
    assert!(max < CAP);
    let output = supervise(cmd, label, "", patience(), None, &[]);
    assert!(
        output.status.success() && output.stdout.len() <= max,
        "{label}: {}, stdout length {} (limit {max}), stderr: {}",
        output.status,
        output.stdout.len(),
        String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1024)])
    );
    output.stdout
}

fn supervise(
    cmd: &mut Command,
    test: &str,
    case: &str,
    limit: Duration,
    completes: Option<bool>,
    steps: &[&dyn Fn()],
) -> Output {
    let mut child = cmd
        .stdin(if steps.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("launch {test}: {error}"));
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let token = completes.map_or_else(String::new, |_| marker(test, case));
    let (ready, requests) = std::sync::mpsc::sync_channel(1);
    let stdout = thread::spawn(move || drain(out, &token, Some(&ready)));
    let stderr = thread::spawn(move || drain(err, "", None).0);
    let mut changes = steps.iter();
    let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        look_until(until(limit), || {
            if requests.try_recv().is_ok() {
                changes.next().expect("unexpected fixture change")();
                child.stdin.as_mut().unwrap().write_all(b"done\n").unwrap();
            }
            child.try_wait().transpose()
        })
    }));
    let status = match waited {
        Ok(status) => status,
        Err(panic) => {
            let _result = child.kill();
            let _result = child.wait();
            std::panic::resume_unwind(panic);
        }
    };
    if !matches!(status, Some(Ok(_))) {
        let _result = child.kill();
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
    assert!(
        changes.as_slice().is_empty(),
        "{test}: missed fixture change"
    );
    if let Some(completes) = completes {
        assert_eq!(seen, [true, completes], "{test}: {result:?}");
    }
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
                "steps" => {
                    step();
                    step();
                }
                "stall" => loop {
                    std::thread::park();
                },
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
        assert!(
            std::panic::catch_unwind(|| run(&mut command(NAME, "loud"), NAME, "steps")).is_err()
        );
        for id in ["failure", "loud"] {
            assert!(
                std::panic::catch_unwind(|| checked(&mut command(NAME, id), id, 1024)).is_err()
            );
        }
        assert!(!checked(&mut command(NAME, "early"), "short", 1024).is_empty());
        let calls = std::cell::Cell::new(0);
        let count = || calls.set(calls.get() + 1);
        run_steps(
            &mut command(NAME, "steps"),
            NAME,
            "steps",
            &[&count, &count],
        );
        assert_eq!(calls.get(), 2);
        let timeout = std::panic::catch_unwind(|| {
            observe(
                &mut command(NAME, "stall"),
                NAME,
                "stall",
                Duration::from_millis(50),
                true,
            );
        })
        .unwrap_err();
        assert!(
            timeout
                .downcast_ref::<String>()
                .unwrap()
                .contains("timed out")
        );
        let result = observe(&mut command(NAME, "loud"), NAME, "loud", patience(), true);
        assert!(result.status.success());
        assert_eq!(result.stdout.len(), CAP);
        assert_eq!(result.stderr.len(), CAP);
    }
}
