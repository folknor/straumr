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

static ENTERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn entered() -> bool {
    ENTERED.load(std::sync::atomic::Ordering::Acquire)
}

pub fn enter(test: &str, case_id: &str) -> bool {
    if case(test).as_deref() != Some(case_id) {
        return false;
    }
    assert!(
        !ENTERED.swap(true, std::sync::atomic::Ordering::AcqRel),
        "child already entered"
    );
    record("start", test, case_id);
    true
}

fn record(phase: &str, test: &str, case: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{phase} {}", marker(test, case)).unwrap();
    out.flush().unwrap();
}

pub fn complete(test: &str, case: &str) {
    assert_eq!(self::case(test).as_deref(), Some(case));
    assert!(
        ENTERED.swap(false, std::sync::atomic::Ordering::AcqRel),
        "child never entered"
    );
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
pub fn isolated(test: &str, limit: Duration, work: impl FnOnce()) {
    if enter(test, "isolated") {
        work();
        complete(test, "isolated");
    } else {
        let result = observe(
            &mut command(test, "isolated"),
            test,
            "isolated",
            limit,
            Ends::Completes,
        );
        assert!(result.status.success(), "{test}: {result:?}");
    }
}

pub fn run(cmd: &mut Command, test: &str, case: &str) {
    let result = observe(cmd, test, case, patience(), Ends::Completes);
    assert!(result.status.success(), "{test}: {result:?}");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ends {
    Completes,
    Dies,
}

pub fn observe(cmd: &mut Command, test: &str, case: &str, limit: Duration, ends: Ends) -> Output {
    supervise(cmd, test, case, limit, Some(ends), &[]).into_test_output()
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
    let result =
        supervise(cmd, test, case, patience(), Some(Ends::Completes), steps).into_test_output();
    assert!(result.status.success(), "{test}: {result:?}");
}

// Never format a Command, Output or UTF-8 conversion error here. Even a failed
// key conversion can have written a PEM prefix to either pipe.
pub struct PeerOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl std::fmt::Debug for PeerOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.summary())
    }
}

impl PeerOutput {
    pub fn new(status: std::process::ExitStatus, stdout: Vec<u8>, stderr: Vec<u8>) -> Self {
        Self {
            status,
            stdout,
            stderr,
        }
    }

    // Only a re-run of our own tests can show both pipes on failure.
    fn into_test_output(self) -> Output {
        Output {
            status: self.status,
            stdout: self.stdout,
            stderr: self.stderr,
        }
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    pub fn into_stdout(self) -> Vec<u8> {
        self.stdout
    }

    pub fn summary(&self) -> String {
        format!(
            "{}, stdout {} bytes, stderr {} bytes",
            self.status,
            self.stdout.len(),
            self.stderr.len()
        )
    }

    pub fn console_contains(&self, needle: &str) -> bool {
        [&self.stdout, &self.stderr]
            .into_iter()
            .any(|pipe| String::from_utf8_lossy(pipe).contains(needle))
    }

    pub fn success(&self) -> Result<(), String> {
        if self.status.success() {
            Ok(())
        } else {
            Err(self.summary())
        }
    }
}

/// Both pipes and even the arguments can contain private material, so a failure
/// names the program alone.
pub fn checked(cmd: &mut Command, max: usize) -> Vec<u8> {
    // A truncated tail always exceeds the caller's maximum.
    assert!(max < CAP);
    let program = cmd.get_program().to_string_lossy().into_owned();
    let output = supervise(cmd, &program, "", patience(), None, &[]);
    assert!(
        output.status.success() && output.stdout.len() <= max,
        "{program}: {output:?} (stdout limit {max})"
    );
    output.into_stdout()
}

fn supervise(
    cmd: &mut Command,
    test: &str,
    case: &str,
    limit: Duration,
    protocol: Option<Ends>,
    steps: &[&dyn Fn()],
) -> PeerOutput {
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
    let token = protocol.map_or_else(String::new, |_| marker(test, case));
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
    let result = PeerOutput::new(status, stdout, stderr);
    assert!(
        changes.as_slice().is_empty(),
        "{test}: missed fixture change"
    );
    if let Some(ends) = protocol
        && seen != [true, ends == Ends::Completes]
    {
        let output = result.into_test_output();
        panic!("{test}: expected start and end={ends:?}, saw {seen:?}: {output:?}");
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
                    println!("private stdout");
                    panic!("private stderr");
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
            let failure = std::panic::catch_unwind(|| {
                checked(command(NAME, id).arg("private argument"), 1024)
            })
            .unwrap_err();
            let message = failure.downcast_ref::<String>().unwrap();
            assert!(message.contains("stdout") && message.contains("stderr"));
            assert!(!message.contains("private"));
        }
        assert!(!checked(&mut command(NAME, "early"), 1024).is_empty());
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
                Ends::Completes,
            );
        })
        .unwrap_err();
        assert!(
            timeout
                .downcast_ref::<String>()
                .unwrap()
                .contains("timed out")
        );
        let result = observe(
            &mut command(NAME, "loud"),
            NAME,
            "loud",
            patience(),
            Ends::Completes,
        );
        assert!(result.status.success());
        assert_eq!(result.stdout.len(), CAP);
        assert_eq!(result.stderr.len(), CAP);
    }
}
