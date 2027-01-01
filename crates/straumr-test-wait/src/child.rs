//! Run a single test with process-wide settings. A second exact filter
//! identifies the invocation without relying on inherited environment.
mod running;
use crate::patience;
pub use running::{Captured, Running, exchange};
use std::{
    io::{Read, Write},
    process::{Command, Output},
    time::Duration,
};

const PREFIX: &str = "@straumr-child=";
const CAP: usize = 128 * 1024;

/// The exact harness filter and its second, case-specific marker.
#[derive(Clone, Copy)]
pub struct Case<'a> {
    test: &'a str,
    id: &'a str,
}

static ENTERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn entered() -> bool {
    ENTERED.load(std::sync::atomic::Ordering::Acquire)
}

fn selected(test: &str) -> Option<String> {
    let prefix = format!("{PREFIX}{test}=");
    std::env::args_os().find_map(|arg| Some(arg.to_str()?.strip_prefix(&prefix)?.to_owned()))
}

/// A multi-case test dispatches on the id that it actually announced.
pub fn enter_selected(test: &str) -> Option<Entered> {
    let id = selected(test)?;
    Some(Case::new(test, &id).announce())
}

impl<'a> Case<'a> {
    pub const fn new(test: &'a str, id: &'a str) -> Self {
        Self { test, id }
    }

    fn marker(self) -> String {
        format!("{PREFIX}{}={}", self.test, self.id)
    }

    pub fn enter(self) -> Option<Entered> {
        (selected(self.test).as_deref() == Some(self.id)).then(|| self.announce())
    }

    fn announce(self) -> Entered {
        assert!(
            !ENTERED.swap(true, std::sync::atomic::Ordering::AcqRel),
            "child already entered"
        );
        let marker = self.marker();
        record("start", &marker);
        Entered {
            marker,
            id: self.id.to_owned(),
        }
    }

    pub fn command(self) -> Invocation<'a> {
        self.select(Command::new(std::env::current_exe().unwrap()))
    }

    /// Select this test under a wrapper such as Valgrind.
    pub fn select(self, mut command: Command) -> Invocation<'a> {
        command
            .args(["--exact", self.test, "--nocapture", "--test-threads=1"])
            .arg(self.marker());
        Invocation {
            command,
            case: self,
        }
    }
}

/// Only an explicit completion counts. Death tests never send one.
#[must_use]
pub struct Entered {
    marker: String,
    id: String,
}

impl Entered {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn complete(self) {
        assert!(
            ENTERED.swap(false, std::sync::atomic::Ordering::AcqRel),
            "child never entered"
        );
        record("done", &self.marker);
    }
}

fn record(phase: &str, marker: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{phase} {marker}").unwrap();
    out.flush().unwrap();
}

/// Keep the command and the records its parent expects inseparable.
#[must_use = "run the selected test or pass it to Captured::test"]
pub struct Invocation<'a> {
    command: Command,
    case: Case<'a>,
}

impl Invocation<'_> {
    pub fn ignored(&mut self) {
        self.command.arg("--ignored");
    }

    pub fn env(&mut self, name: &str, value: impl AsRef<std::ffi::OsStr>) {
        self.command.env(name, value);
    }

    /// Clear both common spellings before supplying the values of this case.
    pub fn environment<'a>(
        &mut self,
        clear: impl IntoIterator<Item = &'a str>,
        values: &[(&str, &str)],
    ) {
        for name in clear {
            self.command
                .env_remove(name)
                .env_remove(name.to_ascii_lowercase());
        }
        self.command.envs(values.iter().copied());
    }

    pub fn run(self) {
        self.run_steps(&[]);
    }

    pub fn run_steps(self, steps: &[&dyn Fn()]) {
        let test = self.case.test;
        let result = self.supervise(patience(), Ends::Completes, steps);
        assert!(result.status.success(), "{test}: {result:?}");
    }

    pub fn observe(self, limit: Duration, ends: Ends) -> Output {
        self.supervise(limit, ends, &[])
    }

    fn supervise(mut self, limit: Duration, ends: Ends, steps: &[&dyn Fn()]) -> Output {
        let test = self.case.test;
        let (result, seen) =
            running::supervise(&mut self.command, Some(self.case.marker()), limit, steps)
                .unwrap_or_else(|error| panic!("{test} ({limit:?}): {error}"));
        let output = result.into_test_output();
        assert_eq!(
            seen,
            [true, ends == Ends::Completes],
            "{test}: expected start and end={ends:?}: {output:?}"
        );
        output
    }
}

// Drain even after the diagnostic buffer fills. Keep the tail, including
// completion. Start and completion records are tracked independently.
fn drain(
    mut pipe: impl Read,
    token: Option<&str>,
    signals: Option<(
        &std::sync::mpsc::SyncSender<()>,
        &std::sync::mpsc::SyncSender<()>,
    )>,
    max: Option<usize>,
    overflow: &std::sync::atomic::AtomicBool,
) -> std::io::Result<(Vec<u8>, [bool; 2])> {
    let records = token.map(|token| [format!("start {token}"), format!("done {token}")]);
    let mut seen = [false; 2];
    let mut line = Vec::new();
    let mut tail = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = match pipe.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            read => read?,
        };
        if n == 0 {
            break;
        }
        if max.is_some_and(|max| n > max - tail.len()) {
            overflow.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(running::too_much());
        }
        if let Some(records) = &records {
            for &b in &buf[..n] {
                if b == b'\n' {
                    for (record, found) in records.iter().zip(&mut seen) {
                        *found |= line == record.as_bytes();
                    }
                    if let Some((step, begin)) = signals {
                        if line == b"@step" {
                            let _result = step.try_send(());
                        }
                        if line == records[0].as_bytes() {
                            let _result = begin.try_send(());
                        }
                    }
                    line.clear();
                } else if line.len() <= records[0].len() {
                    line.push(b);
                }
            }
        }
        tail.extend_from_slice(&buf[..n]);
        if max.is_none() && tail.len() > CAP * 2 {
            tail.drain(..tail.len() - CAP);
        }
    }
    if max.is_none() {
        tail.drain(..tail.len().saturating_sub(CAP));
    }
    Ok((tail, seen))
}

/// Keep process-wide state separate even when a harness gains other tests.
pub fn isolated(test: &str, limit: Duration, work: impl FnOnce()) {
    let case = Case::new(test, "isolated");
    if let Some(entered) = case.enter() {
        work();
        entered.complete();
    } else {
        let result = case.command().observe(limit, Ends::Completes);
        assert!(result.status.success(), "{test}: {result:?}");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ends {
    Completes,
    Dies,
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
    pub fn status(&self) -> std::process::ExitStatus {
        self.status
    }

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
    let limit = patience();
    let (output, _) = running::supervise(cmd, None, limit, &[])
        .unwrap_or_else(|error| panic!("{program} ({limit:?}): {error}"));
    assert!(
        output.status.success() && output.stdout.len() <= max,
        "{program}: {output:?} (stdout limit {max})"
    );
    output.into_stdout()
}

#[cfg(test)]
mod tests {
    use super::*;
    const NAME: &str = "child::tests::child_protocol";

    #[test]
    #[expect(clippy::print_stdout, reason = "exercise child output capture")]
    fn child_protocol() {
        if let Some(entered) = enter_selected(NAME) {
            match entered.id() {
                "early" => return,
                "excess" => {
                    std::io::stdout().write_all(&[b'x'; 4096]).unwrap();
                    std::io::stdout().flush().unwrap();
                    loop {
                        std::thread::park();
                    }
                }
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
                    entered.complete();
                    println!("private stdout");
                    panic!("private stderr");
                }
                _ => unreachable!(),
            }
            entered.complete();
            return;
        }
        for (test, id) in [("absent", "missing"), (NAME, "early"), (NAME, "failure")] {
            assert!(std::panic::catch_unwind(|| Case::new(test, id).command().run()).is_err());
        }
        assert!(
            std::panic::catch_unwind(|| Invocation {
                command: Case::new(NAME, "loud").command().command,
                case: Case::new(NAME, "steps")
            }
            .run())
            .is_err()
        );
        for id in ["failure", "loud"] {
            let failure = std::panic::catch_unwind(|| {
                checked(
                    Case::new(NAME, id)
                        .command()
                        .command
                        .arg("private argument"),
                    1024,
                )
            })
            .unwrap_err();
            let message = failure.downcast_ref::<String>().unwrap();
            assert!(message.contains("stdout") && message.contains("stderr"));
            assert!(!message.contains("private"));
        }
        assert!(!checked(&mut Case::new(NAME, "early").command().command, 1024).is_empty());
        let excess = exchange(
            &mut Case::new(NAME, "excess").command().command,
            &[],
            1024,
            patience(),
        )
        .unwrap_err();
        assert!(excess.to_string().contains("exceeded"));
        let absent = Captured::test(
            Case::new("absent", "missing").command(),
            vec![],
            8192,
            patience(),
        )
        .err()
        .unwrap();
        assert!(absent.to_string().contains("did not announce"));
        let calls = std::cell::Cell::new(0);
        let count = || calls.set(calls.get() + 1);
        Case::new(NAME, "steps")
            .command()
            .run_steps(&[&count, &count]);
        assert_eq!(calls.get(), 2);
        let timeout = std::panic::catch_unwind(|| {
            Case::new(NAME, "stall")
                .command()
                .observe(Duration::from_millis(50), Ends::Completes);
        })
        .unwrap_err();
        assert!(
            timeout
                .downcast_ref::<String>()
                .unwrap()
                .contains("timed out")
        );
        let result = Case::new(NAME, "loud")
            .command()
            .observe(patience(), Ends::Completes);
        assert!(result.status.success());
        assert_eq!(result.stdout.len(), CAP);
        assert_eq!(result.stderr.len(), CAP);
    }
}
