//! One owner from the moment a process starts, including while its
//! pipes are handed to readers and writers.
use super::{Invocation, PeerOutput, drain};
use crate::{end_of, look_until, until};
use std::{
    io::{self, Write},
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub struct Running {
    child: Child,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
}

impl Running {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        let mut child = cmd.spawn()?;
        Ok(Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take(),
            child,
        })
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// A label for diagnostics, also after the process has ended.
    pub fn label(&self) -> String {
        self.child.id().to_string()
    }

    /// The protocol owner decides when to close stdin.
    pub fn wait(&mut self, limit: Duration) -> io::Result<ExitStatus> {
        self.wait_with(limit, || Ok(()))
    }

    fn wait_with(
        &mut self,
        limit: Duration,
        mut turn: impl FnMut() -> io::Result<()>,
    ) -> io::Result<ExitStatus> {
        look_until(until(limit), || {
            if let Err(error) = turn() {
                return Some(Err(error));
            }
            self.try_wait().transpose()
        })
        .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "child timed out")))
    }

    pub fn stop(&mut self) -> io::Result<()> {
        if matches!(self.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        if let Err(error) = self.child.kill()
            && self.try_wait()?.is_none()
        {
            return Err(error);
        }
        self.child.wait().map(drop)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // A descendant can hold either end of a pipe. Never join here.
        if let Err(error) = self.stop() {
            if !thread::panicking() {
                panic!("reaping child {}: {error}", self.label());
            }
            let _ignored = writeln!(io::stderr(), "reaping child {}: {error}", self.label());
        }
    }
}

struct Budget {
    start: Instant,
    limit: Duration,
}
impl Budget {
    fn left(&self) -> Duration {
        self.limit.saturating_sub(self.start.elapsed())
    }
    fn join<T: Send + 'static>(&self, name: &str, worker: JoinHandle<T>) -> io::Result<T> {
        end_of(worker, self.left())
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("child {name} did not close, a descendant may still hold the pipe"),
                )
            })
            .map(|result| result.unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    }
}

type Reader = JoinHandle<io::Result<(Vec<u8>, [bool; 2])>>;

/// Both pipes are drained concurrently. Protocol tests retain tails and
/// markers. For a peer, exceeding either bound ends the exchange.
pub struct Captured {
    process: Running,
    stdout: Reader,
    stderr: Reader,
    requests: mpsc::Receiver<()>,
    started: mpsc::Receiver<()>,
    writer: Option<JoinHandle<io::Result<()>>>,
    overflow: Arc<AtomicBool>,
    budget: Budget,
}

pub(super) fn too_much() -> io::Error {
    io::Error::other("child output exceeded its limit")
}

impl Captured {
    fn start(
        cmd: &mut Command,
        token: Option<String>,
        limit: Duration,
        max: Option<usize>,
        pipe: bool,
    ) -> io::Result<Self> {
        let mut process = Running::spawn(
            cmd.stdin(if pipe { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )?;
        let budget = Budget {
            start: Instant::now(),
            limit,
        };
        let out = process.stdout.take().unwrap();
        let err = process.child.stderr.take().unwrap();
        let (ready, requests) = mpsc::sync_channel(1);
        let (begin, started) = mpsc::sync_channel(1);
        let overflow = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&overflow);
        let b = Arc::clone(&overflow);
        let stdout = thread::Builder::new()
            .spawn(move || drain(out, token.as_deref(), Some((&ready, &begin)), max, &a))?;
        let stderr = thread::Builder::new().spawn(move || drain(err, None, None, max, &b))?;
        Ok(Self {
            process,
            stdout,
            stderr,
            requests,
            started,
            writer: None,
            overflow,
            budget,
        })
    }

    fn send(&mut self, input: Vec<u8>) -> io::Result<()> {
        let mut stdin = self.process.stdin.take().unwrap();
        self.writer = Some(thread::Builder::new().spawn(move || stdin.write_all(&input))?);
        Ok(())
    }

    /// Start a selected test and confirm its identity before waiting
    /// for its network connection. A stale filter fails here.
    pub fn test(
        mut invocation: Invocation<'_>,
        input: Vec<u8>,
        max: usize,
        limit: Duration,
    ) -> io::Result<Self> {
        let test = invocation.case.test;
        let mut peer = Self::start(
            &mut invocation.command,
            Some(invocation.case.marker()),
            limit,
            Some(max),
            true,
        )?;
        // real-time: startup counts against the same deadline as exit.
        let started = peer.started.recv_timeout(peer.budget.left());
        if peer.overflow.load(Relaxed) {
            return Err(too_much());
        }
        started.map_err(|_| io::Error::other(format!("{test} did not announce its start")))?;
        peer.send(input)?;
        Ok(peer)
    }

    /// Borrow the child to signal it only while its PID is still reserved.
    pub fn live<T>(&mut self, f: impl FnOnce(&Child) -> T) -> io::Result<Option<T>> {
        Ok(self
            .process
            .try_wait()?
            .is_none()
            .then(|| f(&self.process.child)))
    }

    pub fn finish_test(self) -> io::Result<PeerOutput> {
        let (output, seen) = self.finish(&[])?;
        if seen != [true, true] {
            return Err(io::Error::other(format!(
                "incomplete child test: {output:?}"
            )));
        }
        Ok(output)
    }

    fn finish(mut self, steps: &[&dyn Fn()]) -> io::Result<(PeerOutput, [bool; 2])> {
        let mut changes = steps.iter();
        let (answers, rx) = mpsc::sync_channel(1);
        if let Some(mut stdin) = self.process.stdin.take() {
            self.writer = Some(thread::Builder::new().spawn(move || {
                for () in rx {
                    stdin.write_all(b"done\n")?;
                }
                Ok(())
            })?);
        }
        let status = self.process.wait_with(self.budget.left(), || {
            if self.overflow.load(Relaxed) {
                return Err(too_much());
            }
            if self.requests.try_recv().is_ok() {
                changes.next().expect("unexpected fixture change")();
                answers
                    .try_send(())
                    .map_err(|_| io::Error::other("child did not take the fixture change"))?;
            }
            Ok(())
        });
        drop(answers);
        if self.overflow.load(Relaxed) {
            return Err(too_much());
        }
        let status = status?;
        let read = |name, pipe| {
            let result = self.budget.join(name, pipe);
            if self.overflow.load(Relaxed) {
                return Err(too_much());
            }
            result?
        };
        let (stdout, seen) = read("stdout", self.stdout)?;
        let (stderr, _) = read("stderr", self.stderr)?;
        if let Some(writer) = self.writer {
            let written = self.budget.join("stdin", writer)?;
            // A refused handshake may have closed stdin immediately.
            if status.success() || !steps.is_empty() {
                written?;
            }
        }
        assert!(changes.as_slice().is_empty(), "missed fixture change");
        Ok((PeerOutput::new(status, stdout, stderr), seen))
    }
}

/// Send one request. The exit and all three pipes share the deadline.
pub fn exchange(
    cmd: &mut Command,
    input: &[u8],
    max: usize,
    limit: Duration,
) -> io::Result<PeerOutput> {
    let mut peer = Captured::start(cmd, None, limit, Some(max), true)?;
    peer.send(input.to_vec())?;
    peer.finish(&[]).map(|(output, _)| output)
}

pub(super) fn supervise(
    cmd: &mut Command,
    token: Option<String>,
    limit: Duration,
    steps: &[&dyn Fn()],
) -> io::Result<(PeerOutput, [bool; 2])> {
    Captured::start(cmd, token, limit, None, !steps.is_empty())?.finish(steps)
}

#[test]
fn a_pipe_left_open_names_the_likely_cause() {
    let (send, recv) = mpsc::channel();
    let reader = thread::spawn(move || recv.recv());
    let budget = Budget {
        start: Instant::now(),
        limit: Duration::ZERO,
    };
    let error = budget.join("stdout", reader).unwrap_err();
    send.send(()).unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("descendant"));
}
