//! Lifecycle and bounded control records for instrument subprocesses.
//! Line exchanges share framing and failure classification. Calls that have
//! to keep a runtime moving poll, and only a child with a progress guard
//! may leave the parent waiting through a whole measurement. The WebSocket
//! peer also uses individual bytes to release a phase without line buffering.
use crate::common::{Failure, Outcome};
use std::{
    io::{self, BufRead as _, BufReader, Read as _},
    process::Command,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
use straumr_test_wait::child::Running;

mod roles;
pub use roles::{Role, is_peer};

pub fn executable() -> Result<std::path::PathBuf, Failure> {
    std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}").into())
}

impl Role {
    pub fn command(self) -> Result<Command, Failure> {
        let mut command = Command::new(executable()?);
        command.args(["--peer", self.name()]);
        Ok(command)
    }

    pub fn forward(self, args: &crate::common::Args) -> Vec<(&'static str, std::ffi::OsString)> {
        self.shared()
            .iter()
            .filter_map(|&key| args.forwarded(key).map(|value| (key, value)))
            .collect()
    }

    pub fn with_plan(self, args: &crate::common::Args) -> Result<Command, Failure> {
        let mut cmd = self.command()?;
        for (key, value) in self.forward(args) {
            cmd.arg(format!("--{key}")).arg(value);
        }
        Ok(cmd)
    }
}

/// Bounds apply to individual control exchanges or gaps in progress.
/// A measurement window may span arbitrarily many such gaps.
pub enum Step {
    Drain,
    Reply,
    Progress,
    /// Only the server instruments start that many connections.
    #[cfg(target_os = "linux")]
    Start,
}

impl Step {
    pub fn limit(self) -> Duration {
        straumr_test_wait::patience()
            * match self {
                Self::Drain => 1,
                Self::Reply => 3,
                Self::Progress => 6,
                #[cfg(target_os = "linux")]
                Self::Start => 12,
            }
    }
}

pub struct Process(Running);

pub trait SpawnPeer {
    fn spawn_peer(&mut self) -> io::Result<Process>;
}

impl SpawnPeer for Command {
    fn spawn_peer(&mut self) -> io::Result<Process> {
        let mut words = self.get_args();
        if words.next().is_some_and(|arg| arg == "--peer") {
            let invalid = |e| io::Error::new(io::ErrorKind::InvalidInput, e);
            let role = words
                .next()
                .and_then(std::ffi::OsStr::to_str)
                .filter(|name| is_peer(name))
                .ok_or_else(|| invalid(Failure::from("unknown peer")))?;
            let args =
                crate::common::Args::parse(&words.map(ToOwned::to_owned).collect::<Vec<_>>())
                    .map_err(invalid)?;
            crate::plan::validate(role, &args, &mut crate::common::Report::default())
                .map_err(invalid)?;
        }
        Running::spawn(crate::window::scrub(self).env_remove(crate::network::LEFT)).map(Process)
    }
}

impl std::ops::Deref for Process {
    type Target = Running;
    fn deref(&self) -> &Running {
        &self.0
    }
}
impl std::ops::DerefMut for Process {
    fn deref_mut(&mut self) -> &mut Running {
        &mut self.0
    }
}

// A failed control step is a peer failure. A data-plane error may
// instead originate in the measured library, so a racing process exit
// is only additional evidence and cannot override that error.
impl Drop for Process {
    #[expect(
        clippy::print_stderr,
        reason = "report peer exit status during cleanup"
    )]
    fn drop(&mut self) {
        if let Ok(Some(status)) = self.0.try_wait()
            && !status.success()
        {
            eprintln!("note: peer {} exited with {status}", self.0.label());
        }
    }
}

impl Process {
    pub fn finish(mut self) -> Outcome {
        (|| {
            drop(self.stdin.take());
            let status = self
                .wait(crate::process::Step::Drain.limit())
                .map_err(|e| format!("waiting for peer {}: {e}", self.label()))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("peer {} ended with {status}", self.label()).into())
            }
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Peer))
    }

    pub fn lines(
        &mut self,
        filter: impl Fn(&str) -> bool + Send + 'static,
    ) -> Result<Lines, Failure> {
        (|| {
            let stdout = self.stdout.take().ok_or("missing peer output pipe")?;
            let (tx, rx) = mpsc::sync_channel(16);
            let pid = self.label();
            std::thread::Builder::new()
                .name("peer-lines".into())
                .spawn(move || {
                    let mut input = BufReader::new(stdout);
                    loop {
                        match record(&mut input) {
                            Ok(None) => break,
                            Ok(Some(line)) => {
                                if filter(&line) && tx.send(Ok(line)).is_err() {
                                    break;
                                }
                            }
                            Err(error) => {
                                let _sent =
                                    tx.send(Err(format!("reading peer {pid}: {error}").into()));
                                break;
                            }
                        }
                    }
                })
                .map_err(|e| format!("starting peer {} reader: {e}", self.label()))?;
            Ok(Lines(rx))
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Peer))
    }
}

const LIMIT: usize = 16 * 1024;
pub fn record(reader: &mut impl io::BufRead) -> io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.take(LIMIT as u64 + 1).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if n > LIMIT || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized or truncated peer record",
        ));
    }
    line.pop();
    if line.ends_with('\r') {
        line.pop();
    }
    Ok(Some(line))
}

pub struct Lines(Receiver<Result<String, Failure>>);
impl Lines {
    pub fn poll(&self, what: &str) -> Result<Option<String>, Failure> {
        match self.0.try_recv() {
            Ok(line) => line.map(Some).map_err(|e| e.at(crate::common::Class::Peer)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(crate::common::Class::Peer.error(format!("peer closed before {what}")))
            }
        }
    }

    /// For a peer that enforces its own progress deadline.
    #[cfg(any(test, target_os = "linux"))]
    pub fn unbounded_next(&self, what: &str) -> Result<String, Failure> {
        (|| {
            self.0
                .recv()
                .map_err(|_| format!("peer closed before {what}"))?
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Peer))
    }

    pub fn next(&self, what: &str, limit: Duration) -> Result<String, Failure> {
        (|| {
            self.0.recv_timeout(limit).map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => format!("timed out waiting for {what}"),
                mpsc::RecvTimeoutError::Disconnected => format!("peer closed before {what}"),
            })?
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Peer))
    }
    pub fn rest(&self) -> Result<Vec<String>, Failure> {
        (|| {
            let mut lines = Vec::new();
            let limit = crate::process::Step::Progress.limit();
            let start = Instant::now();
            loop {
                match self.0.recv_timeout(limit.saturating_sub(start.elapsed())) {
                    Ok(line) if lines.len() < 256 => lines.push(line?),
                    Ok(_) => return Err("too many peer records".to_owned().into()),
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(lines),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err("peer output did not end".to_owned().into());
                    }
                }
            }
        })()
        .map_err(|e: Failure| e.at(crate::common::Class::Peer))
    }
}

#[test]
fn peer_control_records_are_complete_and_bounded() {
    assert_eq!(
        record(&mut &b"ready\r\n"[..]).unwrap().as_deref(),
        Some("ready")
    );
    assert!(record(&mut &b""[..]).unwrap().is_none());
    assert!(record(&mut &b"ready"[..]).is_err());
    assert!(record(&mut vec![b'x'; LIMIT + 1].as_slice()).is_err());
    let (tx, rx) = mpsc::sync_channel(1);
    let lines = Lines(rx);
    assert!(
        lines
            .next("port", Duration::ZERO)
            .unwrap_err()
            .to_string()
            .contains("timed out")
    );
    drop(tx);
    assert!(
        lines
            .next("port", Duration::ZERO)
            .unwrap_err()
            .to_string()
            .contains("closed")
    );
}

#[test]
fn peer_exit_status_and_abandonment() {
    use crate::{network::LEFT, window::FIFO};
    use std::process::Stdio;
    use straumr_test_base::{
        Scratch,
        program::{Action::*, install},
    };
    let scratch = Scratch::new("peer-control");
    let start = |path| {
        Command::new(path)
            .env(FIFO, "parent")
            .env(LEFT, "parent")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn_peer()
            .unwrap()
    };
    let peer = install(
        scratch.path().join("peer.exe"),
        &[Env(FIFO), Env(LEFT), Out(b"ready\n"), Exit(7)],
    );
    let mut child = start(&peer);
    let lines = child.lines(|_| true).unwrap();
    assert_eq!(
        lines
            .next("ready", crate::process::Step::Drain.limit())
            .unwrap(),
        "ready"
    );
    assert!(child.finish().unwrap_err().to_string().contains('7'));
    let blocked = install(scratch.path().join("stalled.exe"), &[Block]);
    let mut stalled = start(&blocked);
    assert!(stalled.wait(Duration::ZERO).unwrap_err().kind() == io::ErrorKind::TimedOut);
    drop(stalled);
    assert!(
        std::panic::catch_unwind(|| {
            let _child = start(&blocked);
            panic!("handshake failed");
        })
        .is_err()
    );
}

#[test]
fn progress_guarded_peer_still_reports_errors_and_eof() {
    let (tx, rx) = mpsc::channel();
    let lines = Lines(rx);
    tx.send(Ok("done".to_owned())).unwrap();
    tx.send(Err("bad record".to_owned().into())).unwrap();
    drop(tx);
    assert_eq!(lines.unbounded_next("work").unwrap(), "done");
    assert_eq!(
        lines.unbounded_next("work").unwrap_err().to_string(),
        "bad record"
    );
    assert!(lines.unbounded_next("work").is_err());
}

use std::collections::BTreeMap;
/// A complete scalar record with optional sparse histogram bins.
pub fn counters(
    line: &str,
    required: &[&str],
    histograms: &[&str],
) -> Result<BTreeMap<String, u64>, Failure> {
    (|| {
        let mut values = BTreeMap::new();
        for word in line.split_whitespace() {
            let (name, value) = word.split_once('=').ok_or("missing counter value")?;
            let bucket = name.split_once("_bits_").is_some_and(|(prefix, bits)| {
                histograms.contains(&prefix)
                    && bits
                        .parse::<u32>()
                        .is_ok_and(|n| n <= 32 && n.to_string() == bits)
            });
            if !bucket && !required.contains(&name) {
                return Err(format!("unknown counter {name}").into());
            }
            let n = value.parse().map_err(|e| format!("counter {name}: {e}"))?;
            if values.insert(name.to_owned(), n).is_some() {
                return Err(format!("duplicate counter {name}").into());
            }
        }
        for &name in required {
            if !values.contains_key(name) {
                return Err(format!("missing counter {name}").into());
            }
        }
        Ok(values)
    })()
    .map_err(|e: Failure| e.at(crate::common::Class::Peer))
}

/// The sender and receiver use the same vocabulary. Each family chooses
/// which step may block and what progress has to occur before the next.
#[macro_export]
macro_rules! control_words {
    ($kind:ident { $($word:ident = $spelling:literal),+ }) => {
        #[derive(Copy, Clone, Eq, PartialEq)]
        enum $kind { $($word),+ }
        impl $kind {
            fn text(self) -> &'static str {
                match self { $(Self::$word => $spelling),+ }
            }
            fn parse(line: &str) -> Result<Self, $crate::common::Failure> {
                match line {
                    $($spelling => Ok(Self::$word),)+
                    _ => Err($crate::common::Class::Peer.error(format!("unexpected control record {line:?}"))),
                }
            }
        }
    }
}
