//! Shared process failure and stderr collection.

use std::io::{self, Read, Seek, SeekFrom};
use std::process::ExitStatus;
use std::time::Duration;

use crate::ForeignText;
use crate::error::{Failure, PipeFailure, PipeOp};

/// Process outcome and bounded stderr collected independently by the driver.
/// No Debug, which would show the output.
#[derive(Default)]
pub(crate) struct ProcessFailure {
    exit: Option<ExitStatus>,
    wait_error: Option<PipeFailure>,
    bytes: Vec<u8>,
    /// Whether `bytes` begins inside a line.
    cut: bool,
    read_error: Option<PipeFailure>,
    /// Whether the stream has ended.
    ended: bool,
    /// Whom to wake when it ends. Its owner does that, after it has let go of
    /// the lock around this: a waker can poll the waiting task at once, and
    /// that asks here again.
    #[cfg(feature = "tokio")]
    pub(crate) waker: Option<std::task::Waker>,
}

impl ProcessFailure {
    /// Without a pipe there is no end of it to wait for.
    pub(crate) fn new(collects_stderr: bool) -> Self {
        Self {
            ended: !collects_stderr,
            ..Self::default()
        }
    }

    pub(crate) fn record_read(&mut self, buf: &[u8], result: std::io::Result<usize>) -> bool {
        let count = result.unwrap_or_else(|error| {
            self.read_error = Some(PipeFailure::new(PipeOp::ReadStderr, error));
            0
        });
        self.push(&buf[..count]);
        self.ended = count == 0;
        self.ended
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > STDERR_TAIL {
            let surplus = self.bytes.len() - STDERR_TAIL;
            self.cut = self.bytes[surplus - 1] != b'\n';
            self.bytes.drain(..surplus);
        }
    }

    pub(crate) fn observe_wait(&mut self, result: io::Result<Option<ExitStatus>>) {
        match result {
            Ok(Some(exit)) => self.exit = Some(exit),
            Ok(None) => {}
            Err(error) => {
                self.wait_error = Some(PipeFailure::new(PipeOp::Wait, error));
            }
        }
    }

    pub(crate) fn is_complete(&self) -> bool {
        (self.exit.is_some() || self.wait_error.is_some()) && self.ended
    }

    pub(crate) fn failure(&self) -> Failure {
        // The CR of every CRLF goes, and no other.
        let mut text = Vec::with_capacity(self.bytes.len());
        for (at, &byte) in self.bytes.iter().enumerate() {
            if byte != b'\r' || self.bytes.get(at + 1) != Some(&b'\n') {
                text.push(byte);
            }
        }
        let mut text = text.as_slice();
        if self.cut {
            // The first line has lost its start and could now read as another.
            let end = text.iter().position(|&b| b == b'\n');
            text = end.map_or(&[], |end| &text[end + 1..]);
        }
        let text = text.trim_ascii();
        Failure {
            exit_code: self.exit.and_then(|exit| exit.code()),
            #[cfg(unix)]
            signal: self
                .exit
                .and_then(|exit| std::os::unix::process::ExitStatusExt::signal(&exit)),
            #[cfg(not(unix))]
            signal: None,
            message: ForeignText::new(text),
            io: self
                .read_error
                .as_ref()
                .or(self.wait_error.as_ref())
                .cloned(),
            cleanup: None,
        }
    }
}

pub(crate) struct Backoff(Duration);

impl Default for Backoff {
    fn default() -> Self {
        Self(REAP_BACKOFF_INITIAL)
    }
}

impl Backoff {
    pub(crate) fn next(&mut self) -> Duration {
        let pause = self.0;
        self.0 = (pause * 2).min(REAP_BACKOFF_MAX);
        pause
    }
}

/// Returns whether a deferred reap is still needed and the first cleanup error.
pub(crate) fn stop<C>(
    child: &mut C,
    mut try_wait: impl FnMut(&mut C) -> io::Result<Option<ExitStatus>>,
    kill: impl FnOnce(&mut C) -> io::Result<()>,
) -> (bool, Option<PipeFailure>) {
    let mut failure = match try_wait(child) {
        Ok(Some(_)) => return (false, None),
        Ok(None) => None,
        Err(error) => Some(PipeFailure::new(PipeOp::Reap, error)),
    };
    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
    if let Err(error) = kill(child) {
        report_stop_failure(&error);
        failure.get_or_insert(PipeFailure::new(PipeOp::Kill, error));
    }
    match try_wait(child) {
        Ok(Some(_)) => (false, failure),
        Ok(None) => (true, failure),
        Err(error) => {
            failure.get_or_insert(PipeFailure::new(PipeOp::Reap, error));
            (true, failure)
        }
    }
}

pub(crate) fn report_stop_failure(error: &io::Error) {
    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopFailed {
        kind: error.kind()
    });
}

pub(crate) const STDERR_TAIL: usize = 16 * 1024;
const REAP_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
const REAP_BACKOFF_MAX: Duration = Duration::from_millis(50);

pub(crate) fn pipe_stdio(command: &mut std::process::Command) {
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
}

/// Without a file, standard error is a pipe too.
pub(crate) fn prepare_process(
    command: &mut std::process::Command,
    stderr: Option<std::fs::File>,
) -> impl Fn(std::io::Error) -> crate::Error + use<> {
    pipe_stdio(command);
    if let Some(stderr) = stderr {
        command.stderr(stderr);
    }
    |source| crate::Error::Spawn {
        source: source.into(),
    }
}

pub(crate) struct HostKeyLog(std::path::PathBuf);

impl HostKeyLog {
    pub(crate) fn path(&self) -> std::path::PathBuf {
        self.0.join("ssh.log")
    }

    pub(crate) fn new() -> Option<Self> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
            })
            .ok()?;
        let dir =
            std::env::temp_dir().join(format!("straumr-ssh-{:032x}", u128::from_ne_bytes(nonce)));
        #[cfg_attr(not(unix), expect(unused_mut, reason = "only Unix sets a mode"))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).ok()?;
        let log = Self(dir);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(log.0.join("ssh.log")).ok()?;
        Some(log)
    }

    pub(crate) fn finish(&self) -> ForeignText {
        let message = std::fs::File::open(self.path())
            .map(Self::read_log)
            .unwrap_or_default();
        // Unix unlinks an open log immediately. On platforms where the
        // child still holds it open, the process retains the cleanup guard.
        self.remove();
        message
    }

    fn read_log(mut file: impl Read + Seek) -> ForeignText {
        // A key can be accepted early, but the reason for a failed login
        // comes last. Bound both reads even if ssh is still writing.
        let mut bytes = Vec::new();
        drop((&mut file).take(STDERR_TAIL as u64).read_to_end(&mut bytes));
        let text = String::from_utf8_lossy(&bytes);
        if records_host_key(&text) {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpHostKeyAccepted);
        }
        if bytes.len() == STDERR_TAIL
            && let Ok(length) = file.seek(SeekFrom::End(0))
            && length > STDERR_TAIL as u64
        {
            // Include one byte before the tail so push can tell whether
            // the first retained line is whole.
            let count = STDERR_TAIL as u64 + 1;
            bytes.clear();
            if file.seek(SeekFrom::Start(length - count)).is_ok() {
                drop(file.take(count).read_to_end(&mut bytes));
            }
        }
        let mut tail = ProcessFailure::default();
        tail.push(&bytes);
        tail.failure().message
    }

    fn remove(&self) {
        drop(std::fs::remove_file(self.0.join("ssh.log")));
        drop(std::fs::remove_dir(&self.0));
    }
}

impl Drop for HostKeyLog {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Whether `ssh` says in its log that it has recorded a new host key: OpenSSH
/// sshconnect.c check_host_key, behind the place in the source that `LogVerbose`
/// adds. Since 8.7 that has the process in brackets too. The place counts only at
/// the start of a line, and only before the server is quoted.
fn records_host_key(log: &str) -> bool {
    log.lines()
        .take_while(|line| !crate::ssh::quotes_server(line))
        .any(|line| {
            line.split_once(":check_host_key():")
                .is_some_and(|(file, message)| {
                    file.ends_with("sshconnect.c")
                        && !file.contains(": ")
                        && message.contains(": Warning: Permanently added '")
                        && message.ends_with("to the list of known hosts.")
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_local_log_classifies_the_last_failure_and_drops_a_cut_line() {
        let denial = "user@host: Permission denied (publickey).";
        let mut log = vec![b'x'; STDERR_TAIL * 2];
        log.extend_from_slice(b"Host key verification failed.\n");
        log.extend_from_slice(denial.as_bytes());
        let message = HostKeyLog::read_log(io::Cursor::new(log));
        assert_eq!(message, denial);
        assert!(matches!(
            crate::ssh::Startup::classify(Failure::default(), Some(message)),
            crate::Error::Authentication(_)
        ));
    }

    #[test]
    fn only_ssh_itself_records_a_host_key() {
        let added = "Warning: Permanently added 'h' (ED25519) to the list of known hosts.";
        let place = "sshconnect.c:check_host_key():1437";
        for tag in [
            place.to_owned(),
            format!("{place} (pid=7)"),
            format!("{place} (bin=/usr/bin/ssh, pid=7)"),
        ] {
            let line = format!("{tag}: {added}");
            assert!(records_host_key(&line), "{line}");
            assert!(records_host_key(&format!("other\r\n{line}\r\nother")));
            // Said by the server, in the line that quotes it and in one more.
            for gap in ["", "\n"] {
                let text = format!("Received disconnect from h port 22:2: {gap}{line}");
                assert!(!records_host_key(&text), "{text:?}");
            }
            assert!(!records_host_key(&format!("x: {line}")));
        }
        assert!(!records_host_key(added));
    }

    #[test]
    fn wait_failure_and_stderr_end_are_both_required_for_completion() {
        let mut state = ProcessFailure::default();
        state.observe_wait(Err(io::ErrorKind::PermissionDenied.into()));
        assert!(!state.is_complete());
        assert!(!state.record_read(b"detail", Ok(6)));
        assert!(state.record_read(&[], Ok(0)));
        assert!(state.is_complete());
        let failure = state.failure();
        assert_eq!(failure.message, "detail");
        assert_eq!(
            failure.io.unwrap().source.kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_whole_line_behind_a_cut_one_is_kept() {
        for end in ["", "\n"] {
            let mut state = ProcessFailure::default();
            state.push(b"cut\n");
            state.push(&vec![b'x'; STDERR_TAIL - 1]);
            state.push(end.as_bytes());
            assert_eq!(state.failure().message.as_bytes().len(), STDERR_TAIL - 1);
        }
    }

    #[test]
    fn cleanup_retains_kill_error_and_requests_deferred_reap() {
        let (reap, failure) = stop(
            &mut (),
            |()| Ok(None),
            |()| Err(io::ErrorKind::PermissionDenied.into()),
        );
        assert!(reap);
        assert_eq!(failure.unwrap().operation, PipeOp::Kill);
    }
}
