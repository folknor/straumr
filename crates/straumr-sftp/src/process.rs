//! Shared process failure and stderr collection.

use std::io::{self, Read};
use std::process::ExitStatus;
use std::time::Duration;

use crate::error::{Failure, PipeFailure, PipeOp, sanitize};

/// Process outcome and bounded stderr collected independently by the driver.
#[derive(Debug, Default)]
pub(crate) struct ProcessFailure {
    exit: Option<ExitStatus>,
    wait_error: Option<PipeFailure>,
    bytes: Vec<u8>,
    cut: bool,
    read_error: Option<PipeFailure>,
    /// Whether the stream has ended.
    ended: bool,
    /// Whom to wake when it ends.
    #[cfg(feature = "tokio")]
    pub(crate) waker: Option<std::task::Waker>,
}

impl ProcessFailure {
    pub(crate) fn record_read(&mut self, buf: &[u8], result: std::io::Result<usize>) -> bool {
        let count = result.unwrap_or_else(|error| {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpReadFailed {
                stderr: true,
                kind: error.kind(),
            });
            self.read_error = Some(PipeFailure::new(PipeOp::ReadStderr, &error));
            0
        });
        self.push(&buf[..count]);
        self.ended = count == 0;
        #[cfg(feature = "tokio")]
        if self.ended
            && let Some(waker) = self.waker.take()
        {
            waker.wake();
        }
        self.ended
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > STDERR_TAIL {
            self.bytes.drain(..self.bytes.len() - STDERR_TAIL);
            self.cut = true;
        }
    }

    pub(crate) fn observe_wait(&mut self, result: io::Result<Option<ExitStatus>>) {
        match result {
            Ok(Some(exit)) => self.exit = Some(exit),
            Ok(None) => {}
            Err(error) => {
                self.wait_error = Some(PipeFailure::new(PipeOp::Wait, &error));
            }
        }
    }

    pub(crate) fn is_complete(&self) -> bool {
        (self.exit.is_some() || self.wait_error.is_some()) && self.ended
    }

    pub(crate) fn failure(&self) -> Failure {
        let text = sanitize(self.bytes.strip_suffix(b"\r\n").unwrap_or(&self.bytes));
        // sanitize has turned the CR of every CRLF into visible text.
        let text = text.replace("\\r\n", "\n");
        let mut text = text.trim();
        if self.cut {
            // The first line has lost its start and could now read as another.
            text = text.split_once('\n').map_or("", |(_, rest)| rest);
        }
        Failure {
            exit_code: self.exit.and_then(|exit| exit.code()),
            #[cfg(unix)]
            signal: self
                .exit
                .and_then(|exit| std::os::unix::process::ExitStatusExt::signal(&exit)),
            #[cfg(not(unix))]
            signal: None,
            message: text.to_owned(),
            io: self.read_error.or(self.wait_error),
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
        Err(error) => Some(PipeFailure::new(PipeOp::Reap, &error)),
    };
    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
    if let Err(error) = kill(child) {
        failure.get_or_insert(PipeFailure::new(PipeOp::Kill, &error));
        report_stop_failure(&error);
    }
    match try_wait(child) {
        Ok(Some(_)) => (false, failure),
        Ok(None) => (true, failure),
        Err(error) => {
            failure.get_or_insert(PipeFailure::new(PipeOp::Reap, &error));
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

pub(crate) fn prepare_process(
    command: &mut std::process::Command,
) -> impl Fn(std::io::Error) -> crate::Error + use<> {
    pipe_stdio(command);
    let program = command.get_program().to_owned();
    move |source| crate::Error::Spawn {
        program: program.clone(),
        source,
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

    pub(crate) fn finish(&self) -> String {
        let mut bytes = Vec::new();
        if let Ok(file) = std::fs::File::open(self.0.join("ssh.log")) {
            drop(file.take(STDERR_TAIL as u64).read_to_end(&mut bytes));
        }
        // Unix unlinks an open log immediately. On platforms where the
        // child still holds it open, the process retains the cleanup guard.
        self.remove();
        let text = String::from_utf8_lossy(&bytes);
        if text.lines().any(|line| {
            line.split_once(":check_host_key():")
                .is_some_and(|(file, message)| {
                    file.ends_with("sshconnect.c")
                        && message.contains("): Warning: Permanently added '")
                        && message.ends_with("to the list of known hosts.")
                })
        }) {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpHostKeyAccepted);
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

// OpenSSH sshconnect.c emits host-key refusal and sshconnect2.c reports
// exhausted authentication methods. These strings are diagnostic categories.

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(failure.io.unwrap().kind, io::ErrorKind::PermissionDenied);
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
