//! The programs that Unix systems keep their settings behind.
use crate::{Error, Result, SettingsProgramFailure as Failure};
use std::{
    io::{self, Read},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// More than any settings dump holds.
const MAX: u64 = 1 << 20;
// A reader whose pipe is still held by a descendant keeps its permit.
static READERS: async_lock::Semaphore = async_lock::Semaphore::new(16);

/// Standard output in the C locale. None when the program is missing or says
/// it failed, which is how they report that there is nothing to read. An
/// error when it does not end in time or prints something unreadable.
pub(crate) fn run(
    program: &'static str,
    args: &[&str],
    timeout: Duration,
) -> Result<Option<String>> {
    let fail = |cause| Error::SettingsProgram { program, cause };
    let slot = READERS
        .try_acquire()
        .ok_or_else(|| fail(Failure::ReaderCapacity))?;
    let child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ProxySettingsHelperMissing);
            return Ok(None);
        }
        Err(error) => return Err(fail(Failure::Spawn(error))),
    };
    let Some(stdout) = child.stdout.take() else {
        return Err(fail(Failure::MissingOutput));
    };
    let (tx, rx) = mpsc::channel();
    // Not joined: a grandchild can hold the pipe open past the kill.
    thread::spawn(move || {
        let _slot = slot;
        let mut out = Vec::new();
        let read = stdout.take(MAX).read_to_end(&mut out);
        drop(tx.send(read.is_ok().then_some(out)));
    });
    let end = Instant::now() + timeout;
    let out = match rx.recv_timeout(timeout) {
        Ok(Some(out)) => Ok(out),
        Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => Err(Failure::ReadOutput),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Failure::Deadline),
    };
    let result = out.and_then(|out| {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok((out, status)),
                // It can close its output and stay.
                Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(1)),
                Ok(None) => break Err(Failure::Deadline),
                Err(_) => break Err(Failure::Wait),
            }
        }
    });
    let (out, status) = result.map_err(|cause| {
        drop(child.kill());
        drop(child.wait());
        fail(cause)
    })?;
    if out.len() as u64 == MAX {
        return Err(fail(Failure::OutputLimit));
    }
    if !status.success() {
        return Ok(None);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|_| fail(Failure::InvalidUtf8))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn programs_are_bounded() {
        let long = Duration::from_secs(10);
        assert_eq!(
            run("sh", &["-c", "echo $LC_ALL"], long).unwrap().as_deref(),
            Some("C\n")
        );
        assert_eq!(run("sh", &["-c", "echo x; exit 1"], long).unwrap(), None);
        assert_eq!(run("straumr-no-such-program", &[], long).unwrap(), None);
        let start = Instant::now();
        let is_deadline = |result| {
            matches!(
                result,
                Err(Error::SettingsProgram {
                    cause: Failure::Deadline,
                    ..
                })
            )
        };
        assert!(is_deadline(run(
            "sleep",
            &["20"],
            Duration::from_millis(50)
        )));
        let closed = ["-c", "exec >&-; sleep 20"];
        assert!(is_deadline(run("sh", &closed, Duration::from_millis(50))));
        assert!(start.elapsed() < long);
    }
}
