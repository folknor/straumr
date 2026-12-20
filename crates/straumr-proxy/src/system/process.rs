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

/// Standard output in the C locale. None when the program is missing or says
/// it failed, which is how they report that there is nothing to read. An
/// error when it does not end in time or prints something unreadable.
pub(crate) fn run(
    program: &'static str,
    args: &[&str],
    timeout: Duration,
) -> Result<Option<String>> {
    let fail = |cause| Error::SettingsProgram { program, cause };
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
        let mut out = Vec::new();
        let read = stdout.take(MAX).read_to_end(&mut out);
        let _ = tx.send(read.is_ok().then_some(out));
    });
    let end = Instant::now() + timeout;
    let out = rx.recv_timeout(timeout).ok().flatten();
    let status = loop {
        match child.try_wait() {
            // It can close its output and stay.
            Ok(None) if out.is_some() && Instant::now() < end => {
                thread::sleep(Duration::from_millis(1));
            }
            Ok(Some(status)) => break Some(status),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (Some(out), Some(status)) = (out, status) else {
        return Err(fail(Failure::ReadOutput));
    };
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
        assert!(run("sleep", &["20"], Duration::from_millis(50)).is_err());
        let closed = ["-c", "exec >&-; sleep 20"];
        assert!(run("sh", &closed, Duration::from_millis(50)).is_err());
        assert!(start.elapsed() < long);
    }
}
