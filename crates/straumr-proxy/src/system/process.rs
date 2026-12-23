//! The programs that Unix systems keep their settings behind.
use crate::{
    Error, Result, SettingsHelper, SettingsProgramFailure as Failure,
    tuning::{HELPER_OUTPUT, HELPER_POLL, NoAnswer, answer},
};
use std::{
    io::{self, Read},
    process::{Command, Stdio},
    thread,
};

use straumr_http::Cutoff;
use straumr_tls::Zeroizing;

// A reader whose pipe is still held by a descendant keeps its permit.
static READERS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::HELPER_READERS);

/// Standard output, untranslated and in UTF-8. None when the program is
/// missing or says it failed, which is how they report that there is nothing
/// to read. An error when it does not end by `end`, is ended by a signal or
/// prints something unreadable.
#[cfg(unix)]
pub(crate) fn run(
    program: SettingsHelper,
    args: &[&str],
    end: &Cutoff,
) -> Result<Option<Zeroizing<String>>> {
    run_unless(program, args, end, |_| true)
}

/// The same where only some exit codes say that there is nothing to read. Any
/// other one is an error.
pub(crate) fn run_unless(
    program: SettingsHelper,
    args: &[&str],
    end: &Cutoff,
    nothing: impl FnOnce(i32) -> bool,
) -> Result<Option<Zeroizing<String>>> {
    let fail = |cause| Error::SettingsProgram { program, cause };
    if end.expired() {
        return Err(fail(Failure::Deadline));
    }
    let slot = READERS
        .try_acquire()
        .ok_or_else(|| fail(Failure::ReaderCapacity))?;
    let child = Command::new(program.command())
        .args(args)
        // In the plain C locale GLib prints a `?` for every letter outside
        // ASCII. A password would be another one, and a `?` in a bypass list
        // is a wildcard. A system without this locale gives that one.
        .env("LC_ALL", "C.UTF-8")
        // It would still choose a translation.
        .env_remove("LANGUAGE")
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
    let Some(mut stdout) = child.stdout.take() else {
        return Err(fail(Failure::MissingOutput));
    };
    let (tx, rx) = async_channel::bounded(1);
    // Not joined: a grandchild can hold the pipe open past the kill.
    let reader = thread::Builder::new().spawn(move || {
        let _slot = slot;
        // Read directly into one wiped allocation, including on a read error
        // or when the caller drops its receiver before the child exits.
        let mut out = Zeroizing::new(vec![0; HELPER_OUTPUT]);
        let mut len = 0;
        while len < out.len() {
            match stdout.read(&mut out[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
        drop(tx.try_send((out, len)));
    });
    let out = reader.map_err(Failure::Spawn).and_then(|_| {
        answer(end, &rx).map_err(|why| match why {
            NoAnswer::Gone => Failure::ReadOutput,
            NoAnswer::Expired => Failure::Deadline,
        })
    });
    let result = out.and_then(|out| {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok((out, status)),
                // It can close its output and stay.
                Ok(None) if !end.expired() => {
                    thread::sleep(HELPER_POLL.min(end.left()));
                }
                Ok(None) => break Err(Failure::Deadline),
                Err(_) => break Err(Failure::Wait),
            }
        }
    });
    let ((out, len), status) = result.map_err(|cause| {
        drop(child.kill());
        drop(child.wait());
        fail(cause)
    })?;
    if len == HELPER_OUTPUT {
        return Err(fail(Failure::OutputLimit));
    }
    match status.code() {
        Some(0) => {}
        Some(code) if nothing(code) => return Ok(None),
        code => return Err(fail(Failure::Exit(code))),
    }
    std::str::from_utf8(&out[..len])
        .map(|text| Some(Zeroizing::new(text.to_owned())))
        .map_err(|_| fail(Failure::InvalidUtf8))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };
    use straumr_http::{Clock, SystemClock};

    /// Not the system's time: it goes on by a second with each reading. A new
    /// deadline on the system's clock would let the helper sleep on.
    #[test]
    fn the_cutoff_of_the_caller_ends_a_helper() {
        struct Ticking(Mutex<Instant>);
        impl Clock for Ticking {
            fn now(&self) -> Instant {
                let mut now = self.0.lock().unwrap();
                *now += Duration::from_secs(1);
                *now
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::ready(()))
            }
        }
        let start = crate::tuning::monotonic_now();
        for script in ["sleep 20", "exec >&-; sleep 20"] {
            let clock = Arc::new(Ticking(Mutex::new(start)));
            let end = Cutoff::after(clock, Duration::from_secs(600));
            assert!(matches!(
                super::run(SettingsHelper::Test("sh"), &["-c", script], &end),
                Err(Error::SettingsProgram {
                    cause: Failure::Deadline,
                    ..
                })
            ));
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    fn run(
        program: &'static str,
        args: &[&str],
        time: Duration,
    ) -> Result<Option<Zeroizing<String>>> {
        super::run(
            SettingsHelper::Test(program),
            args,
            &Cutoff::after(Arc::new(SystemClock), time),
        )
    }
    #[test]
    fn programs_are_bounded() {
        let long = Duration::from_secs(10);
        assert_eq!(
            run("sh", &["-c", "echo $LC_ALL"], long)
                .unwrap()
                .as_ref()
                .map(|s| s.as_str()),
            Some("C.UTF-8\n")
        );
        for unbounded in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
            let out = run("sh", &["-c", "echo x"], unbounded).unwrap();
            assert_eq!(out.as_ref().map(|s| s.as_str()), Some("x\n"));
        }
        assert!(
            run("sh", &["-c", "echo x; exit 1"], long)
                .unwrap()
                .is_none()
        );
        assert!(run("straumr-no-such-program", &[], long).unwrap().is_none());
        for (script, code) in [("exit 3", Some(3)), ("kill -9 $$", None)] {
            let end = Cutoff::after(Arc::new(SystemClock), long);
            let result =
                super::run_unless(SettingsHelper::Test("sh"), &["-c", script], &end, |code| {
                    code == 1
                });
            assert!(matches!(
                result,
                Err(Error::SettingsProgram { cause: Failure::Exit(c), .. }) if c == code
            ));
        }
        assert!(run("sh", &["-c", "kill -9 $$"], long).is_err());
        assert!(matches!(
            run("sh", &["-c", "printf '\\377'"], long),
            Err(Error::SettingsProgram {
                cause: Failure::InvalidUtf8,
                ..
            })
        ));
        let start = crate::tuning::monotonic_now();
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
