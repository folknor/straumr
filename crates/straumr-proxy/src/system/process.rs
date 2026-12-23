//! The programs that Unix systems keep their settings behind.
use crate::{
    Error, Result, SettingsHelper, SettingsProgramFailure as Failure,
    aside::{Unanswered, Unread, aside, read_within},
    tuning::{HELPER_OUTPUT, HELPER_POLL},
};
use std::{
    io,
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    thread,
};

use straumr_http::Cutoff;
use straumr_tls::Zeroizing;

static READERS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::HELPER_READERS);

/// A program that is ended and reaped with its owner, if it is not over by
/// then. What of that fails nobody can do anything about.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        // Neither does anything to a program that was reaped.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Standard output, untranslated and in UTF-8. None when the program is
/// missing or says it failed, which is how they report that there is nothing
/// to read. An error when it does not end by `end`, is ended by a signal or
/// prints something unreadable.
///
/// It is started on a thread that may be left behind as well: the search for it
/// goes through every directory of `PATH`, and one can be on a file server that
/// is gone. The same thread kills it, so it can still be there when this returns,
/// and one that is held up is not killed before it has started.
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
    let mut command = Command::new(program.command());
    command
        .args(args)
        // In the plain C locale GLib prints a `?` for every letter outside
        // ASCII. A password would be another one, and a `?` in a bypass list
        // is a wildcard. A system without this locale gives that one.
        .env("LC_ALL", "C.UTF-8")
        // It would still choose a translation.
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let until = end.clone();
    let done = aside(end, move || supervise(command, slot, &until));
    let Some((out, status)) = done
        .unwrap_or_else(|why| Err(unanswered(why, Failure::Stopped)))
        .map_err(fail)?
    else {
        straumr_diagnostics::report!(straumr_diagnostics::Event::ProxySettingsHelperMissing);
        return Ok(None);
    };
    match status.code() {
        Some(0) => {}
        Some(code) if nothing(code) => return Ok(None),
        code => return Err(fail(Failure::Exit(code))),
    }
    std::str::from_utf8(&out)
        .map(|text| Some(Zeroizing::new(text.to_owned())))
        .map_err(|_| fail(Failure::InvalidUtf8))
}

fn unanswered(why: Unanswered, gone: Failure) -> Failure {
    match why {
        Unanswered::Expired => Failure::Deadline,
        Unanswered::Gone => gone,
        Unanswered::Start(error) => Failure::WorkerStart(error),
    }
}

type Ended = (Zeroizing<Vec<u8>>, ExitStatus);
/// What the program printed and how it ended. None if there is no such program.
fn supervise(
    mut command: Command,
    slot: async_lock::SemaphoreGuard<'static>,
    end: &Cutoff,
) -> std::result::Result<Option<Ended>, Failure> {
    // Held until the program is over and its output is read, which can take
    // longer. The program goes before this does, however this ends.
    let slot = Arc::new(slot);
    let mut child = match command.spawn() {
        Ok(child) => Running(child),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::Spawn(error)),
    };
    let stdout = child.0.stdout.take().ok_or(Failure::MissingOutput)?;
    let reading = Arc::clone(&slot);
    // A grandchild can hold the pipe open past the kill. If the start of the
    // program took all the time, this does not begin.
    let until = end.clone();
    let out = aside(end, move || {
        let _slot = reading;
        read_within(stdout, HELPER_OUTPUT, &until)
    })
    .map_err(|why| unanswered(why, Failure::ReadOutput))?
    .map_err(|why| match why {
        Unread::Expired => Failure::Deadline,
        Unread::TooLong => Failure::OutputLimit,
        Unread::Failed(_error) => Failure::ReadOutput,
    })?;
    loop {
        match child.0.try_wait() {
            Ok(Some(status)) => return Ok(Some((out, status))),
            // It can close its output and stay.
            Ok(None) if !end.expired() => thread::sleep(HELPER_POLL.min(end.left())),
            Ok(None) => return Err(Failure::Deadline),
            Err(_) => return Err(Failure::Wait),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;
    use straumr_http::SystemClock;

    /// Real time does not end a helper that has begun. That of the caller does,
    /// also where the helper has closed its output.
    #[test]
    fn the_cutoff_of_the_caller_ends_a_helper() {
        let scratch = straumr_test_support::Scratch::new("helper-pid");
        let long = Duration::from_secs(10);
        for (name, closes) in [("open", ""), ("closed", "exec >&-; ")] {
            let file = scratch.path().join(name);
            let shown = file.to_str().unwrap();
            // The name appears with its content.
            let script =
                format!("{closes}echo $$ > \"$1.new\"; mv \"$1.new\" \"$1\"; exec sleep 20");
            let clock = Arc::new(crate::testing::Manual::new());
            let end = Cutoff::after(Arc::<crate::testing::Manual>::clone(&clock), long);
            let begun = crate::tuning::monotonic_now();
            let pid = thread::scope(|scope| {
                let started = scope.spawn(|| {
                    while !file.exists() && begun.elapsed() < long {
                        thread::sleep(Duration::from_millis(1));
                    }
                    clock.pass(long);
                    std::fs::read_to_string(&file).unwrap()
                });
                assert!(matches!(
                    super::run(
                        SettingsHelper::Test("sh"),
                        &["-c", &script, "sh", shown],
                        &end
                    ),
                    Err(Error::SettingsProgram {
                        cause: Failure::Deadline,
                        ..
                    })
                ));
                started.join().unwrap()
            });
            // Killed and reaped, by the thread that was left behind.
            let there = || {
                let args = ["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()];
                run("sh", &args, long).unwrap().is_some()
            };
            while there() {
                assert!(begun.elapsed() < long, "{name}");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// The end of its output is not waited for, nor its own.
    #[test]
    fn a_program_that_prints_too_much_is_ended() {
        let script = "head -c 1048577 /dev/zero; exec sleep 20";
        assert!(matches!(
            run("sh", &["-c", script], Duration::from_secs(10)),
            Err(Error::SettingsProgram {
                cause: Failure::OutputLimit,
                ..
            })
        ));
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
