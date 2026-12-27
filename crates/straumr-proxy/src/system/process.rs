//! The programs that Unix systems keep their settings behind.
use crate::{
    SettingsHelper, SettingsProgramFailure as Failure, WorkerFailure,
    aside::{
        Unanswered, aside,
        bounded::{Unread, read_output, read_within},
    },
    tuning::helper,
};
use std::{
    io,
    process::{Child, Command, ExitStatus, Stdio},
    sync::Arc,
    task::{Context, Wake, Waker},
    thread,
};

use super::HelperEnvironment;
use straumr_crypto::Zeroizing;
use straumr_diagnostics::{
    Event, ProcessOwner, ProxyHelperQuery,
    process::{Reaper, is_gone},
    report,
};
use straumr_http::Cutoff;

static READERS: async_lock::Semaphore = async_lock::Semaphore::new(helper::READERS);

#[cfg(any(feature = "pac", not(target_os = "macos")))]
impl SettingsHelper {
    fn command(self) -> &'static str {
        match self {
            Self::Gsettings => "gsettings",
            Self::Nmcli => "nmcli",
        }
    }
}

/// A cutoff on the injected clock can expire while the thread is parked.
struct Supervisor(thread::Thread);
impl Wake for Supervisor {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// A program that is ended with its owner, if it is not over by then. Nobody waits for that
/// here: the place that it takes stays taken until it has been reaped, or cannot be asked
/// after any more. Empty if the program is not ours any more.
struct Running {
    child: Option<Child>,
    slot: Arc<async_lock::SemaphoreGuard<'static>>,
    reaper: Reaper,
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            // To let go of a place wakes nobody and runs nobody's code: all take one at once
            // or not at all.
            let slot = Box::new(Arc::clone(&self.slot));
            // It tells what fails, and the lookup has its answer without that.
            let _stopped = self
                .reaper
                .stop(child, Some(slot), ProcessOwner::ProxyHelper);
        }
    }
}

pub(super) type Ended = (Zeroizing<Vec<u8>>, ExitStatus);
pub(super) type Output = Result<Option<Ended>, Failure>;

#[cfg(any(feature = "pac", not(target_os = "macos")))]
pub(crate) fn execute(
    environment: &HelperEnvironment,
    program: SettingsHelper,
    args: &[&str],
    end: &Cutoff,
) -> Output {
    command(environment, program.command(), args, end)
}

/// It is started on a thread that may be left behind as well: the search for it
/// goes through every directory of `PATH`, and one can be on a file server that
/// is gone. The same thread kills it, so it can still be there when this returns,
/// and one that is held up is not killed before it has started.
///
/// A pinned environment has the `PATH` for that search, which then goes by nothing
/// else. With that of this process it is the system's, also if there is no `PATH`.
fn command(environment: &HelperEnvironment, name: &str, args: &[&str], end: &Cutoff) -> Output {
    if end.expired() {
        return Err(Failure::Deadline);
    }
    let mut command = Command::new(name);
    environment.apply(&mut command);
    // After the environment, whoever gave it.
    command
        .args(args)
        // GLib reads CHARSET even if C.UTF-8 is unavailable or the caller
        // supplied a different encoding. Substitution with '?' can change
        // a password or introduce a wildcard in a bypass rule.
        .env("CHARSET", "UTF-8")
        .env("LC_ALL", "C.UTF-8")
        // It would still choose a translation.
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let until = end.clone();
    aside(end, &READERS, move |slot| supervise(command, slot, &until))
        .unwrap_or_else(|why| Err(why.into()))
}

/// Standard output, untranslated and in UTF-8. None when the program is
/// missing or says it failed, which is how they report that there is nothing
/// to read. An error when it does not end by `end`, is ended by a signal or
/// prints something unreadable.
///
/// Each query defines which unsuccessful exits mean absence. No other event or error
/// says that one was taken for it, so this reports it. Check this before decoding any
/// partial output of an unsuccessful program.
pub(crate) fn classify(
    query: ProxyHelperQuery,
    done: Output,
    nothing: impl FnOnce(i32) -> bool,
) -> Result<Option<Zeroizing<String>>, Failure> {
    let Some((out, status)) = done? else {
        report!(Event::ProxyHelperMissing { query });
        return Ok(None);
    };
    match status.code() {
        Some(0) => {}
        Some(code) if nothing(code) => {
            report!(Event::ProxyHelperFailed { query, code });
            return Ok(None);
        }
        code => return Err(Failure::Exit(code)),
    }
    std::str::from_utf8(&out)
        .map(|text| Some(Zeroizing::new(text.to_owned())))
        .map_err(|_| Failure::InvalidUtf8)
}

impl From<Unanswered> for Failure {
    fn from(why: Unanswered) -> Self {
        match why {
            Unanswered::Expired => Self::Deadline,
            Unanswered::Worker(why) => Self::Worker(why),
        }
    }
}
/// Of the thread that reads the output. If that one is gone, who runs the program is not.
fn unread(why: Unanswered) -> Failure {
    match why {
        Unanswered::Worker(WorkerFailure::Stopped) => Failure::ReadOutput(None),
        why => why.into(),
    }
}

/// What the program printed and how it ended. None if there is no such program.
fn supervise(
    mut command: Command,
    slot: async_lock::SemaphoreGuard<'static>,
    end: &Cutoff,
) -> Output {
    // Held until the program is over and its output is read. Either can take longer than
    // this does.
    let slot = Arc::new(slot);
    let reaper = straumr_diagnostics::process::reaper()
        .map_err(|error| Failure::Worker(WorkerFailure::Start(error)))?;
    let child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::Spawn(error)),
    };
    let mut running = Running {
        child: Some(child),
        slot: Arc::clone(&slot),
        reaper,
    };
    let output = running.child.as_mut().and_then(|child| child.stdout.take());
    let stdout = output.ok_or(Failure::MissingOutput)?;
    // A grandchild can hold the pipe open past the kill. If the start of the
    // program took all the time, this does not begin.
    let until = end.clone();
    let out = read_output(end, slot, move || {
        read_within(stdout, helper::OUTPUT, &until)
    })
    .map_err(unread)?
    .map_err(|why| match why {
        Unread::Expired => Failure::Deadline,
        Unread::TooLong => Failure::OutputLimit,
        Unread::Failed(error) => Failure::ReadOutput(Some(error)),
    })?;
    // Whoever waits for the program is also the one to kill it, so that it is not reaped
    // by one thread while another is about to signal its number. Back off for a helper
    // that closed stdout early, and wake on the caller's alarm even when the next exit
    // check would come much later.
    let mut alarm = end.alarm();
    let wake = Waker::from(Arc::new(Supervisor(thread::current())));
    let mut context = Context::from_waker(&wake);
    let mut pauses = straumr_time::Backoff::new(helper::FIRST_POLL, helper::MAX_POLL);
    loop {
        let Some(child) = &mut running.child else {
            return Err(Failure::Worker(WorkerFailure::Stopped));
        };
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some((out, status))),
            // It can close its output and stay.
            Ok(None) if alarm.poll(&mut context).is_ready() => return Err(Failure::Deadline),
            Ok(None) => thread::park_timeout(pauses.pause()),
            Err(error) => {
                if !is_gone(&error) {
                    return Err(Failure::Wait(error));
                }
                // Its number can belong to another program by now. The output is there and
                // may be whole, but a program that failed can print a part of its settings,
                // and that it fails is how it says that there are none.
                running.child = None;
                return Err(Failure::Reaped(error));
            }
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
            let begun = crate::testing::monotonic_now();
            let pid = thread::scope(|scope| {
                let started = scope.spawn(|| {
                    while !file.exists() && begun.elapsed() < long {
                        thread::sleep(Duration::from_millis(1));
                    }
                    clock.pass(long);
                    std::fs::read_to_string(&file).unwrap()
                });
                assert!(matches!(
                    run_at("sh", &["-c", &script, "sh", shown], &end),
                    Err(Failure::Deadline)
                ));
                started.join().unwrap()
            });
            // Killed by the thread that was left behind, and reaped.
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

    /// After stdout closes the helper can still succeed. Under a frozen
    /// clock the supervisor must back off while watching for this exit.
    #[test]
    fn a_helper_can_exit_after_closing_output_with_the_clock_still() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use straumr_http::{Clock, Sleep};

        struct Frozen {
            at: std::time::Instant,
            reads: AtomicUsize,
        }
        impl Clock for Frozen {
            fn now(&self) -> std::time::Instant {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.at
            }
            fn sleep_until(&self, _: std::time::Instant) -> Sleep {
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Frozen {
            at: crate::testing::monotonic_now(),
            reads: AtomicUsize::new(0),
        });
        let end = Cutoff::after(Arc::<Frozen>::clone(&clock), Duration::from_secs(10));
        let output = run_at("sh", &["-c", "printf done; exec >&-; exec sleep 1"], &end)
            .unwrap()
            .unwrap();
        assert_eq!(output.as_str(), "done");
        // Include startup and both callers of the clock. The former fixed
        // one-millisecond loop alone would usually read it a thousand times.
        let reads = clock.reads.load(Ordering::SeqCst);
        assert!(reads < 200, "{reads} clock reads");
    }

    /// The end of its output is not waited for, nor its own.
    #[test]
    fn a_program_that_prints_too_much_is_ended() {
        let script = "head -c 1048577 /dev/zero; exec sleep 20";
        assert!(matches!(
            run("sh", &["-c", script], Duration::from_secs(10)),
            Err(Failure::OutputLimit)
        ));
    }

    type Ran = Result<Option<Zeroizing<String>>, Failure>;

    fn run_at(name: &str, args: &[&str], end: &Cutoff) -> Ran {
        let environment = HelperEnvironment::default();
        let done = command(&environment, name, args, end);
        classify(ProxyHelperQuery::GnomeSettings, done, |_| true)
    }

    /// Nothing of this process reaches a helper then, the program is found by the
    /// `PATH` that was given, and the locale is set all the same.
    // Where no helper runs, what was given is not looked at.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_pinned_environment_is_all_that_a_helper_gets() {
        let scratch = straumr_test_support::Scratch::new("helper-path");
        // One name in two directories, and a third without it.
        for (dir, says) in [("one", "first"), ("two", "second"), ("none", "")] {
            let dir = scratch.path().join(dir);
            std::fs::create_dir(&dir).unwrap();
            if says.is_empty() {
                continue;
            }
            let program = dir.join("straumr-helper");
            let script = format!(
                "#!/bin/sh\necho {says} \"$MARK\" \"$HOME\" \"$LC_ALL\" \"$CHARSET\" \"$LANGUAGE\" \"$PATH\"\n"
            );
            std::fs::write(&program, script).unwrap();
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&program, mode).unwrap();
        }
        let at = |dir: &str| scratch.path().join(dir).to_str().unwrap().to_owned();
        let end = Cutoff::after(Arc::new(SystemClock), Duration::from_secs(10));
        let ask = |path: &str| {
            let environment = HelperEnvironment::pinned(
                [
                    ("MARK", "mark"),
                    ("LC_ALL", "C"),
                    ("CHARSET", "ASCII"),
                    ("LANGUAGE", "de"),
                    ("PATH", path),
                ]
                .map(|(name, value)| (name.into(), value.into()))
                .into(),
            )
            .unwrap();
            let done = command(&environment, "straumr-helper", &[], &end);
            classify(ProxyHelperQuery::GnomeSettings, done, |_| false)
                .unwrap()
                .map(|said| said.trim_end().to_owned())
        };
        for (path, expected) in [
            (format!("{}:{}", at("one"), at("two")), Some("first")),
            (format!("{}:.:{}", at("none"), at("two")), Some("second")),
            (at("none"), None),
        ] {
            let seen = path.replace(":.:", ":");
            // `HOME` is not there, so nothing stands for it.
            let expected = expected.map(|says| format!("{says} mark  C.UTF-8 UTF-8  {seen}"));
            assert_eq!(ask(&path), expected);
        }
        // A program that this process would find.
        let none = HelperEnvironment::pinned(vec![("PATH".into(), at("none").into())]).unwrap();
        let shell = command(&none, "sh", &["-c", ":"], &end);
        assert!(matches!(shell, Ok(None)));
    }

    fn run(program: &'static str, args: &[&str], time: Duration) -> Ran {
        run_at(program, args, &Cutoff::after(Arc::new(SystemClock), time))
    }
    #[test]
    fn programs_are_bounded() {
        let long = Duration::from_secs(10);
        assert_eq!(
            run("sh", &["-c", "echo $LC_ALL $CHARSET"], long)
                .unwrap()
                .as_ref()
                .map(|s| s.as_str()),
            Some("C.UTF-8 UTF-8\n")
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
            let environment = HelperEnvironment::default();
            let done = command(&environment, "sh", &["-c", script], &end);
            let result = classify(ProxyHelperQuery::GnomeSettings, done, |code| code == 1);
            assert!(matches!(result, Err(Failure::Exit(c)) if c == code));
        }
        assert!(run("sh", &["-c", "kill -9 $$"], long).is_err());
        assert!(matches!(
            run("sh", &["-c", "printf '\\377'"], long),
            Err(Failure::InvalidUtf8)
        ));
        let start = crate::testing::monotonic_now();
        let is_deadline = |result| matches!(result, Err(Failure::Deadline));
        assert!(is_deadline(run(
            "sleep",
            &["20"],
            Duration::from_millis(50)
        )));
        let closed = ["-c", "exec >&-; exec sleep 20"];
        assert!(is_deadline(run("sh", &closed, Duration::from_millis(50))));
        assert!(start.elapsed() < long);
    }
}
