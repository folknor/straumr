//! The programs that Unix systems keep their settings behind.
use crate::{
    SettingsProgramFailure as Failure, WorkerFailure,
    tuning::helper,
    work::aside::{
        Unanswered, aside,
        bounded::{Unread, read_output, read_within},
    },
};
use std::{
    io,
    process::{Command, ExitStatus, Stdio},
    sync::Arc,
    time::Instant,
};

use super::HelperEnvironment;
use crate::model::HelperInvocation;
use crate::telemetry::Event;
use straumr_base::time::Cutoff;
use straumr_base::wipe::Zeroizing;
use straumr_diagnostics::report;
use straumr_host::{
    ProcessOwner,
    process::{Cancellation, End, ReaperRefused, cancellation},
};

use crate::model::ProxyHelperQuery;
use straumr_base::{Capacity, Lease};
static HELPERS: Capacity = Capacity::new(helper::READERS);

pub(super) type Ended = (Zeroizing<Vec<u8>>, ExitStatus, straumr_host::ProcessId);
pub(super) type Output = Result<Option<Ended>, Failure>;

#[cfg(any(feature = "pac", not(target_os = "macos")))]
pub(crate) fn execute(
    query: super::query::Query<'_>,
    environment: &HelperEnvironment,
    end: &Cutoff,
) -> Result<Option<Zeroizing<String>>, Failure> {
    let helper = HelperInvocation::new(query.purpose());
    classify(
        helper,
        command(
            helper,
            environment,
            query.program().command(),
            &query.args(),
            end,
        ),
    )
}

/// It is started on a thread that may be left behind as well: the search for it
/// goes through every directory of `PATH`, and one can be on a file server that
/// is gone. The same thread kills it, so it can still be there when this returns,
/// and one that is held up is not killed before it has started.
///
/// The search uses only absolute directories in the captured helper environment.
fn command(
    helper: HelperInvocation,
    environment: &HelperEnvironment,
    name: &str,
    args: &[&str],
    end: &Cutoff,
) -> Output {
    if end.expired() {
        return Err(Failure::Deadline);
    }
    let mut command = Command::new(name);
    environment.apply(&mut command)?;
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
    let (_cancel_on_return, cancel) = cancellation();
    aside(end, &HELPERS, move |slot| {
        supervise(helper, command, slot, cancel, &until)
    })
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
    helper: HelperInvocation,
    done: Output,
) -> Result<Option<Zeroizing<String>>, Failure> {
    let Some((out, status, pid)) = done? else {
        report!(Event::ProxyHelperMissing { helper });
        return Ok(None);
    };
    use crate::model::ProxyHelperExit::*;
    let code = status.code();
    let exit = helper.query.exit(code);
    match exit {
        Success => {}
        Inactive | WarnedAbsence => {
            let code = code.expect("numbered absence");
            report!(Event::ProxyHelperFailed {
                helper,
                pid,
                code,
                exit
            });
            return Ok(None);
        }
        Vanished => {
            return Err(Failure::Vanished {
                helper,
                pid,
                code: code.expect("numbered disappearance"),
            });
        }
        Failed => return Err(Failure::Exit(code)),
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

fn reaper_failure(reason: ReaperRefused) -> Failure {
    Failure::Worker(match reason {
        ReaperRefused::Full(_) => WorkerFailure::Capacity,
        ReaperRefused::Thread(error) => WorkerFailure::Start(error),
    })
}

/// For the reports of its process, which name the program.
pub(super) fn owner(helper: HelperInvocation) -> ProcessOwner {
    let program = match helper.query {
        ProxyHelperQuery::GnomeSettings => crate::SettingsHelper::Gsettings,
        ProxyHelperQuery::NetworkManagerSettings => crate::SettingsHelper::Nmcli,
        ProxyHelperQuery::NetworkManagerLease => crate::SettingsHelper::LEASE,
    };
    ProcessOwner::Helper {
        number: helper.number,
        name: program.command(),
    }
}

/// What the program printed and how it ended. None if there is no such program.
fn supervise(
    helper: HelperInvocation,
    mut command: Command,
    slot: Lease,
    cancel: Cancellation,
    end: &Cutoff,
) -> Output {
    // Held until the program is over and its output is read. Either can take longer than
    // this does.

    let reaper = straumr_host::process::reaper().map_err(reaper_failure)?;
    let (child, streams) = match reaper.spawn(&mut command, owner(helper), Some(Arc::clone(&slot)))
    {
        Ok(child) => child,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::Spawn(error)),
    };
    let pid = child.id();
    let stdout = streams.stdout.ok_or(Failure::MissingOutput)?;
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
    let mut sleeper = straumr_host::Sleeper::alone(straumr_host::BlockingClock::require(
        Arc::clone(end.clock()),
    ));
    let ended = child.wait(cancel, |pause| {
        sleeper.begin();
        // real-time: only the fallback probe follows system time.
        let look = Instant::now() + pause;
        sleeper
            .sleep(end.end(), Some(straumr_host::SystemWake::at(look)), |()| {
                true
            })
            .recheck()
    });
    // The supervisor was consumed by wait. No other observer shares the error.
    let original = |error| Arc::try_unwrap(error).expect("only helper observer");
    match ended {
        None => Err(Failure::Deadline),
        Some(End::Exited(status)) => Ok(Some((out, status, pid))),
        Some(End::Failed(error)) => Err(Failure::Wait(original(error))),
        Some(End::Lost(error)) => Err(Failure::Reaped(original(error))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{thread, time::Duration};
    use straumr_host::SystemClock;
    use straumr_test_support::{HandClock, eventually};

    #[test]
    fn reaper_capacity_is_distinct_from_thread_quota() {
        use straumr_base::Full;
        assert!(matches!(
            reaper_failure(ReaperRefused::Full(Full { limit: 1 })),
            Failure::Worker(WorkerFailure::Capacity)
        ));
        let quota = io::ErrorKind::QuotaExceeded;
        assert!(matches!(
            reaper_failure(ReaperRefused::Thread(quota.into())),
            Failure::Worker(WorkerFailure::Start(e)) if e.kind() == quota
        ));
    }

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
            let clock = HandClock::new();
            let end = Cutoff::after(clock.handle(), long);
            let pid = thread::scope(|scope| {
                let started = scope.spawn(|| {
                    eventually("the helper to run", || file.exists());
                    clock.advance(long);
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
            eventually(&format!("the end of the {name} one"), || !there());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelling_a_helper_interrupts_the_descriptor_wait_without_polling() {
        straumr_test_support::require_process_descriptors();
        straumr_test_support::watched(straumr_test_support::patience(), || {
            let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
            let (writer, cancel) = cancellation();
            let (child, _streams) = straumr_host::process::reaper()
                .unwrap()
                .spawn(
                    straumr_test_support::HostTool::Cat
                        .command()
                        .stdin(Stdio::piped()),
                    owner(helper),
                    None,
                )
                .unwrap();
            drop(writer.expect("a cancellation pipe"));
            assert!(
                child
                    .wait(cancel, |_| panic!("unexpected polling fallback"))
                    .is_none()
            );
        });
    }

    /// After stdout closes the helper can still succeed. Under a frozen
    /// clock the supervisor must back off while watching for this exit.
    #[test]
    fn a_helper_can_exit_after_closing_output_with_the_clock_still() {
        let clock = HandClock::new();
        let end = Cutoff::after(clock.handle(), Duration::from_secs(10));
        let output = run_at("sh", &["-c", "printf done; exec >&-; exec sleep 1"], &end)
            .unwrap()
            .unwrap();
        assert_eq!(output.as_str(), "done");
        // Include startup and both callers of the clock. The former fixed
        // one-millisecond loop alone would usually read it a thousand times.
        let reads = clock.readings().count();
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
        let environment = HelperEnvironment::process();
        let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
        let done = command(helper, &environment, name, args, end);
        classify(helper, done)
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
            let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
            let done = command(helper, &environment, "straumr-helper", &[], &end);
            classify(helper, done)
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
        let shell = command(
            HelperInvocation::new(ProxyHelperQuery::GnomeSettings),
            &none,
            "sh",
            &["-c", ":"],
            &end,
        );
        assert!(matches!(shell, Ok(None)));
    }

    fn run(
        program: &'static str,
        args: &[&str],
        time: impl Into<straumr_base::time::Timeout>,
    ) -> Ran {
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
        for unbounded in [
            straumr_base::time::Timeout::Off,
            straumr_base::time::Timeout::After(Duration::MAX - Duration::from_nanos(1)),
        ] {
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
            let environment = HelperEnvironment::process();
            let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
            let done = command(helper, &environment, "sh", &["-c", script], &end);
            let result = classify(helper, done);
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
