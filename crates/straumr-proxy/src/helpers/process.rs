//! The programs that Unix systems keep their settings behind.
use crate::error::{SettingsProgramFailure as Failure, WorkerFailure};
use crate::tuning::helper;
use crate::work::aside::{
    Unanswered, aside,
    bounded::{Unread, read_output, read_within},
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
use straumr_host::process::{Cancellation, End, ProcessOwner, ReaperRefused, cancellation};

use crate::model::ProxyHelperQuery;
use straumr_base::{Capacity, Lease};
static HELPERS: Capacity = Capacity::new(helper::READERS);

pub(crate) type Ended = (
    Zeroizing<Vec<u8>>,
    ExitStatus,
    straumr_host::process::ProcessId,
);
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
        command(helper, environment, query.program(), &query.args(), end),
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
    program: crate::error::SettingsHelper,
    args: &[&str],
    end: &Cutoff,
) -> Output {
    if end.expired() {
        return Err(Failure::Deadline);
    }
    // Validate the supervisor's clock before any helper is started.
    let clock = straumr_host::BlockingClock::new(end.clock().clone())
        .ok_or_else(|| Failure::Wait(io::ErrorKind::InvalidInput.into()))?;
    let search = environment.search()?;
    let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    let until = end.clone();
    let (_cancel_on_return, cancel) = cancellation();
    aside(end, &HELPERS, move |slot| {
        let mut denied = None;
        for (index, mut command) in search.commands(program).enumerate() {
            if until.expired() {
                return Err(Failure::Deadline);
            }
            configure(&mut command, &args);
            let reaper = straumr_host::process::reaper().map_err(reaper_failure)?;
            match reaper.spawn(&mut command, owner(helper), Some(Arc::clone(&slot))) {
                Ok((child, streams)) => {
                    report!(Event::ProxyHelperSelected {
                        helper,
                        pid: child.id(),
                        directory: crate::model::HelperDirectoryIndex::new(index),
                    });
                    return supervise(child, streams, slot, cancel, clock, &until);
                }
                // As in a PATH search, a later executable can win over an
                // inaccessible one. Never turn a denied launch into absence.
                Err(e) => match e.kind() {
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {}
                    io::ErrorKind::PermissionDenied => denied = Some(e),
                    _ => return Err(Failure::Spawn(e.into())),
                },
            }
        }
        match denied {
            Some(e) => Err(Failure::Spawn(e.into())),
            None => Ok(None),
        }
    })
    .unwrap_or_else(|why| Err(why.into()))
}

fn configure(command: &mut Command, args: &[String]) {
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
    // Only the bytes are observable here. Invalid UTF-8 does not establish
    // which locale the helper used, and valid substitutions cannot be detected.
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

fn reaper_failure(reason: ReaperRefused) -> Failure {
    Failure::Worker(match reason {
        ReaperRefused::Full(_) => WorkerFailure::Capacity,
        ReaperRefused::Thread(error) => WorkerFailure::Start(error.into()),
    })
}

/// For the reports of its process, which name the program.
pub(super) fn owner(helper: HelperInvocation) -> ProcessOwner {
    let program = match helper.query {
        ProxyHelperQuery::GnomeSettings => crate::error::SettingsHelper::Gsettings,
        ProxyHelperQuery::NetworkManagerSettings => crate::error::SettingsHelper::Nmcli,
        ProxyHelperQuery::NetworkManagerLease => crate::error::SettingsHelper::LEASE,
    };
    ProcessOwner::Helper {
        number: helper.number,
        name: program.command(),
    }
}

/// The slot stays held until both the program and its output are finished.
fn supervise(
    child: straumr_host::process::Supervised,
    streams: straumr_host::process::Streams,
    slot: Lease,
    cancel: Cancellation,
    clock: straumr_host::BlockingClock,
    end: &Cutoff,
) -> Output {
    let pid = child.id();
    let stdout = streams.stdout.ok_or(Failure::MissingOutput)?;
    // A grandchild can hold the pipe open past the kill. If the start of the
    // program took all the time, this does not begin.
    let until = end.clone();
    let out = read_output(end, slot, move || {
        read_within(stdout, helper::OUTPUT, &until)
    })
    .map_err(Failure::from)?
    .map_err(|why| match why {
        Unread::Expired => Failure::Deadline,
        Unread::TooLong => Failure::OutputLimit,
        Unread::Failed(error) => Failure::ReadOutput(error),
    })?;
    let mut sleeper = straumr_host::Sleeper::alone(clock);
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
        Some(End::Failed(error)) => Err(Failure::Wait(original(error).into())),
        Some(End::Lost(error)) => Err(Failure::Reaped(original(error).into())),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{thread, time::Duration};
    use straumr_host::SystemClock;
    use straumr_test_base::{
        Scratch,
        program::{
            Action::{
                Block, CloseStdout, DelayMillis, Env, Exit, Flood, Out, PublishPid, Terminate,
            },
            install,
        },
    };
    use straumr_test_support::HandClock;
    use straumr_test_wait::eventually;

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
        let scratch = straumr_test_base::Scratch::new("helper-pid");
        let long = Duration::from_secs(10);
        for (name, closes) in [("open", false), ("closed", true)] {
            let dir = scratch.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            let mut actions = Vec::new();
            if closes {
                actions.push(CloseStdout);
            }
            actions.extend([PublishPid, Block]);
            let file = install(dir.join("gsettings"), &actions).with_added_extension("pid");
            let environment = HelperEnvironment::fixture(&dir);
            let clock = HandClock::new();
            let end = Cutoff::after(clock.handle(), long);
            let pid = thread::scope(|scope| {
                let started = scope.spawn(|| {
                    eventually("the helper to run", || file.exists());
                    clock.advance(long);
                    std::fs::read_to_string(&file).unwrap()
                });
                assert!(matches!(ask(&environment, &end), Err(Failure::Deadline)));
                started.join().unwrap()
            });
            // Killed by the thread that was left behind, and reaped.
            let pid = rustix::process::Pid::from_raw(pid.parse().unwrap()).unwrap();
            eventually(&format!("the end of the {name} one"), || {
                rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH)
            });
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelling_a_helper_interrupts_the_descriptor_wait_without_polling() {
        straumr_test_base::require_process_descriptors();
        straumr_test_wait::watched(straumr_test_wait::patience(), || {
            let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
            let (writer, cancel) = cancellation();
            let scratch = Scratch::new("helper-cancel");
            let peer = install(scratch.path().join("gsettings"), &[Block]);
            let (child, _streams) = straumr_host::process::reaper()
                .unwrap()
                .spawn(
                    Command::new(peer).stdin(Stdio::piped()),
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
        let output = run_at(&[Out(b"done"), CloseStdout, DelayMillis(1000)], &end)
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
        assert!(matches!(
            run(&[Flood(1_048_577), Block], Duration::from_secs(10)),
            Err(Failure::OutputLimit)
        ));
    }

    type Ran = Result<Option<Zeroizing<String>>, Failure>;

    fn ask(environment: &HelperEnvironment, end: &Cutoff) -> Ran {
        let helper = HelperInvocation::new(ProxyHelperQuery::GnomeSettings);
        classify(
            helper,
            command(
                helper,
                environment,
                crate::error::SettingsHelper::Gsettings,
                &[],
                end,
            ),
        )
    }

    fn run_at(actions: &[straumr_test_base::program::Action<'_>], end: &Cutoff) -> Ran {
        let scratch = Scratch::new("helper");
        install(scratch.path().join("gsettings"), actions);
        ask(&HelperEnvironment::fixture(scratch.path()), end)
    }

    /// A real peer in the current directory, one in a relative directory and
    /// one on the inherited PATH must all lose to the pinned search.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_pinned_environment_is_all_that_a_helper_gets() {
        const CASE: straumr_test_wait::child::Case<'static> = straumr_test_wait::child::Case::new(
            "helpers::process::tests::a_pinned_environment_is_all_that_a_helper_gets",
            "path",
        );
        let Some(entered) = CASE.enter() else {
            let scratch = Scratch::new("helper-path");
            for dir in ["", "relative", "session", "one", "two", "none", "denied"] {
                let path = scratch.path().join(dir);
                if !dir.is_empty() {
                    std::fs::create_dir(&path).unwrap();
                }
                if dir == "none" {
                    continue;
                }
                if dir == "denied" {
                    std::fs::write(path.join("gsettings"), b"").unwrap();
                    continue;
                }
                install(
                    path.join("gsettings"),
                    &[
                        Out(dir.as_bytes()),
                        Out(b"|"),
                        Env("MARK"),
                        Out(b"|"),
                        Env("HOME"),
                        Out(b"|"),
                        Env("LC_ALL"),
                        Out(b"|"),
                        Env("CHARSET"),
                        Out(b"|"),
                        Env("LANGUAGE"),
                        Out(b"|"),
                        Env("PATH"),
                    ],
                );
            }
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .current_dir(scratch.path())
                .env("PATH", scratch.path().join("session"))
                .env("HOME", "private");
            CASE.select(child).run();
            return;
        };
        let root = std::env::current_dir().unwrap();
        let at = |dir: &str| root.join(dir).to_str().unwrap().to_owned();
        let end = Cutoff::after(Arc::new(SystemClock), Duration::from_secs(10));
        let session = HelperEnvironment::process();
        assert_eq!(
            ask(&session, &end).unwrap().unwrap().as_str(),
            format!("session||private|C.UTF-8|UTF-8||{}", at("session"))
        );
        let pinned = |path: &str| {
            HelperEnvironment::pinned(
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
        };
        for bad in ["", "::", ".:relative"] {
            assert!(matches!(
                pinned(bad),
                Err(crate::LookupError::Invalid(crate::InvalidInput::HelperPath))
            ));
        }
        for (first, second, winner, index) in [
            ("one", "two", "one", 0),
            ("two", "one", "two", 0),
            ("none", "two", "two", 1),
            ("denied", "one", "one", 1),
        ] {
            let path = format!(":relative:{}::.:{}:", at(first), at(second));
            let env = pinned(&path).unwrap();
            let (result, events) = straumr_diagnostics::gather(|| ask(&env, &end));
            let expected = format!("{winner}|mark||C.UTF-8|UTF-8||{}:{}", at(first), at(second));
            assert_eq!(result.unwrap().unwrap().as_str(), expected);
            assert_eq!(events.len(), 1);
            assert!(
                matches!(events[0].get(), Some(Event::ProxyHelperSelected { helper, pid, directory })
                if helper.query == ProxyHelperQuery::GnomeSettings && pid.0 != 0
                && directory == crate::model::HelperDirectoryIndex::new(index))
            );
        }
        let missing = pinned(&format!(":relative:.:{}", at("none"))).unwrap();
        assert!(ask(&missing, &end).unwrap().is_none());
        let denied = pinned(&format!("{}:{}", at("denied"), at("none"))).unwrap();
        assert!(
            matches!(ask(&denied, &end), Err(Failure::Spawn(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        entered.complete();
    }

    fn run(
        actions: &[straumr_test_base::program::Action<'_>],
        time: impl Into<straumr_base::time::Timeout>,
    ) -> Ran {
        run_at(actions, &Cutoff::after(Arc::new(SystemClock), time))
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn helper_output_requires_utf8_even_with_a_conflicting_locale() {
        let scratch = Scratch::new("helper-encoding");
        let environment = HelperEnvironment::pinned(
            [
                ("PATH", scratch.path().to_str().unwrap()),
                ("LC_ALL", "C"),
                ("CHARSET", "ASCII"),
                ("LANGUAGE", "de"),
            ]
            .map(|(name, value)| (name.into(), value.into()))
            .into(),
        )
        .unwrap();
        let read = |bytes: &[u8]| {
            install(
                scratch.path().join("gsettings"),
                &[
                    Env("LC_ALL"),
                    Out(b"|"),
                    Env("CHARSET"),
                    Out(b"|"),
                    Env("LANGUAGE"),
                    Out(b"|"),
                    Out(bytes),
                ],
            );
            ask(
                &environment,
                &Cutoff::after(Arc::new(SystemClock), Duration::from_secs(10)),
            )
        };
        assert_eq!(
            read("blå.例".as_bytes()).unwrap().unwrap().as_str(),
            "C.UTF-8|UTF-8||blå.例"
        );
        assert!(matches!(read(b"bl\xe5"), Err(Failure::InvalidUtf8)));
    }

    #[test]
    fn programs_are_bounded() {
        let long = Duration::from_secs(10);
        assert_eq!(
            run(
                &[Env("LC_ALL"), Out(b" "), Env("CHARSET"), Out(b"\n")],
                long
            )
            .unwrap()
            .unwrap()
            .as_str(),
            "C.UTF-8 UTF-8\n"
        );
        for unbounded in [
            straumr_base::time::Timeout::Off,
            straumr_base::time::Timeout::After(Duration::MAX - Duration::from_nanos(1)),
        ] {
            let out = run(&[Out(b"x\n")], unbounded).unwrap();
            assert_eq!(out.as_ref().map(|s| s.as_str()), Some("x\n"));
        }
        assert!(run(&[Out(b"x\n"), Exit(1)], long).unwrap().is_none());
        let scratch = Scratch::new("missing");
        let end = Cutoff::after(Arc::new(SystemClock), long);
        assert!(
            ask(&HelperEnvironment::fixture(scratch.path()), &end)
                .unwrap()
                .is_none()
        );
        for (action, code) in [(Exit(3), Some(3)), (Terminate, None)] {
            assert!(matches!(run(&[action], long), Err(Failure::Exit(c)) if c == code));
        }
        assert!(matches!(
            run(&[Out(b"\xff")], long),
            Err(Failure::InvalidUtf8)
        ));
        let start = crate::testing::monotonic_now();
        for actions in [&[Block][..], &[CloseStdout, Block]] {
            assert!(matches!(
                run(actions, Duration::from_millis(50)),
                Err(Failure::Deadline)
            ));
        }
        assert!(start.elapsed() < long);
    }
}
