//! These cases compare the lifetime of the same held sessions. The selected case determines the duration and the evidence the plan requires.
//!
//! `sftp-idle`: what blocking sessions cost while nobody uses them, and how
//! they let go of their stderr worker.
//!
//! `--case idle` opens `--sessions` sessions with
//! `Sftp::from_command(sftp-server)`, then makes no call for `--seconds`.
//! `sftp-server` keeps its stderr open while it lives, so each session's
//! `straumr-stderr` worker stays in its read-or-wait loop the whole window. The
//! idle timeout only runs while a call waits, so it never ends an idle
//! session; it is set past the run anyway. The result is what the window
//! cost, read from the sidecar's WINDOW_START..WINDOW_END phase
//! (`vol_cs_delta` over sessions x seconds, `avg_cores`); the report says
//! the window held `live_sessions` sessions and `stderr_threads` workers.
//!
//! `--case stop-to-join` starts each server through `sh`, which first
//! leaves a helper behind holding the stderr pipe's write end, as a
//! `ProxyCommand` grandchild can. The window closes every session and waits
//! until no `straumr-stderr` worker is left, or `--hold` has passed. A worker
//! that cannot be stopped while stderr is open shows as a window as long as
//! the hold and `stderr_threads_left` above zero, so a change that strands
//! the worker cannot pass for one that saves wake-ups.
//!
//! `--driver tokio` does the same with sessions of the Tokio driver, on one
//! runtime on the thread of the instrument. What reads stderr there is a task
//! for each session, reported as `stderr_tasks`, and for `stop-to-join` the
//! runtime's tasks are counted until none is left, `stderr_tasks_left`. Such a
//! task can also be one that waits for a process to end.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;

use ::tokio::runtime::Handle;
use straumr_host::stream::{AfterRead, after_read};
use straumr_sftp::{SessionOptions, SessionTimeout, Sftp, tokio};

use super::open::{Driver, Holders, WORKER, runtime, say, sftp_server};
use crate::common::{Args, Failure, Outcome, Report};
use straumr_bench::procfs::threads_named;

/// Runs `sftp-idle`.
pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    if !cfg!(target_os = "linux") {
        return Err("sftp-idle requires Linux thread counters in /proc"
            .to_owned()
            .into());
    }
    let case = args.string("case")?;
    let driver = Driver::take(args, report)?;
    let server = sftp_server(args)?;
    let sessions = args.u64("sessions")?;
    report.describe(field::CASE, case.as_str());
    report.measure(field::SESSIONS, sessions);
    if case == "idle" {
        let seconds = args.u64("seconds")?;
        args.finish()?;
        match driver {
            Driver::Blocking => idle(&server, sessions, seconds, report, setup),
            Driver::Tokio => {
                runtime()?.block_on(tokio_idle(&server, sessions, seconds, report, setup))
            }
        }
    } else {
        let hold = args.u64("hold")?;
        args.finish()?;
        match driver {
            Driver::Blocking => stop_to_join(&server, sessions, hold, report, setup),
            Driver::Tokio => {
                runtime()?.block_on(tokio_stop(&server, sessions, hold, report, setup))
            }
        }
    }
}

/// Timeouts past `seconds`, within the one day a timeout may be.
fn options(seconds: u64) -> Result<SessionOptions, Failure> {
    let long = Duration::from_secs(seconds.saturating_add(600).min(86_400));
    let long = SessionTimeout::new(long).map_err(|e| e.to_string())?;
    Ok(SessionOptions {
        idle_timeout: long,
        shutdown_timeout: SessionTimeout::new(Duration::from_secs(30))
            .map_err(|e| e.to_string())?,
        ..SessionOptions::default()
    })
}

/// Opens `count` sessions over `command()`, and fails unless they run one
/// stderr worker each.
fn open(
    count: u64,
    options: &SessionOptions,
    command: impl Fn() -> Result<Command, Failure>,
) -> Result<Vec<Sftp>, Failure> {
    let mut sessions = Vec::new();
    for n in 0..count {
        let sftp = Sftp::from_command(command()?, options.clone())
            .map_err(|e| format!("session {n}: {e}"))?;
        sessions.push(sftp);
    }
    let workers = threads_named(&WORKER.thread_name())?;
    if workers != count {
        return Err(format!(
            "expected {count} {} threads, found {workers}",
            WORKER.thread_name()
        )
        .into());
    }
    Ok(sessions)
}

fn idle(
    server: &Path,
    count: u64,
    seconds: u64,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let options = options(seconds)?;
    let sessions = open(count, &options, || Ok(Command::new(server)))?;

    let measuring = setup.open();
    thread::sleep(Duration::from_secs(seconds));
    let measured = measuring.close();
    let window = measured.duration();
    let threads = threads_named(&WORKER.thread_name())?;

    let live = sessions.iter().filter(|s| s.is_usable()).count();
    report.measure(field::OBSERVATION_S, window.as_secs_f64());
    report.measure(field::LIVE_SESSIONS, live);
    report.measure(field::STDERR_THREADS, threads);
    if live != sessions.len() {
        return Err(format!(
            "{} of {count} sessions ended during the window",
            sessions.len() - live
        )
        .into());
    }
    for (n, sftp) in sessions.into_iter().enumerate() {
        sftp.close()
            .map_err(|e| format!("closing session {n}: {e}"))?;
    }
    let finished = measured.finish(report);
    Ok(finished)
}

fn stop_to_join(
    server: &Path,
    count: u64,
    hold: u64,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let options = options(hold)?;
    let mut holders = Holders::listen(count)?;
    let address = holders.address.clone();
    let command = || held_command(server, &address, hold);
    let sessions = open(count, &options, command)?;
    let start = Instant::now();
    while !holders.complete()? {
        started_late(start, &holders.here, count)?;
        thread::sleep(Duration::from_millis(1));
    }
    let measured = measure(sessions, &holders, hold, report, setup)?;
    drop(holders);
    let finished = measured.finish(report);
    Ok(finished)
}

/// Starts `server` beside a descendant that inherits only stderr from the
/// session. Closing the control sockets releases all holders even on failure or
/// instrument exit.
fn held_command(server: &Path, address: &str, hold: u64) -> Result<Command, Failure> {
    let exe = crate::process::executable()?;
    let mut command = Command::new(
        straumr_test_support::HostTool::Sh
            .try_path()
            .map_err(|e| crate::common::Class::Unavailable.error(e))?,
    );
    command
        .arg("-c")
        .arg(r#""$2" --peer "$5" --address "$3" --hold "$4" --start barrier </dev/null >/dev/null & exec "$1""#)
        .env_remove("BROKKR_MARKER_FIFO")
        .arg("sftp-idle-holder")
        .arg(server)
        .arg(exe)
        .arg(address)
        .arg(hold.to_string())
        .arg(crate::process::Role::StderrHolder.name());
    Ok(command)
}

fn started_late(start: Instant, holders: &[TcpStream], count: u64) -> Outcome {
    if start.elapsed() < crate::process::Step::Reply.limit() {
        return Ok(());
    }
    Err(format!("{} holders started for {count} sessions", holders.len()).into())
}

/// In the server's descendant, keep stderr open until teardown or the hold limit.
pub(super) fn holder(args: &mut Args) -> Outcome {
    let address = args.string("address")?;
    let barrier = match args.optional("start")?.as_deref() {
        Some("barrier") => true,
        None => false, // The sessions workload starts its holder after stdin closes.
        Some(_) => return Err("unknown holder start mode".to_owned().into()),
    };
    let hold = if barrier {
        args.u64("hold")?
    } else {
        crate::common::DISTANT.as_secs()
    };
    args.finish()?;
    let mut socket = TcpStream::connect(address).map_err(|e| e.to_string())?;
    if barrier {
        // Setup ends when the instrument has every holder. Its exit also
        // closes the socket, including on any failed session setup.
        let mut start = [0];
        socket.read_exact(&mut start).map_err(say)?;
        if start != *b"!" {
            return Err("invalid holder release".to_owned().into());
        }
    }
    #[expect(clippy::disallowed_methods, reason = "a failed setup ends the holder")]
    let set = socket.set_read_timeout(Some(Duration::from_secs(hold))); // held-peer
    set.map_err(|e| e.to_string())?;
    match socket.read(&mut [0]) {
        Ok(_) => Ok(()),
        Err(e) if matches!(after_read(&e), AfterRead::NotReady) => Ok(()),
        Err(e) => Err(e.to_string().into()),
    }
}

fn release(holders: &Holders) -> Outcome {
    for mut socket in &holders.here {
        socket.write_all(b"!").map_err(say)?;
    }
    Ok(())
}

fn measure(
    sessions: Vec<Sftp>,
    holders: &Holders,
    hold: u64,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> Result<straumr_bench::window::Closed, Failure> {
    let baseline = threads_named(&WORKER.thread_name())?;
    if baseline != sessions.len() as u64 {
        return Err(format!(
            "expected one {} thread per session, found {baseline}",
            WORKER.thread_name()
        )
        .into());
    }
    report.measure(field::STDERR_THREADS, baseline);
    let limit = Duration::from_secs(hold);
    release(holders)?;
    let measuring = setup.open();
    let opened = measuring.started();
    let mut failure = None;
    for (n, sftp) in sessions.into_iter().enumerate() {
        if let Err(e) = sftp.close() {
            failure.get_or_insert(format!("closing session {n}: {e}"));
        }
    }
    let closed = opened.elapsed();
    let mut left = threads_named(&WORKER.thread_name())?;
    while left > 0 && opened.elapsed() < limit {
        thread::sleep(Duration::from_millis(1));
        left = threads_named(&WORKER.thread_name())?;
    }
    let joined = opened.elapsed();
    let measured = measuring.close();

    report.measure(field::HOLD_S, hold);
    report.measure(field::CLOSE_MS, crate::common::millis(closed));
    report.measure(field::WORKERS_GONE_MS, crate::common::millis(joined));
    report.measure(field::STDERR_THREADS_LEFT, left);
    // Below the session count, some holder ended before the window did, and
    // the window may have waited for that rather than for a stop.
    report.measure(field::HOLDERS_ALIVE, holders.alive()?);
    failure
        .map(crate::common::Failure::from)
        .map_or(Ok(measured), Err)
}

/// Tasks of the current runtime. What the instrument itself awaits is none.
fn tasks() -> u64 {
    Handle::current().metrics().num_alive_tasks() as u64
}

/// As [`open`], with a stderr task each.
async fn tokio_open(
    count: u64,
    options: &SessionOptions,
    command: impl Fn() -> Result<Command, Failure>,
) -> Result<Vec<tokio::Sftp>, Failure> {
    let mut sessions = Vec::new();
    for n in 0..count {
        let sftp = tokio::Sftp::from_command(command()?, options.clone());
        sessions.push(sftp.await.map_err(|e| format!("session {n}: {e}"))?);
    }
    let found = tasks();
    if found != count {
        return Err(format!("expected {count} stderr tasks, found {found}").into());
    }
    Ok(sessions)
}

async fn tokio_idle(
    server: &Path,
    count: u64,
    seconds: u64,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let options = options(seconds)?;
    let sessions = tokio_open(count, &options, || Ok(Command::new(server))).await?;

    let measuring = setup.open();
    ::tokio::time::sleep(Duration::from_secs(seconds)).await;
    let measured = measuring.close();
    let window = measured.duration();

    let live = sessions.iter().filter(|s| s.is_usable()).count() as u64;
    report.measure(field::OBSERVATION_S, window.as_secs_f64());
    report.measure(field::LIVE_SESSIONS, live);
    report.measure(field::STDERR_TASKS, tasks());
    if live != count {
        return Err(format!(
            "{} of {count} sessions ended during the window",
            count - live
        )
        .into());
    }
    for (n, sftp) in sessions.into_iter().enumerate() {
        sftp.close()
            .await
            .map_err(|e| format!("closing session {n}: {e}"))?;
    }
    let finished = measured.finish(report);
    Ok(finished)
}

async fn tokio_stop(
    server: &Path,
    count: u64,
    hold: u64,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let options = options(hold)?;
    let mut holders = Holders::listen(count)?;
    let address = holders.address.clone();
    let command = || held_command(server, &address, hold);
    let sessions = tokio_open(count, &options, command).await?;
    let start = Instant::now();
    while !holders.complete()? {
        started_late(start, &holders.here, count)?;
        ::tokio::time::sleep(Duration::from_millis(1)).await;
    }
    report.measure(field::STDERR_TASKS, tasks());
    release(&holders)?;
    let measuring = setup.open();
    let opened = measuring.started();
    let mut failure = None;
    for (n, sftp) in sessions.into_iter().enumerate() {
        if let Err(e) = sftp.close().await {
            failure.get_or_insert(format!("closing session {n}: {e}"));
        }
    }
    let closed = opened.elapsed();
    let mut left = tasks();
    while left > 0 && opened.elapsed() < Duration::from_secs(hold) {
        ::tokio::time::sleep(Duration::from_millis(1)).await;
        left = tasks();
    }
    let joined = opened.elapsed();
    let measured = measuring.close();

    report.measure(field::HOLD_S, hold);
    report.measure(field::CLOSE_MS, crate::common::millis(closed));
    report.measure(field::WORKERS_GONE_MS, crate::common::millis(joined));
    report.measure(field::STDERR_TASKS_LEFT, left);
    report.measure(field::HOLDERS_ALIVE, holders.alive()?);
    drop(holders);
    let finished = measured.finish(report);
    failure
        .map(crate::common::Failure::from)
        .map_or(Ok(finished), Err)
}
