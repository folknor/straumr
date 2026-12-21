//! `sftp-idle`: what blocking sessions cost while nobody uses them, and how
//! they let go of their stderr worker.
//!
//! `--case idle` opens `--sessions` sessions with
//! `Sftp::from_command(sftp-server)`, then makes no call for `--seconds`.
//! `sftp-server` keeps its stderr open while it lives, so each session's
//! `sftp-stderr` worker stays in its read-or-wait loop the whole window. The
//! idle timeout only runs while a call waits, so it never ends an idle
//! session; it is set past the run anyway. The result is what the window
//! cost: the workers' CPU time and context switches, read from procfs, the
//! whole process's beside them, and both per session-second.
//!
//! `--case stop-to-join` starts each server through `sh`, which first
//! leaves a `sleep --hold` behind holding the stderr pipe's write end, as a
//! `ProxyCommand` grandchild can. The window closes every session and waits
//! until no `sftp-stderr` worker is left, or `--hold` has passed. A worker
//! that cannot be stopped while stderr is open shows as a window as long as
//! the hold and `stderr_threads_left` above zero, so a change that strands
//! the worker cannot pass for one that saves wake-ups.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use straumr_sftp::{SessionOptions, SessionTimeout, Sftp};

use super::{Counters, STDERR_KEYS};
use crate::common::{Args, Failure, Markers, Outcome, Phases, ProcStat, Report};

/// The blocking driver's name for the stderr worker.
const WORKER: &str = "sftp-stderr";

/// Where the holders' process ids go, in the instrument's working directory.
const HOLDERS: &str = "sftp-idle-holders.pid";

/// Runs `sftp-idle`.
pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let case = args.choice("case", &["idle", "stop-to-join"])?;
    // The installed OpenSSH sftp-server, found where the repository's own
    // tests find it, unless the bench names one.
    let server = match args.optional("sftp-server") {
        Some(path) => std::path::PathBuf::from(path),
        None => {
            if !straumr_test_support::has_peer("sftp-server") {
                return Err(
                    "no sftp-server found; install OpenSSH's sftp-server or pass --sftp_server"
                        .to_owned(),
                );
            }
            straumr_test_support::require_path("sftp-server")
        }
    };
    let sessions = args.u64_or("sessions", 16)?;
    if sessions == 0 {
        return Err("--sessions must be at least 1".to_owned());
    }
    report.put("case", case.as_str());
    report.put("sessions", sessions);
    if case == "idle" {
        let seconds = args.u64_or("seconds", 60)?;
        idle(&server, sessions, seconds, report, markers)
    } else {
        let hold = args.u64_or("hold", 20)?;
        stop_to_join(&server, sessions, hold, report, markers)
    }
}

/// Timeouts past `seconds`, within the one day a timeout may be.
fn options(seconds: u64) -> Result<SessionOptions, Failure> {
    let long = Duration::from_secs(seconds.saturating_add(600).min(86_400));
    let long = SessionTimeout::new(long).map_err(|e| e.to_string())?;
    Ok(SessionOptions {
        idle_timeout: long,
        shutdown_timeout: SessionTimeout::new(Duration::from_secs(30)).map_err(|e| e.to_string())?,
        ..SessionOptions::default()
    })
}

/// Opens `count` sessions over `command()`, and notes when they do not run
/// one stderr worker each.
fn open(count: u64, options: &SessionOptions, command: impl Fn() -> Command) -> Result<Vec<Sftp>, Failure> {
    let (_, before) = ProcStat::threads_named(WORKER)?;
    let mut sessions = Vec::new();
    for n in 0..count {
        let sftp = Sftp::from_command(command(), options.clone())
            .map_err(|e| format!("session {n}: {e}"))?;
        sessions.push(sftp);
    }
    let (_, workers) = ProcStat::threads_named(WORKER)?;
    // A revision without the worker is still measured, on the process
    // totals; this says why the worker figures are then empty.
    let started = workers.saturating_sub(before);
    if started != count {
        eprintln!("note: {count} sessions run {started} {WORKER} threads, not one each");
    }
    Ok(sessions)
}

fn idle(server: &Path, count: u64, seconds: u64, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let options = options(seconds)?;
    let sessions = open(count, &options, || Command::new(server))?;
    let counters = Counters::start();
    let (workers_before, _) = ProcStat::threads_named(WORKER)?;
    let process_before = ProcStat::process()?;

    phases.open_window();
    thread::sleep(Duration::from_secs(seconds));
    let window = phases.close_window();
    let (workers, threads) = ProcStat::threads_named(WORKER)?;
    let process = ProcStat::process()?;
    counters.put(report, STDERR_KEYS);
    let workers = workers.since(workers_before);
    let process = process.since(process_before);

    let live = sessions.iter().filter(|s| s.is_usable()).count();
    let observed = window.as_secs_f64();
    let session_seconds = count as f64 * observed;
    report.put("observation_s", format!("{observed:.3}"));
    report.put("live_sessions", live);
    report.put("stderr_threads", threads);
    workers.put(report, "stderr_");
    process.put(report, "process_");
    report.put(
        "stderr_wakes_per_session_s",
        format!("{:.3}", workers.voluntary as f64 / session_seconds),
    );
    report.put(
        "stderr_cpu_ticks_per_session_s",
        format!("{:.5}", (workers.utime + workers.stime) as f64 / session_seconds),
    );
    report.put(
        "process_wakes_per_session_s",
        format!("{:.3}", process.voluntary as f64 / session_seconds),
    );
    if live != sessions.len() {
        return Err(format!("{} of {count} sessions ended during the window", sessions.len() - live));
    }
    for (n, sftp) in sessions.into_iter().enumerate() {
        sftp.close().map_err(|e| format!("closing session {n}: {e}"))?;
    }
    phases.finish(report);
    Ok(())
}

fn stop_to_join(server: &Path, count: u64, hold: u64, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let holders = PathBuf::from(HOLDERS);
    std::fs::write(&holders, b"").map_err(|e| format!("{HOLDERS}: {e}"))?;
    let options = options(hold)?;
    // The sleeper gets /dev/null for stdin and stdout, so only stderr stays
    // open behind the server, which then replaces the shell.
    let command = || {
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(r#"(exec sleep "$2") </dev/null >/dev/null & echo $! >> "$3"; exec "$1""#)
            .arg("sftp-idle-holder")
            .arg(server)
            .arg(hold.to_string())
            .arg(&holders);
        command
    };
    let opened = open(count, &options, command);
    let pids = read_pids(&holders);
    let result = opened.and_then(|sessions| {
        let pids = pids.clone()?;
        if pids.len() as u64 != count {
            return Err(format!("{} holders started for {count} sessions", pids.len()));
        }
        measure(sessions, &pids, hold, report, &mut phases)
    });
    // Whatever happened, no holder outlives the instrument.
    if let Ok(pids) = &pids {
        stop_holders(pids);
    }
    result?;
    phases.finish(report);
    Ok(())
}

fn measure(
    sessions: Vec<Sftp>,
    pids: &[String],
    hold: u64,
    report: &mut Report,
    phases: &mut Phases<'_>,
) -> Outcome {
    let (_, baseline) = ProcStat::threads_named(WORKER)?;
    let before = baseline.saturating_sub(sessions.len() as u64);
    let limit = Duration::from_secs(hold);
    let counters = Counters::start();

    phases.open_window();
    let opened = Instant::now();
    let mut failure = None;
    for (n, sftp) in sessions.into_iter().enumerate() {
        if let Err(e) = sftp.close() {
            failure.get_or_insert(format!("closing session {n}: {e}"));
        }
    }
    let closed = opened.elapsed();
    let mut left = ProcStat::threads_named(WORKER)?.1.saturating_sub(before);
    while left > 0 && opened.elapsed() < limit {
        thread::sleep(Duration::from_millis(1));
        left = ProcStat::threads_named(WORKER)?.1.saturating_sub(before);
    }
    let joined = opened.elapsed();
    phases.close_window();
    counters.put(report, STDERR_KEYS);

    let alive = pids.iter().filter(|pid| running(pid)).count();
    report.put("hold_s", hold);
    report.put("close_ms", crate::common::millis(closed));
    report.put("workers_gone_ms", crate::common::millis(joined));
    report.put("stderr_threads_left", left);
    // Below the session count, some holder ended before the window did, and
    // the window may have waited for that rather than for a stop.
    report.put("holders_alive", alive);
    failure.map_or(Ok(()), Err)
}

/// The holders' process ids, one a line.
fn read_pids(path: &Path) -> Result<Vec<String>, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
}

/// Whether the process is there and not a zombie.
fn running(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z" && state != "X")
    })
}

/// Ends the holders and waits a little for them to go.
fn stop_holders(pids: &[String]) {
    if pids.is_empty() {
        return;
    }
    if let Err(e) = Command::new("kill").args(pids).status() {
        eprintln!("note: cannot run kill for the stderr holders ({e}); they end after the hold");
    }
    let started = Instant::now();
    while pids.iter().any(|pid| running(pid)) && started.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(5));
    }
}
