//! `sftp-idle`: what blocking sessions cost while nobody uses them, and how
//! they let go of their stderr worker.
//!
//! `--case idle` opens `--sessions` sessions with
//! `Sftp::from_command(sftp-server)`, then makes no call for `--seconds`.
//! `sftp-server` keeps its stderr open while it lives, so each session's
//! `sftp-process` worker stays in its read-or-wait loop the whole window. The
//! idle timeout only runs while a call waits, so it never ends an idle
//! session; it is set past the run anyway. The result is what the window
//! cost, read from the sidecar's WINDOW_START..WINDOW_END phase
//! (`vol_cs_delta` over sessions x seconds, `avg_cores`); the report says
//! the window held `live_sessions` sessions and `stderr_threads` workers.
//!
//! `--case stop-to-join` starts each server through `sh`, which first
//! leaves a helper behind holding the stderr pipe's write end, as a
//! `ProxyCommand` grandchild can. The window closes every session and waits
//! until no `sftp-process` worker is left, or `--hold` has passed. A worker
//! that cannot be stopped while stderr is open shows as a window as long as
//! the hold and `stderr_threads_left` above zero, so a change that strands
//! the worker cannot pass for one that saves wake-ups.

use std::io::{ErrorKind, Read as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use straumr_sftp::{SessionOptions, SessionTimeout, Sftp};

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, threads_named};

/// The blocking driver's name for the stderr worker, which afterwards waits for a
/// process that ends late.
const WORKER: &str = "sftp-process";

/// Runs `sftp-idle`.
pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    if !cfg!(target_os = "linux") {
        return Err("sftp-idle requires Linux thread counters in /proc".to_owned());
    }
    let case = args.choice("case", &["idle", "stop-to-join"])?;
    // The installed OpenSSH sftp-server, found where the repository's own
    // tests find it, unless the bench names one.
    let server = match args.optional("sftp-server") {
        Some(path) => std::path::PathBuf::from(path),
        None => {
            if !straumr_test_support::has_peer("sftp-server") {
                return Err(
                    "no sftp-server found; install OpenSSH's sftp-server or pass --sftp-server"
                        .to_owned(),
                );
            }
            straumr_test_support::require_path("sftp-server")
        }
    };
    let sessions = args.u64("sessions")?;
    if sessions == 0 {
        return Err("--sessions must be at least 1".to_owned());
    }
    report.put("case", case.as_str());
    report.put("sessions", sessions);
    if case == "idle" {
        let seconds = args.u64("seconds")?;
        idle(&server, sessions, seconds, report, markers)
    } else {
        let hold = args.u64("hold")?;
        stop_to_join(&server, sessions, hold, report, markers)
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

/// Opens `count` sessions over `command()`, and notes when they do not run
/// one stderr worker each.
fn open(
    count: u64,
    options: &SessionOptions,
    command: impl Fn() -> Command,
) -> Result<Vec<Sftp>, Failure> {
    let before = threads_named(WORKER)?;
    let mut sessions = Vec::new();
    for n in 0..count {
        let sftp = Sftp::from_command(command(), options.clone())
            .map_err(|e| format!("session {n}: {e}"))?;
        sessions.push(sftp);
    }
    let workers = threads_named(WORKER)?;
    // A revision without the worker is still measured, on the process's
    // window phase; this says why it then runs no workers.
    let started = workers.saturating_sub(before);
    if started != count {
        eprintln!("note: {count} sessions run {started} {WORKER} threads, not one each");
    }
    Ok(sessions)
}

fn idle(
    server: &Path,
    count: u64,
    seconds: u64,
    report: &mut Report,
    markers: &Markers,
) -> Outcome {
    let mut phases = Phases::start(markers);
    let options = options(seconds)?;
    let sessions = open(count, &options, || Command::new(server))?;

    phases.open_window();
    thread::sleep(Duration::from_secs(seconds));
    let window = phases.close_window();
    let threads = threads_named(WORKER)?;

    let live = sessions.iter().filter(|s| s.is_usable()).count();
    report.put("observation_s", format!("{:.3}", window.as_secs_f64()));
    report.put("live_sessions", live);
    report.put("stderr_threads", threads);
    if live != sessions.len() {
        return Err(format!(
            "{} of {count} sessions ended during the window",
            sessions.len() - live
        ));
    }
    for (n, sftp) in sessions.into_iter().enumerate() {
        sftp.close()
            .map_err(|e| format!("closing session {n}: {e}"))?;
    }
    phases.finish(report);
    Ok(())
}

fn stop_to_join(
    server: &Path,
    count: u64,
    hold: u64,
    report: &mut Report,
    markers: &Markers,
) -> Outcome {
    let mut phases = Phases::start(markers);
    let options = options(hold)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    // Each descendant inherits only stderr from the session. Closing the
    // control sockets releases all holders even on failure or instrument exit.
    let shell = straumr_test_support::require_path("sh");
    let command = || {
        let mut command = Command::new(&shell);
        command
            .arg("-c")
            .arg(
                r#""$2" stderr-holder --address "$3" --hold "$4" </dev/null >/dev/null & exec "$1""#,
            )
            .env_remove("BROKKR_MARKER_FIFO")
            .arg("sftp-idle-holder")
            .arg(server)
            .arg(&exe)
            .arg(address.to_string())
            .arg(hold.to_string());
        command
    };
    let sessions = open(count, &options, command)?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let mut holders = Vec::new();
    while holders.len() as u64 != count {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true).map_err(|e| e.to_string())?;
                holders.push(stream);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if start.elapsed() >= Duration::from_secs(2) {
                    return Err(format!(
                        "{} holders started for {count} sessions",
                        holders.len()
                    ));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(format!("waiting for stderr holder: {e}")),
        }
    }
    drop(listener);
    measure(sessions, &holders, hold, report, &mut phases)?;
    drop(holders);
    phases.finish(report);
    Ok(())
}

/// In the server's descendant, keep stderr open until teardown or the hold limit.
pub(super) fn holder(args: &mut Args) -> Outcome {
    let address = args.string("address")?;
    let hold = args.u64("hold")?;
    let mut socket = TcpStream::connect(address).map_err(|e| e.to_string())?;
    #[expect(clippy::disallowed_methods, reason = "a failed setup ends the holder")]
    let set = socket.set_read_timeout(Some(Duration::from_secs(hold))); // held-peer
    set.map_err(|e| e.to_string())?;
    match socket.read(&mut [0]) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn measure(
    sessions: Vec<Sftp>,
    holders: &[TcpStream],
    hold: u64,
    report: &mut Report,
    phases: &mut Phases<'_>,
) -> Outcome {
    let baseline = threads_named(WORKER)?;
    let before = baseline.saturating_sub(sessions.len() as u64);
    let limit = Duration::from_secs(hold);

    phases.open_window();
    let opened = Instant::now();
    let mut failure = None;
    for (n, sftp) in sessions.into_iter().enumerate() {
        if let Err(e) = sftp.close() {
            failure.get_or_insert(format!("closing session {n}: {e}"));
        }
    }
    let closed = opened.elapsed();
    let mut left = threads_named(WORKER)?.saturating_sub(before);
    while left > 0 && opened.elapsed() < limit {
        thread::sleep(Duration::from_millis(1));
        left = threads_named(WORKER)?.saturating_sub(before);
    }
    let joined = opened.elapsed();
    phases.close_window();

    // No data travels over these sockets. WouldBlock means the writer
    // still holds its end open, EOF or an error means it has gone.
    let alive = holders
        .iter()
        .filter(|socket| {
            socket
                .peek(&mut [0])
                .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
        })
        .count();
    report.put("hold_s", hold);
    report.put("close_ms", crate::common::millis(closed));
    report.put("workers_gone_ms", crate::common::millis(joined));
    report.put("stderr_threads_left", left);
    // Below the session count, some holder ended before the window did, and
    // the window may have waited for that rather than for a stop.
    report.put("holders_alive", alive);
    failure.map_or(Ok(()), Err)
}
