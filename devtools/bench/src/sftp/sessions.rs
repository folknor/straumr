//! Sessions that open and close.
//!
//! `sftp-session` opens `--sessions` sessions and closes each at once,
//! `--concurrency` at a time: as many threads for the blocking driver, and for
//! the Tokio driver tasks of one runtime on one thread, each make an equal
//! share, one after another. `--beside` sessions more are there meanwhile, over
//! processes: with `--beside-as idle` open and unused, with `closing` inside
//! `close`, which waits for a process that has seen the end of its input and
//! stays. All of them are there before the window and after it, which is
//! checked, and are let go in the teardown.
//!
//! `sftp-close` opens `--sessions` sessions over such processes with the
//! default options and closes them all at once. Nothing but the session's own
//! kill ends the processes, since this side of the connection that would end
//! them stays open. So a close that returns was one that ran out of time.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use straumr_sftp::{SessionOptions, SessionTimeout, Sftp};

use super::open::{
    Driver, Holders, Opener, Transport, runtime, say, server_command, sftp_server, stubborn_command,
};
use super::server::Server;
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, millis};

/// How long the processes have to start, to see the end of their input, or to
/// be gone.
fn session_limit() -> Duration {
    straumr_test_support::patience() * 3
}
const PAUSE: Duration = Duration::from_millis(5);

/// Counts of the sessions that open and close.
#[derive(Default)]
struct Tally {
    /// Those between the start of their opening and the end of their close.
    live: AtomicU64,
    peak: AtomicU64,
    done: AtomicU64,
    open_nanos: AtomicU64,
    close_nanos: AtomicU64,
}

fn add(to: &AtomicU64, since: Instant) {
    let nanos = u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX);
    to.fetch_add(nanos, Ordering::Relaxed);
}

impl Tally {
    fn began(&self) {
        let live = self.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(live, Ordering::Relaxed);
    }

    fn closed(&self, since: Instant) {
        add(&self.close_nanos, since);
        self.live.fetch_sub(1, Ordering::Relaxed);
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    fn mean(&self, nanos: &AtomicU64) -> String {
        let done = self.done.load(Ordering::Relaxed);
        millis(Duration::from_nanos(
            nanos.load(Ordering::Relaxed) / done.max(1),
        ))
    }
}

struct Churn {
    sessions: u64,
    concurrency: u64,
    beside: u64,
    closing: bool,
    /// For the sessions beside, which are over processes always.
    server: std::path::PathBuf,
}

/// Runs `sftp-session`.
pub fn churn(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let mut opener = Opener::take(args, report)?;
    let sessions = args.bounded("sessions", 1, u64::from(u32::MAX))?;
    let concurrency = args.bounded("concurrency", 1, 256)?;
    let beside = args.bounded("beside", 0, 256)?;
    let closing = args.choice("beside-as", &["idle", "closing"])? == "closing";
    args.finish()?;
    if !sessions.is_multiple_of(concurrency) {
        return Err(args.reject("--sessions must be a multiple of --concurrency"));
    }
    let server = match &opener.transport {
        Transport::Process(server) => server.clone(),
        Transport::Io if beside == 0 => std::path::PathBuf::new(),
        Transport::Io => return Err(args.reject("--beside is for --transport process")),
    };
    opener.start_clock()?;
    report.put("sessions", sessions);
    report.put("concurrency", concurrency);
    report.put("beside", beside);
    report.put("beside_as", if closing { "closing" } else { "idle" });
    let work = Churn {
        sessions,
        concurrency,
        beside,
        closing,
        server,
    };
    let opener = Arc::new(opener);
    let tally = Arc::new(Tally::default());
    match opener.driver {
        Driver::Blocking => blocking::churn(&opener, &work, &tally, report, &mut phases)?,
        Driver::Tokio => {
            runtime()?.block_on(tokio::churn(&opener, &work, &tally, report, &mut phases))?;
        }
    }
    let done = tally.done.load(Ordering::Relaxed);
    if done != sessions {
        return Err(format!("{done} sessions were closed"));
    }
    report.put("sessions_done", done);
    report.put("peak_sessions", tally.peak.load(Ordering::Relaxed));
    report.put("open_ms_mean", tally.mean(&tally.open_nanos));
    report.put("close_ms_mean", tally.mean(&tally.close_nanos));
    opener.put_clock(report);
    phases.finish(report);
    Ok(())
}

/// Options for sessions that are to stay for as long as the bench runs.
fn lasting() -> Result<SessionOptions, Failure> {
    let day = SessionTimeout::new(crate::common::DISTANT).map_err(say)?;
    Ok(SessionOptions {
        idle_timeout: day,
        shutdown_timeout: day,
        ..SessionOptions::default()
    })
}

/// When a close of `sftp-close` began, after the window opened, and how long it
/// took.
struct Closed {
    began: Duration,
    took: Duration,
    result: Result<(), Failure>,
}

/// Runs `sftp-close`.
pub fn close(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let mut phases = Phases::start(markers);
    let driver = Driver::take(args, report)?;
    let server = sftp_server(args)?;
    let count = args.bounded("sessions", 1, 256)?;
    args.finish()?;
    let mut holders = Holders::listen(count)?;
    let address = holders.address.clone();
    let command = || stubborn_command(&server, &address);
    // As they are. The timeout of the shutdown is what this is about.
    let options = SessionOptions::default();
    let timeout = options.shutdown_timeout.get();
    let closed = match driver {
        Driver::Blocking => {
            let sessions = (0..count)
                .map(|n| {
                    Sftp::from_command(command()?, options.clone())
                        .map_err(|e| format!("session {n}: {e}"))
                })
                .collect::<Result<Vec<_>, Failure>>()?;
            let start = Arc::new(Barrier::new(sessions.len() + 1));
            let closers: Vec<_> = sessions
                .into_iter()
                .map(|sftp| {
                    let start = Arc::clone(&start);
                    thread::spawn(move || {
                        start.wait();
                        let began = Instant::now();
                        let result = sftp.close().map_err(say);
                        (began, began.elapsed(), result)
                    })
                })
                .collect();
            phases.open_window();
            let opened = Instant::now();
            start.wait();
            let closed = closers
                .into_iter()
                .map(|closer| closer.join().map_err(|_| "a close panicked".to_owned()))
                .collect::<Result<Vec<_>, _>>()?;
            phases.close_window();
            (opened, closed)
        }
        Driver::Tokio => runtime()?.block_on(async {
            let mut sessions = Vec::new();
            for n in 0..count {
                let sftp = straumr_sftp::tokio::Sftp::from_command(command()?, options.clone());
                sessions.push(sftp.await.map_err(|e| format!("session {n}: {e}"))?);
            }
            phases.open_window();
            let opened = Instant::now();
            let closers: Vec<_> = sessions
                .into_iter()
                .map(|sftp| {
                    ::tokio::spawn(async move {
                        let began = Instant::now();
                        let result = sftp.close().await.map_err(say);
                        (began, began.elapsed(), result)
                    })
                })
                .collect();
            let mut closed = Vec::new();
            for closer in closers {
                closed.push(closer.await.map_err(|e| format!("a close: {e}"))?);
            }
            phases.close_window();
            Ok::<_, Failure>((opened, closed))
        })?,
    };
    let (opened, closed) = closed;
    let closed: Vec<_> = closed
        .into_iter()
        .map(|(began, took, result)| Closed {
            began: began.saturating_duration_since(opened),
            took,
            result,
        })
        .collect();

    // They connected when they had seen the end of their input, and the
    // connections outlive them.
    let end = Instant::now() + session_limit();
    while (!holders.complete()? || holders.alive()? != 0) && Instant::now() < end {
        thread::sleep(PAUSE);
    }
    let left = holders.alive()?;
    let ended = holders.here.len() as u64;
    let shortest = closed.iter().map(|c| c.took).min().unwrap_or_default();
    let longest = closed.iter().map(|c| c.took).max().unwrap_or_default();
    let last = closed.iter().map(|c| c.began).max().unwrap_or_default();
    report.put("sessions", count);
    report.put("shutdown_timeout_ms", millis(timeout));
    report.put("close_ms_min", millis(shortest));
    report.put("close_ms_max", millis(longest));
    report.put("last_close_began_ms", millis(last));
    report.put("inputs_ended", ended);
    report.put("processes_left", left);
    if ended != count {
        return Err(format!(
            "{ended} of {count} servers saw the end of their input"
        ));
    }
    for (n, closed) in closed.into_iter().enumerate() {
        closed
            .result
            .map_err(|e| format!("closing session {n}: {e}"))?;
    }
    if shortest < timeout {
        return Err("a close returned before its time was up".to_owned());
    }
    phases.finish(report);
    Ok(())
}

macro_rules! on_thread {
    ($call:expr) => {
        thread::spawn(move || $call)
    };
}

macro_rules! on_task {
    ($call:expr) => {
        ::tokio::spawn($call)
    };
}

/// The same for both drivers. `$async` and `$wait` are `async` and `.await`, or
/// nothing; `$open` opens a session of [`Opener`], `$start` runs a call beside
/// this one, `$join` waits for it, and `$sleep` for a time.
macro_rules! churns {
    ($sftp:ty, $open:ident, $start:ident, [$($join:tt)*], $sleep:path, [$($async:tt)?], [$($wait:tt)*]) => {
        use super::*;

        $($async)? fn cycles(opener: Arc<Opener>, tally: Arc<Tally>, count: u64) -> Outcome {
            // In-process servers whose client has closed. A few are left to end by
            // themselves, so that a cycle does not wait for that of its own.
            let mut servers = VecDeque::new();
            for _ in 0..count {
                let since = Instant::now();
                tally.began();
                let (sftp, server) = opener.$open() $($wait)* ?;
                add(&tally.open_nanos, since);
                let since = Instant::now();
                sftp.close() $($wait)* .map_err(say)?;
                tally.closed(since);
                servers.extend(server);
                if servers.len() > 16 {
                    servers.pop_front().map(Server::join).transpose()?;
                }
            }
            servers.into_iter().try_for_each(|server| server.join().map(drop))
        }

        $($async)? fn linger(sftp: $sftp, ended: Arc<AtomicU64>) -> Outcome {
            let result = sftp.close() $($wait)* .map_err(say);
            ended.fetch_add(1, Ordering::Relaxed);
            result
        }

        pub(super) $($async)? fn churn(
            opener: &Arc<Opener>,
            work: &Churn,
            tally: &Arc<Tally>,
            report: &mut Report,
            phases: &mut Phases<'_>,
        ) -> Outcome {
            let closers = if work.closing { work.beside } else { 0 };
            let mut holders = Holders::listen(closers)?;
            let options = lasting()?;
            let ended = Arc::new(AtomicU64::new(0));
            let mut idle = Vec::new();
            let mut closing = Vec::new();
            for n in 0..work.beside {
                let command = if work.closing {
                    stubborn_command(&work.server, &holders.address)?
                } else {
                    server_command(&work.server)
                };
                let sftp = <$sftp>::from_command(command, options.clone()) $($wait)*;
                let sftp = sftp.map_err(|e| format!("session {n} beside: {e}"))?;
                if work.closing {
                    let ended = Arc::clone(&ended);
                    closing.push($start!(linger(sftp, ended)));
                } else {
                    idle.push(sftp);
                }
            }
            let end = Instant::now() + session_limit();
            while !holders.complete()? {
                if Instant::now() >= end {
                    return Err(format!("{} servers saw the end of their input", holders.here.len()));
                }
                $sleep(PAUSE) $($wait)*;
            }
            if work.beside != 0 {
                // For them to come to their wait, or their processes to theirs.
                $sleep(PAUSE * 20) $($wait)*;
            }

            let share = work.sessions / work.concurrency;
            phases.open_window();
            let mut workers = Vec::new();
            for _ in 0..work.concurrency {
                let (opener, tally) = (Arc::clone(opener), Arc::clone(tally));
                workers.push($start!(cycles(opener, tally, share)));
            }
            for worker in workers {
                worker $($join)* .map_err(|_| "a worker panicked")??;
            }
            phases.close_window();

            let live = if work.closing {
                closing.len() as u64 - ended.load(Ordering::Relaxed)
            } else {
                idle.iter().filter(|sftp| sftp.is_usable()).count() as u64
            };
            report.put("beside_after", live);
            if live != work.beside || holders.alive()? != closers {
                return Err(format!("{live} of {} sessions beside are left", work.beside));
            }
            // This lets the processes end, and with them the closes.
            drop(holders);
            for closer in closing {
                closer $($join)* .map_err(|_| "a close panicked")??;
            }
            for sftp in idle {
                sftp.close() $($wait)* .map_err(say)?;
            }
            Ok(())
        }
    };
}

mod blocking {
    churns!(Sftp, blocking, on_thread, [.join()], thread::sleep, [], []);
}

mod tokio {
    churns!(
        straumr_sftp::tokio::Sftp,
        tokio,
        on_task,
        [.await],
        ::tokio::time::sleep,
        [async],
        [.await]
    );
}
