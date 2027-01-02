//! Session churn and fixed observations of idle or closing sessions.
//! A closing session settles a dropped file before it can shut down.
//! Each peer holds that CLOSE reply until the observation ends.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_sftp::{AttrPatch, OpenOptions, RemotePath, SessionTimeout, Sftp, proto::kinds};

use super::open::{Driver, Opener, readers, runtime, say};
use super::server::Server;
use crate::common::{Args, Failure, Outcome, Report, millis};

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

    fn mean(&self, nanos: &AtomicU64) -> f64 {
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
}

/// Runs `sftp-session`.
pub fn churn(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let mut opener = Opener::take(args, report)?;
    let sessions = args.u64("sessions")?;
    let concurrency = args.u64("concurrency")?;
    let beside = args.u64("beside")?;
    let closing = args.string("beside-as")? == "closing";
    args.finish()?;
    opener.start_clock()?;
    report.measure(field::SESSIONS, sessions);
    report.measure(field::CONCURRENCY, concurrency);
    report.measure(field::BESIDE, beside);
    report.describe(field::BESIDE_AS, if closing { "closing" } else { "idle" });
    let work = Churn {
        sessions,
        concurrency,
        beside,
        closing,
    };
    let opener = Arc::new(opener);
    let tally = Arc::new(Tally::default());
    let measured = match opener.driver {
        Driver::Blocking => blocking::churn(&opener, &work, &tally, report, setup)?,
        Driver::Tokio => {
            runtime()?.block_on(tokio::churn(&opener, &work, &tally, report, setup))?
        }
    };
    let done = tally.done.load(Ordering::Relaxed);
    if done != sessions {
        return Err(format!("{done} sessions were closed").into());
    }
    report.measure(field::SESSIONS_DONE, done);
    report.measure(field::PEAK_SESSIONS, tally.peak.load(Ordering::Relaxed));
    report.measure(field::OPEN_MS_MEAN, tally.mean(&tally.open_nanos));
    report.measure(field::CLOSE_MS_MEAN, tally.mean(&tally.close_nanos));
    opener.put_clock(report);
    let finished = measured.finish(report);
    Ok(finished)
}

pub fn idle(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    observe(args, report, setup, false)
}

pub fn close(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    observe(args, report, setup, true)
}

fn observe(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
    closing: bool,
) -> straumr_bench::window::Completed {
    let driver = Driver::take(args, report)?;
    let count = args.u64("sessions")?;
    let duration = Duration::from_secs(args.u64("seconds")?);
    args.finish()?;
    report.measure(field::SESSIONS, count);
    match driver {
        Driver::Blocking => blocking::observe(driver, count, closing, duration, report, setup),
        Driver::Tokio => runtime()?.block_on(tokio::observe(
            driver, count, closing, duration, report, setup,
        )),
    }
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
    ($sftp:ty, $handle:ty, $open:ident, $start:ident, [$($join:tt)*], $sleep:path, [$($async:tt)?], [$($wait:tt)*]) => {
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
                servers.push_back(server);
                if servers.len() > 16 {
                    servers.pop_front().map(Server::join).transpose()?;
                }
            }
            servers.into_iter().try_for_each(|server| server.join().map(drop))
        }

        struct Held {
            idle: Vec<$sftp>,
            closing: Vec<$handle>,
            replies: Vec<mpsc::Sender<()>>,
            servers: Vec<Server>,
        }

        impl Held {
            $($async)? fn start(driver: Driver, count: u64, closing: bool) -> Result<Self, Failure> {
                let mut opener = Opener::new(driver);
                opener.options.idle_timeout = SessionTimeout::new(crate::common::DISTANT).map_err(say)?;
                let (send, waiting) = mpsc::channel();
                opener.plan.hold = closing.then_some(send);
                let mut held = Self { idle: vec![], closing: vec![], replies: vec![], servers: vec![] };
                for _ in 0..count {
                    let (mut sftp, server) = opener.$open() $($wait)* ?;
                    held.servers.push(server);
                    if closing {
                        let path = RemotePath::new("/memory/file").map_err(say)?;
                        let file = sftp.open(&path, OpenOptions::read(), &AttrPatch::default()) $($wait)* .map_err(say)?;
                        drop(file);
                        held.closing.push($start!(settle(sftp)));
                    } else {
                        held.idle.push(sftp);
                    }
                }
                let end = Instant::now() + crate::process::Step::Reply.limit();
                while held.replies.len() < held.closing.len() {
                    held.replies.extend(waiting.try_iter());
                    if held.replies.len() == held.closing.len() { break; }
                    if Instant::now() >= end || held.live() != count {
                        return Err(format!("only {} of {count} CLOSE requests arrived", held.replies.len()).into());
                    }
                    $sleep(Duration::from_millis(1)) $($wait)*;
                }
                held.check(count)?;
                Ok(held)
            }

            fn live(&self) -> u64 {
                (self.idle.iter().filter(|s| s.is_usable()).count()
                    + self.closing.iter().filter(|task| !task.is_finished()).count()) as u64
            }

            fn check(&self, count: u64) -> Outcome {
                let live = self.live();
                if live != count {
                    return Err(format!("{live} of {count} sessions remain").into());
                }
                Ok(())
            }

            $($async)? fn finish(self) -> Outcome {
                let expected = u64::from(!self.closing.is_empty());
                for reply in self.replies {
                    reply.send(()).map_err(|_| "peer left before release")?;
                }
                for closer in self.closing {
                    closer $($join)* .map_err(|_| "a close panicked")??;
                }
                for sftp in self.idle {
                    sftp.close() $($wait)* .map_err(say)?;
                }
                for server in self.servers {
                    let served = server.join()?;
                    if served.count(kinds::CLOSE) != expected || served.count(kinds::OPEN) != expected {
                        return Err("unexpected file activity during observation".into());
                    }
                }
                Ok(())
            }
        }

        $($async)? fn settle(sftp: $sftp) -> Outcome {
            sftp.close() $($wait)* .map_err(say)
        }

        #[cfg(all(test, unix))]
        pub(super) $($async)? fn exercise(driver: Driver) {
            for closing in [false, true] {
                let held = Held::start(driver, 2, closing) $($wait)* .unwrap();
                assert_eq!(held.replies.len(), if closing { 2 } else { 0 });
                held.finish() $($wait)* .unwrap();
            }
        }

        pub(super) $($async)? fn observe(driver: Driver, count: u64, closing: bool, duration: Duration, report: &mut Report, setup: straumr_bench::window::Setup) -> straumr_bench::window::Completed {
            let held = Held::start(driver, count, closing) $($wait)* ?;
            readers(driver, count)?;
            let measuring = setup.open();
            $sleep(duration) $($wait)*;
            let measured = measuring.close();
            held.check(count)?;
            report.measure(field::READ_THREADS, readers(driver, count)?);
            report.measure(field::LIVE_SESSIONS, held.live());
            report.measure(field::OBSERVATION_S, measured.duration().as_secs_f64());
            if closing {
                report.measure(field::HELD_CLOSES, held.replies.len());
            }
            held.finish() $($wait)* ?;
            Ok(measured.finish(report))
        }

        pub(super) $($async)? fn churn(
            opener: &Arc<Opener>,
            work: &Churn,
            tally: &Arc<Tally>,
            report: &mut Report,
            setup: straumr_bench::window::Setup,
        ) -> Result<straumr_bench::window::Closed,Failure> {
            let held = Held::start(opener.driver, work.beside, work.closing) $($wait)* ?;
            let share = work.sessions / work.concurrency;
            let measuring = setup.open();
            let mut workers = Vec::new();
            for _ in 0..work.concurrency {
                let (opener, tally) = (Arc::clone(opener), Arc::clone(tally));
                workers.push($start!(cycles(opener, tally, share)));
            }
            for worker in workers {
                worker $($join)* .map_err(|_| "a worker panicked")??;
            }
            let measured=measuring.close();

            held.check(work.beside)?;
            report.measure(field::BESIDE_AFTER, held.live());
            held.finish() $($wait)* ?;
            Ok(measured)
        }
    };
}

mod blocking {
    churns!(Sftp, thread::JoinHandle<Outcome>, blocking, on_thread, [.join()], thread::sleep, [], []);
}

mod tokio {
    churns!(
        straumr_sftp::tokio::Sftp,
        ::tokio::task::JoinHandle<Outcome>,
        tokio,
        on_task,
        [.await],
        ::tokio::time::sleep,
        [async],
        [.await]
    );
}

#[cfg(unix)]
#[test]
fn idle_and_pending_closes_use_both_stream_drivers() {
    blocking::exercise(Driver::Blocking);
    runtime().unwrap().block_on(tokio::exercise(Driver::Tokio));
}
