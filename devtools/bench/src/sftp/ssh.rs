//! The peer runs inside each duplex stream. Both ends' packet work counts.
//! Keep connection setup and teardown outside the upload and idle windows.
use super::open::{Driver, runtime, say};
use crate::common::{Args, Failure, Report};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use straumr_bench::{
    figure::field,
    window::{Completed, Setup},
};
use straumr_sftp::{AttrPatch, OpenOptions, RemotePath, SessionOptions, SessionTimeout};
use straumr_test_sftp::encrypted::{Case, Trace, pair};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    Setup,
    Upload,
    Idle,
    Close,
    Stall,
}

pub fn run(args: &mut Args, report: &mut Report, setup: Setup) -> Completed {
    let driver = Driver::take(args, report)?;
    let count = args.u64("sessions")?;
    let name = args.string("arm")?;
    args.finish()?;
    report.describe(field::ARM, name.as_str());
    report.measure(field::SESSIONS, count);
    let arm = match name.as_str() {
        "setup" => Arm::Setup,
        "upload" => Arm::Upload,
        "idle" => Arm::Idle,
        "close" => Arm::Close,
        "stall" => Arm::Stall,
        _ => return Err(args.reject("unknown encrypted workload")),
    };
    match driver {
        Driver::Blocking => blocking::run(count, arm, report, setup),
        Driver::Tokio => runtime()?.block_on(asynchronous::run(count, arm, report, setup)),
    }
}

macro_rules! thread {
    ($call:expr) => {
        std::thread::spawn(move || $call)
    };
}
macro_rules! task {
    ($call:expr) => {
        tokio::spawn($call)
    };
}
macro_rules! driver {
    ($client:ty, $start:ident, [$($join:tt)*], $sleep:path, [$($async:tt)?], [$($wait:tt)*]) => {
        use super::*;
        type Session = ($client, Arc<Trace>);

        $($async)? fn open(arm: Arm) -> Result<Session, Failure> {
            let case = if arm == Arm::Stall { Case::StallClose } else { Case::Normal };
            let (stream, settings, trace) = pair(case, 0, None);
            let mut options = SessionOptions::default();
            if arm == Arm::Stall {
                options.last_words_timeout = SessionTimeout::new(Duration::from_millis(100)).map_err(say)?;
            }
            let mut client = <$client>::over_ssh(stream, settings, options) $($wait)* .map_err(say)?;
            if matches!(arm, Arm::Close | Arm::Stall) {
                let path = RemotePath::new("file").map_err(say)?;
                drop(client.open(path, OpenOptions::write(), &AttrPatch::default()) $($wait)* .map_err(say)?);
            }
            Ok((client, trace))
        }

        $($async)? fn upload((mut client, trace): Session, bytes: Arc<[u8]>) -> Result<Session, Failure> {
            let path = RemotePath::new("file").map_err(say)?;
            let sent = client.upload(path, bytes.as_ref()) $($wait)* .map_err(say)?;
            if sent.end.get() != bytes.len() as u64 {
                return Err("short encrypted upload".into());
            }
            Ok((client, trace))
        }

        $($async)? fn close((client, trace): Session, arm: Arm) -> Result<(), Failure> {
            let report = client.close_with_report() $($wait)* .map_err(say)?
                .and_then(|r| r.subsystem).ok_or("missing SSH report")?;
            if report.error.is_some() || report.finished != (arm != Arm::Stall)
                || trace.closed.load(Ordering::Acquire) != report.finished
                || !trace.dropped.load(Ordering::Acquire) {
                return Err("incorrect SSH shutdown or retained transport".into());
            }
            Ok(())
        }

        #[cfg(test)]
        pub(super) $($async)? fn exercise() {
            for arm in [Arm::Close, Arm::Stall, Arm::Upload] {
                let mut session = open(arm) $($wait)* .unwrap();
                if arm == Arm::Upload {
                    session = upload(session, Arc::from([42; 1024])) $($wait)* .unwrap();
                }
                close(session, arm) $($wait)* .unwrap();
            }
        }

        pub(super) $($async)? fn run(count: u64, arm: Arm, report: &mut Report, setup: Setup) -> Completed {
            let mut setup = Some(setup);
            let mut window = None;
            let mut sample = None;
            let mut sessions = Vec::new();
            let mut workers = Vec::new();
            if arm == Arm::Setup { window = Some(setup.take().expect("one window").open()); }
            for _ in 0..count { workers.push($start!(open(arm))); }
            for worker in workers { sessions.push(worker $($join)* .map_err(|_| "SSH setup failed")??); }
            if let Some(open) = window.take() { sample = Some(open.close()); }
            let mut bytes = 0;
            if arm == Arm::Upload {
                let data: Arc<[u8]> = vec![42; 1 << 20].into();
                let mut workers = Vec::new();
                let measuring = setup.take().expect("one window").open();
                for session in sessions.drain(..) {
                    let data = Arc::clone(&data);
                    workers.push($start!(upload(session, data)));
                }
                for worker in workers { sessions.push(worker $($join)* .map_err(|_| "SSH upload failed")??); }
                sample = Some(measuring.close());
                bytes = count * data.len() as u64;
            }
            if arm == Arm::Idle {
                let measuring = setup.take().expect("one window").open();
                $sleep(Duration::from_secs(10)) $($wait)*;
                sample = Some(measuring.close());
            }
            if let Some(setup) = setup { window = Some(setup.open()); }
            let mut workers = Vec::new();
            for session in sessions { workers.push($start!(close(session, arm))); }
            let mut done = 0u64;
            for worker in workers {
                worker $($join)* .map_err(|_| "SSH close failed")??;
                done += 1;
            }
            if let Some(open) = window { sample = Some(open.close()); }
            report.measure(field::SESSIONS_DONE, done);
            report.measure(field::OBSERVED_BYTES, bytes);
            Ok(sample.expect("one measured phase").finish(report))
        }
    }
}
mod blocking {
    driver!(straumr_sftp::Sftp,thread,[.join()],std::thread::sleep,[],[]);
}
mod asynchronous {
    driver!(straumr_sftp::tokio::Sftp,task,[.await],tokio::time::sleep,[async],[.await]);
}

#[test]
fn encrypted_transfers_and_shutdown_release_the_transport() {
    blocking::exercise();
    runtime().unwrap().block_on(asynchronous::exercise());
}
