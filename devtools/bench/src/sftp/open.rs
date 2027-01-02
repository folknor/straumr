//! What the instruments that open sessions share: the driver, the server and
//! the options that the command line asks for, the sessions they make, and the
//! signs that these are what runs.

use std::sync::Arc;
use std::time::Duration;
use straumr_bench::figure::field;

use straumr_sftp::tokio::{Sftp as TokioSftp, TokioClock};
use straumr_sftp::{ChunkSize, SessionOptions, Sftp, TransferWindow, test_peer};
#[cfg(unix)]
use tokio::net::unix::pipe;
use tokio::runtime::Runtime;

use super::server::{Plan, Server};
use crate::common::{Args, Failure, Report};
use straumr_bench::procfs::threads_named;

/// The thread of the blocking driver that reads the replies. Both this module
/// and the idle workload check live counts before shutdown, so a driver that
/// gives its threads other roles is noticed.
const READER: straumr_host::ThreadRole = straumr_host::ThreadRole::Read;
/// Any error, as the instruments report it.
pub(super) fn say(error: impl std::error::Error) -> Failure {
    straumr_sftp::WithCauses(error).to_string().into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Driver {
    Blocking,
    Tokio,
}

impl Driver {
    pub fn take(args: &mut Args, report: &mut Report) -> Result<Self, Failure> {
        let name = args.string("driver")?;
        report.describe(field::DRIVER, name.as_str());
        Ok(match name.as_str() {
            "blocking" => Self::Blocking,
            "tokio-current" => Self::Tokio,
            _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
        })
    }
}

/// Every Tokio workload runs on one such runtime: one thread drives all of its
/// sessions, so its CPU time is theirs.
pub(super) fn runtime() -> Result<Runtime, Failure> {
    crate::runtime::current()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}").into())
}

/// What sessions a workload opens.
pub(super) struct Opener {
    pub driver: Driver,
    pub options: SessionOptions,
    pub plan: Plan,
    use_tokio_clock: bool,
    clock: Option<SharedClock>,
}

/// A clock whose timers are those of a runtime that another thread runs.
struct SharedClock {
    timers: Arc<Timers>,
    /// Runs the timers until this goes.
    _runtime: Runtime,
}

use straumr_bench::clock::{CountingClock, Timers};
impl Opener {
    pub fn new(driver: Driver) -> Self {
        Self {
            driver,
            options: SessionOptions::default(),
            plan: Plan::new(Duration::ZERO),
            use_tokio_clock: false,
            clock: None,
        }
    }

    pub fn take(args: &mut Args, report: &mut Report) -> Result<Self, Failure> {
        let driver = Driver::take(args, report)?;
        let rtt = args.u64("rtt-ms")?;
        report.measure(field::RTT_MS, rtt);
        let clock = args.string("clock")?;
        report.describe(field::CLOCK, clock.as_str());
        let use_tokio_clock = clock == "tokio";
        let mut opener = Self::new(driver);
        opener.plan.rtt = Duration::from_millis(rtt);
        opener.use_tokio_clock = use_tokio_clock;
        Ok(opener)
    }

    /// Only start the timer thread once the whole command is valid.
    pub fn start_clock(&mut self) -> Result<(), Failure> {
        if self.use_tokio_clock {
            let runtime = crate::runtime::multi(crate::runtime::CLOCK_WORKERS)
                .thread_name("bench-clock")
                .enable_time()
                .build()
                .map_err(|e| format!("clock runtime: {e}"))?;
            let timers = Arc::new(Timers::default());
            let clock = TokioClock::try_new(runtime.handle().clone()).map_err(say)?;
            self.options.clock = Some(straumr_base::Shared::new(Arc::new(CountingClock::new(
                clock, &timers,
            ))));
            self.clock = Some(SharedClock {
                timers,
                _runtime: runtime,
            });
        }
        Ok(())
    }

    /// Takes `--chunk` (bytes) and `--window` too.
    pub fn take_sizes(&mut self, args: &mut Args) -> Result<(), Failure> {
        let chunk = args.u64("chunk")?;
        self.options.chunk_size = u32::try_from(chunk)
            .ok()
            .and_then(ChunkSize::new)
            .ok_or("--chunk is out of range")?;
        let window = args.u64("window")?;
        self.options.window = usize::try_from(window)
            .ok()
            .and_then(TransferWindow::new)
            .ok_or("--window is out of range")?;
        Ok(())
    }

    pub fn put_clock(&self, report: &mut Report) {
        if let Some(clock) = &self.clock {
            // From the handshake to the end of the last session.
            let sample = clock.timers.snapshot();
            report.measure(field::TIMERS_ARMED, sample.armed);
            report.measure(field::TIMERS_FIRED, sample.fired);
            report.measure(field::TIMERS_CANCELLED, sample.cancelled);
        }
    }

    pub fn blocking(&self) -> Result<(Sftp, Server), Failure> {
        let (read, write, server) = Server::start(self.plan.clone())?;
        let sftp = test_peer::blocking(read, write, None, self.options.clone()).map_err(say)?;
        Ok((sftp, server))
    }

    pub async fn tokio(&self) -> Result<(TokioSftp, Server), Failure> {
        #[cfg(unix)]
        {
            let (read, write, server) = Server::start(self.plan.clone())?;
            let read = pipe::Receiver::from_owned_fd(read.into()).map_err(say)?;
            let write = pipe::Sender::from_owned_fd(write.into()).map_err(say)?;
            let sftp = test_peer::tokio(read, write, self.options.clone())
                .await
                .map_err(say)?;
            Ok((sftp, server))
        }
        #[cfg(not(unix))]
        Err("Tokio anonymous pipes require Unix".into())
    }
}

pub(super) fn readers(driver: Driver, sessions: u64) -> Result<u64, Failure> {
    let count = threads_named(&READER.thread_name())?;
    let expected = if driver == Driver::Blocking {
        sessions
    } else {
        0
    };
    if count != expected {
        return Err(format!("expected {expected} reading threads, found {count}").into());
    }
    Ok(count)
}

pub(super) fn put_live(opener: &Opener, report: &mut Report) -> Result<(), Failure> {
    report.measure(field::READ_THREADS, readers(opener.driver, 1)?);
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn peers_check_atomic_upload_download_and_paged_listing() {
    use super::transfer::Memory;
    use straumr_sftp::{RemotePath, UploadOptions, proto::kinds};

    let path = RemotePath::new("/memory/file-0").unwrap();
    let size = 65_537;
    let mut opener = Opener::new(Driver::Blocking);
    opener.plan.size = size;
    opener.plan.targets = [path.clone()].into();
    let (mut client, server) = opener.blocking().unwrap();
    client
        .upload_atomic(&path, &mut Memory::new(0, size), &UploadOptions::default())
        .unwrap();
    client.close().unwrap();
    let served = server.join().unwrap();
    assert_eq!(
        (served.exclusive, served.renames, served.written_bytes),
        (1, 1, size)
    );

    let mut opener = Opener::new(Driver::Tokio);
    opener.plan.size = size;
    opener.plan.entries = super::server::PAGE + 1;
    runtime().unwrap().block_on(async {
        let (mut client, server) = opener.tokio().await.unwrap();
        let mut sink = Memory::new(0, size);
        client.download(&path, &mut sink).await.unwrap();
        assert_eq!(sink.position(), size);
        let dir = RemotePath::new("/memory").unwrap();
        assert_eq!(
            client.read_dir(&dir).await.unwrap().len() as u64,
            opener.plan.entries
        );
        client.close().await.unwrap();
        let served = server.join().unwrap();
        assert_eq!((served.count(kinds::READDIR), served.read_bytes), (3, size));
    });
}
