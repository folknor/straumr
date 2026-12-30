//! What the instruments that open sessions share: the driver, the server and
//! the options that the command line asks for, the sessions they make, and the
//! signs that these are what runs.

use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;

use straumr_sftp::tokio::{Sftp as TokioSftp, TokioClock};
use straumr_sftp::{ChunkSize, Clock, SessionOptions, Sftp, Sleep, TransferWindow};
#[cfg(unix)]
use tokio::net::unix::pipe;
use tokio::runtime::{Handle, Runtime};

use super::server::{Plan, Server};
use crate::common::{Args, Failure, Report};
use straumr_bench::procfs::threads_named;

/// The thread of the blocking driver that reads the replies. Both this module
/// and the idle workload check live counts before shutdown, so a driver that
/// gives its threads other roles is noticed.
const READER: straumr_diagnostics::ThreadRole = straumr_diagnostics::ThreadRole::Read;
/// And for the one that reads what the process says.
pub(super) const WORKER: straumr_diagnostics::ThreadRole = straumr_diagnostics::ThreadRole::Stderr;

/// Any error, as the instruments report it.
pub(super) fn say(error: impl std::error::Error) -> Failure {
    straumr_sftp::WithCauses(error).to_string()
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
            _ => Self::Tokio,
        })
    }
}

/// Every Tokio workload runs on one such runtime: one thread drives all of its
/// sessions, so its CPU time is theirs.
pub(super) fn runtime() -> Result<Runtime, Failure> {
    crate::runtime::current()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))
}

/// The `sftp-server` that was named, or the one that the repository's own tests
/// find.
pub(super) fn sftp_server(args: &mut Args) -> Result<PathBuf, Failure> {
    if let Some(path) = args.raw("sftp-server") {
        let path = std::path::absolute(path).map_err(say)?;
        straumr_test_support::executable(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok(path);
    }
    straumr_test_support::sftp_server_path().ok_or_else(|| {
        "no sftp-server found; install OpenSSH's sftp-server or pass --sftp-server".to_owned()
    })
}

/// A process whose stderr goes to the session, and which cannot write markers.
pub(super) fn server_command(server: &Path) -> Command {
    let mut command = Command::new(server);
    command.env_remove("BROKKR_MARKER_FIFO");
    command
}

/// What answers the client.
pub(super) enum Transport {
    /// [`Server`] on a thread of this process, over pipes.
    Io,
    /// This `sftp-server`, a process over pipes.
    Process(PathBuf),
}

/// What sessions a workload opens.
pub(super) struct Opener {
    pub driver: Driver,
    pub transport: Transport,
    pub options: SessionOptions,
    pub plan: Plan,
    use_tokio_clock: bool,
    clock: Option<SharedClock>,
}

/// A clock whose timers are those of a runtime that another thread runs.
struct SharedClock {
    armed: Arc<Counted>,
    /// Runs the timers until this goes.
    _runtime: Runtime,
}

struct Counted {
    clock: TokioClock,
    armed: AtomicU64,
}

impl Clock for Counted {
    fn base(&self) -> straumr_time::TimeBase {
        static ID: std::sync::LazyLock<straumr_time::Timeline> =
            std::sync::LazyLock::new(straumr_time::Timeline::unique);
        straumr_time::TimeBase::Independent(*ID)
    }
    fn now(&self) -> Instant {
        self.clock.now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        self.armed.fetch_add(1, Ordering::Relaxed);
        self.clock.sleep_until(at)
    }
}

impl Opener {
    /// Takes `--driver`, `--transport`, `--sftp-server`, `--rtt-ms` and
    /// `--clock`.
    pub fn take(args: &mut Args, report: &mut Report) -> Result<Self, Failure> {
        let driver = Driver::take(args, report)?;
        let transport = args.string("transport")?;
        report.describe(field::TRANSPORT, transport.as_str());
        let rtt = args.u64("rtt-ms")?;
        report.measure(field::RTT_MS, rtt);
        let transport = if transport == "io" {
            Transport::Io
        } else {
            if rtt != 0 {
                return Err(args.reject("--rtt-ms is for --transport io"));
            }
            Transport::Process(sftp_server(args)?)
        };
        let clock = args.string("clock")?;
        report.describe(field::CLOCK, clock.as_str());
        let use_tokio_clock = clock == "tokio";
        Ok(Self {
            driver,
            transport,
            options: SessionOptions::default(),
            plan: Plan::new(Duration::from_millis(rtt)),
            use_tokio_clock,
            clock: None,
        })
    }

    /// Only start the timer thread once the whole command is valid.
    pub fn start_clock(&mut self) -> Result<(), Failure> {
        if self.use_tokio_clock {
            let runtime = crate::runtime::multi(crate::runtime::CLOCK_WORKERS)
                .thread_name("bench-clock")
                .enable_time()
                .build()
                .map_err(|e| format!("clock runtime: {e}"))?;
            let armed = Arc::new(Counted {
                clock: TokioClock::from(runtime.handle().clone()),
                armed: AtomicU64::new(0),
            });
            self.options.clock = Some(Arc::<Counted>::clone(&armed));
            self.clock = Some(SharedClock {
                armed,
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
            report.measure(
                field::TIMERS_ARMED,
                clock.armed.armed.load(Ordering::Relaxed),
            );
        }
    }

    pub fn is_io(&self) -> bool {
        matches!(self.transport, Transport::Io)
    }

    /// Opens a session. The server is there for [`Transport::Io`] alone.
    pub fn blocking(&self) -> Result<(Sftp, Option<Server>), Failure> {
        let options = self.options.clone();
        match &self.transport {
            Transport::Io => {
                let (read, write, server) = Server::start(self.plan.clone())?;
                let sftp = Sftp::from_io(read, write, None, options).map_err(say)?;
                Ok((sftp, Some(server)))
            }
            Transport::Process(server) => {
                let sftp = Sftp::from_command(server_command(server), options).map_err(say)?;
                Ok((sftp, None))
            }
        }
    }

    /// As [`Opener::blocking`], on the current runtime.
    pub async fn tokio(&self) -> Result<(TokioSftp, Option<Server>), Failure> {
        let options = self.options.clone();
        match &self.transport {
            Transport::Io => {
                #[cfg(unix)]
                {
                    let (read, write, server) = Server::start(self.plan.clone())?;
                    let read = pipe::Receiver::from_owned_fd(read.into()).map_err(say)?;
                    let write = pipe::Sender::from_owned_fd(write.into()).map_err(say)?;
                    let sftp = TokioSftp::from_io(read, write, options)
                        .await
                        .map_err(say)?;
                    Ok((sftp, Some(server)))
                }
                // Tokio reads and writes anonymous pipes on Unix alone.
                #[cfg(not(unix))]
                {
                    Err("--transport io with --driver tokio-current is for Unix".to_owned())
                }
            }
            Transport::Process(server) => {
                let sftp = TokioSftp::from_command(server_command(server), options)
                    .await
                    .map_err(say)?;
                Ok((sftp, None))
            }
        }
    }
}

/// What shows, while one session is open, which driver runs it and what is on
/// the other side: the blocking driver has a thread that reads the replies, and
/// for a process one more, the Tokio driver a task for the latter alone.
pub(super) fn put_live(opener: &Opener, report: &mut Report) -> Result<(), Failure> {
    let readers = threads_named(&READER.thread_name())?;
    let stderr = match opener.driver {
        Driver::Blocking => threads_named(&WORKER.thread_name())?,
        Driver::Tokio => Handle::current().metrics().num_alive_tasks() as u64,
    };
    report.measure(field::READ_THREADS, readers);
    report.measure(field::STDERR_READERS, stderr);
    let wanted = (
        u64::from(opener.driver == Driver::Blocking),
        u64::from(!opener.is_io()),
    );
    if (readers, stderr) != wanted {
        return Err(format!(
            "{readers} reading threads and {stderr} readers of stderr, not {wanted:?}"
        ));
    }
    Ok(())
}

/// Starts `server`, and when that has ended, which the end of its input makes
/// it do, a holder of this program in the same process. That one connects to
/// `address` and stays until the connection ends or the process is killed. So
/// each connection stands for a server that has seen the end of its input and
/// takes no notice.
pub(super) fn stubborn_command(server: &Path, address: &str) -> Result<Command, Failure> {
    let exe = crate::process::executable()?;
    let mut command = Command::new(straumr_test_support::require_path("sh"));
    command
        .arg("-c")
        .arg(r#""$1"; exec "$2" --peer "$4" --address "$3""#)
        .env_remove("BROKKR_MARKER_FIFO")
        .arg("sftp-stubborn")
        .arg(server)
        .arg(exe)
        .arg(address)
        .arg(crate::process::Role::StderrHolder.name());
    Ok(command)
}

/// The connections of the holders, as a thread takes them that ends with the
/// last one. So none has to wait until this thread has time for it.
pub(super) struct Holders {
    pub address: String,
    arriving: mpsc::Receiver<io::Result<TcpStream>>,
    pub here: Vec<TcpStream>,
    count: u64,
}

impl Holders {
    /// Waits for `count` of them.
    pub fn listen(count: u64) -> Result<Self, Failure> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(say)?;
        let address = listener.local_addr().map_err(say)?.to_string();
        let (sender, arriving) = mpsc::channel();
        thread::Builder::new()
            .name("bench-holders".to_owned())
            .spawn(move || {
                for _ in 0..count {
                    let stream = listener.accept().and_then(|(stream, _)| {
                        stream.set_nonblocking(true)?;
                        Ok(stream)
                    });
                    if sender.send(stream).is_err() {
                        return;
                    }
                }
            })
            .map_err(say)?;
        Ok(Self {
            address,
            arriving,
            here: Vec::new(),
            count,
        })
    }

    /// Whether all of them are here by now.
    pub fn complete(&mut self) -> Result<bool, Failure> {
        for stream in self.arriving.try_iter() {
            self.here
                .push(stream.map_err(|e| format!("waiting for a holder: {e}"))?);
        }
        Ok(self.here.len() as u64 == self.count)
    }

    /// How many are still there. No data travels over these sockets, so a read
    /// that would block means that the other end is open.
    pub fn alive(&self) -> Result<u64, Failure> {
        let mut alive = 0;
        for socket in &self.here {
            match socket.peek(&mut [0]) {
                Ok(0) => {}
                Ok(_) => return Err("a holder wrote something".to_owned()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => alive += 1,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => return Err(format!("looking after a holder: {e}")),
            }
        }
        Ok(alive)
    }
}
