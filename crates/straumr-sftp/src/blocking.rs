//! The blocking driver.
//!
//! A read from a pipe cannot be given a time limit, and a write can block
//! because the other side is blocked writing to us. So one thread reads, one
//! writes, and the caller only ever waits on a condition variable. When time
//! is up the caller leaves at once; killing the process then frees the
//! threads. Nobody waits for them.

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::pin::pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, Result};
use crate::session::Session;
use crate::ssh::{SshConfig, Tail, classify};
use crate::transport::{Blocking, Transport, retry};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

/// Received bytes held for the caller before the reader stops reading.
const RECEIVE_BUFFER: usize = 1024 * 1024;
/// Once this much is held for the writer, the rest stays in the session. A
/// default window fits, so a caller that blocks in its own source has left nothing
/// behind.
const SEND_BUFFER: usize = 4 * 1024 * 1024;

/// What the threads and the caller share. No I/O happens under the lock.
#[derive(Default)]
struct State {
    received: Vec<u8>,
    /// Nothing more will be received. Bytes already received still count.
    read_ended: bool,
    failure: Option<PipeFailure>,
    /// On its way to the writer.
    outgoing: Vec<u8>,
    written: u64,
    write_failed: bool,
    /// Finish writing, then close the pipe.
    finish: bool,
    writer_gone: bool,
    /// Drop everything.
    stop: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, guard: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(guard)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a change until `deadline`.
    fn wait_until<'a>(
        &self,
        guard: MutexGuard<'a, State>,
        left: Duration,
    ) -> MutexGuard<'a, State> {
        self.changed
            .wait_timeout(guard, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn hand_over(&self, state: &mut State, session: &mut Session) {
        let room = state.outgoing.len() < SEND_BUFFER && !state.write_failed;
        if room && !session.output().is_empty() {
            // Copied, so the session's output keeps its allocation.
            let count = session.output().len();
            state.outgoing.extend_from_slice(session.output());
            session.consume_output(count);
            self.changed.notify_all();
        }
    }

    fn read_loop(&self, mut from: impl Read) {
        let mut buf = vec![0; 64 * 1024];
        loop {
            let mut failure = None;
            let count = retry(|| from.read(&mut buf))
                .unwrap_or_else(|error| {
                    failure = Some(PipeFailure::new("reading SFTP output", &error));
                    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpReadFailed {
                        stderr: false,
                        kind: error.kind(),
                    });
                    0
                })
                .min(buf.len());
            let mut state = self.lock();
            while state.received.len() >= RECEIVE_BUFFER && !state.stop {
                state = self.wait(state);
            }
            state.received.extend_from_slice(&buf[..count]);
            let end = count == 0 || state.stop;
            state.read_ended = end;
            state.failure = state.failure.or(failure);
            drop(state);
            self.changed.notify_all();
            if end {
                return;
            }
        }
    }

    fn write_loop(&self, mut to: impl Write) {
        // Trades places with `outgoing` on each batch, so the two buffers go
        // round between this thread and the session's instead of one being
        // allocated by one thread and freed by the other.
        let mut buffer = Vec::new();
        loop {
            let mut state = self.lock();
            let more = loop {
                if state.stop {
                    break false;
                }
                if !state.outgoing.is_empty() {
                    buffer.clear();
                    std::mem::swap(&mut state.outgoing, &mut buffer);
                    break true;
                }
                if state.finish {
                    break false;
                }
                state = self.wait(state);
            };
            drop(state);
            if !more {
                break;
            }
            let mut rest = buffer.as_slice();
            let mut failed = false;
            while !rest.is_empty() && !failed {
                let part = &rest[..rest.len().min(64 * 1024)];
                match retry(|| to.write(part)) {
                    Ok(count) if count > 0 && count <= part.len() => {
                        rest = &rest[count..];
                        self.lock().written += count as u64;
                        self.changed.notify_all();
                    }
                    Err(error) => {
                        self.lock()
                            .failure
                            .get_or_insert(PipeFailure::new("writing SFTP input", &error));
                        failed = true;
                    }
                    Ok(_) => failed = true,
                }
            }
            if !failed && let Err(error) = retry(|| to.flush()) {
                self.lock()
                    .failure
                    .get_or_insert(PipeFailure::new("flushing SFTP input", &error));
                failed = true;
            }
            if failed {
                self.lock().write_failed = true;
                break;
            }
        }
        // This closes the pipe, which tells the server to finish.
        drop(to);
        self.lock().writer_gone = true;
        self.changed.notify_all();
    }
}

type Interrupt = Box<dyn FnOnce() + Send>;

struct Process {
    child: Child,
    stderr: Arc<Mutex<Tail>>,
}

impl Process {
    /// What is known now, and whether more could come.
    fn failure(&mut self) -> (Failure, bool) {
        let exit = self.child.try_wait().ok().flatten();
        let tail = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        let complete = exit.is_some() && tail.ended;
        (
            tail.failure(exit.map(|exit| exit.to_string().into())),
            complete,
        )
    }
}

struct Pipes {
    clock: fn() -> Instant,
    shared: Arc<Shared>,
    process: Option<Process>,
    interrupt: Option<Interrupt>,
    /// What `State::written` was when `step` last returned.
    written: u64,
    /// Kept apart from the process, which is gone once the session has ended.
    is_ssh: bool,
}

impl Pipes {
    fn new(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        process: Option<Process>,
        interrupt: Option<Interrupt>,
    ) -> Result<Self> {
        let shared = Arc::new(Shared::default());
        // Built first: dropping it on an error below stops what was started.
        let pipes = Self {
            clock: Instant::now,
            shared: Arc::clone(&shared),
            process,
            interrupt,
            written: 0,
            is_ssh: false,
        };
        let reader = Arc::clone(&shared);
        spawn("sftp-read", move || reader.read_loop(read))?;
        spawn("sftp-write", move || shared.write_loop(write))?;
        Ok(pipes)
    }

    fn step(&mut self, session: &mut Session, deadline: Instant) -> Result<()> {
        if (self.clock)() >= deadline {
            return Err(Error::TimedOut(""));
        }
        let mut state = self.shared.lock();
        loop {
            self.shared.hand_over(&mut state, session);
            // Progress made since the last call counts, wherever the caller
            // was when it happened.
            let wrote = std::mem::replace(&mut self.written, state.written) != state.written;
            if !state.received.is_empty() {
                let bytes = std::mem::take(&mut state.received);
                drop(state);
                self.shared.changed.notify_all();
                return session.receive(&bytes);
            }
            // With a failed write, replies to earlier requests may still come,
            // and the end of the other pipe follows.
            if state.read_ended {
                return Err(Error::Closed(Failure::default()));
            }
            if wrote {
                return Ok(());
            }
            if (self.clock)() >= deadline {
                return Err(Error::TimedOut(""));
            }
            state = self
                .shared
                .wait_until(state, deadline.saturating_duration_since((self.clock)()));
        }
    }

    fn close(&mut self, session: &mut Session, deadline: Instant) {
        let mut state = self.shared.lock();
        loop {
            self.shared.hand_over(&mut state, session);
            state.finish |= session.output().is_empty();
            self.shared.changed.notify_all();
            if state.writer_gone || (self.clock)() >= deadline {
                break;
            }
            state = self
                .shared
                .wait_until(state, deadline.saturating_duration_since((self.clock)()));
        }
        drop(state);
        if let Some(process) = &mut self.process {
            poll_until(self.clock, deadline, || {
                !matches!(process.child.try_wait(), Ok(None))
            });
        }
    }

    fn stop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block.
            drop(spawn("sftp-interrupt", interrupt));
        }
        if let Some(mut process) = self.process.take() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
            if let Err(error) = process.child.kill() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopFailed {
                    kind: error.kind()
                });
            }
            // It is gone at once as a rule. If not, do not wait here.
            if matches!(process.child.try_wait(), Ok(None)) {
                drop(spawn("sftp-reap", move || {
                    drop(process.child.wait());
                }));
            }
        }
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Transport for Pipes {
    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Instant,
    ) -> Poll<Result<()>> {
        Poll::Ready(self.step(session, deadline))
    }

    fn pump(&mut self, _: &mut Context<'_>, session: &mut Session) -> Result<()> {
        let mut state = self.shared.lock();
        self.shared.hand_over(&mut state, session);
        let bytes = std::mem::take(&mut state.received);
        let ended = state.read_ended;
        let failure = state.failure;
        drop(state);
        self.shared.changed.notify_all();
        session.receive(&bytes)?;
        if ended {
            return Err(Error::Closed(Failure {
                io: failure,
                ..Failure::default()
            }));
        }
        Ok(())
    }

    fn poll_deadline(&mut self, _: &mut Context<'_>, deadline: Instant) -> Poll<()> {
        if (self.clock)() >= deadline {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn bytes_written(&self) -> u64 {
        self.written
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, deadline: Instant) -> Poll<Failure> {
        let mut last = Failure::default();
        if let Some(process) = &mut self.process {
            poll_until(self.clock, deadline, || {
                let (failure, complete) = process.failure();
                last = failure;
                complete
            });
        }
        last.io = self.shared.lock().failure;
        Poll::Ready(last)
    }

    fn startup_error(&self, failure: Failure) -> Error {
        if self.is_ssh {
            classify(failure)
        } else {
            Error::Connect(failure)
        }
    }

    fn poll_close(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Instant,
    ) -> Poll<()> {
        self.close(session, deadline);
        Poll::Ready(())
    }

    fn abort(&mut self) {
        self.stop();
    }
}

/// The standard library cannot wait for a process with a time limit.
fn poll_until(clock: fn() -> Instant, deadline: Instant, mut done: impl FnMut() -> bool) {
    let mut pause = Duration::from_millis(1);
    while !done() {
        let left = deadline.saturating_duration_since(clock());
        if left.is_zero() {
            return;
        }
        thread::sleep(pause.min(left));
        pause = (pause * 2).min(Duration::from_millis(50));
    }
}

fn spawn(name: &'static str, body: impl FnOnce() + Send + 'static) -> Result<()> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(body)
        .map(drop)
        .map_err(|error| {
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpWorkerStartFailed {
                kind: error.kind()
            });
            Error::WorkerSpawn {
                name,
                source: error,
            }
        })
}

/// Poll once. The blocking driver does its waiting inside the poll.
fn run<R>(operation: impl Future<Output = Result<R>>) -> Result<R> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(Error::Protocol(
            "internal error: a blocking operation did not finish".to_owned(),
        )),
    }
}

/// A local file that is opened by the first write or flush.
struct LocalFile<'a> {
    path: &'a Path,
    offset: u64,
    file: Option<File>,
}

impl LocalFile<'_> {
    fn file(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let mut file = OpenOptions::new()
                .write(true)
                .create(self.offset == 0)
                .truncate(false)
                .open(self.path)?;
            if file.metadata()?.len() < self.offset {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the local file is shorter than the checkpoint",
                ));
            }
            file.set_len(self.offset)?;
            file.seek(SeekFrom::Start(self.offset))?;
            self.file = Some(file);
        }
        self.file.as_mut().ok_or(io::ErrorKind::NotFound.into())
    }
}

impl Write for LocalFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file()?.flush()
    }
}

macro_rules! block {
    ($operation:expr) => {
        run($operation)
    };
}

/// A blocking SFTP session.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client<Pipes>,
}

impl Sftp {
    /// Supplies cryptographically secure bytes for unique atomic-upload names.
    #[must_use]
    pub fn with_entropy(
        mut self,
        fill: impl Fn(&mut [u8]) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.client.entropy = Box::new(fill);
        self
    }

    /// Connect with `ssh` and the default options.
    pub fn connect(config: &SshConfig) -> Result<Self> {
        Self::connect_with(config, SessionOptions::default())
    }

    /// Connect with `ssh`.
    pub fn connect_with(config: &SshConfig, options: SessionOptions) -> Result<Self> {
        let started = (options.clock)();
        let command = config.command(options.connect_timeout)?;
        Self::from_process(command, options, true, started)
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    pub fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let started = (options.clock)();
        Self::from_process(command, options, false, started)
    }

    fn from_process(
        mut command: Command,
        options: SessionOptions,
        is_ssh: bool,
        started: Instant,
    ) -> Result<Self> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(Error::Spawn)?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(Error::Spawn(io::Error::other("the pipes are missing")));
        };
        let tail = Arc::new(Mutex::new(Tail::default()));
        let process = Process {
            child,
            stderr: Arc::clone(&tail),
        };
        let mut pipes = Pipes::new(stdout, stdin, Some(process), None)?;
        pipes.is_ssh = is_ssh;
        spawn("sftp-stderr", move || {
            let mut buf = [0; 4096];
            loop {
                let count = retry(|| stderr.read(&mut buf)).unwrap_or_else(|error| {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpReadFailed {
                        stderr: true,
                        kind: error.kind(),
                    });
                    0
                });
                let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
                tail.push(&buf[..count]);
                tail.ended = count == 0;
                if tail.ended {
                    return;
                }
            }
        })?;
        Self::start(pipes, options, started)
    }

    /// Speak SFTP over a reader and a writer that are already connected to a
    /// server, such as two clones of a socket.
    ///
    /// Each gets its own thread. When the session ends, `interrupt` is called
    /// to make blocked calls on them return, for example by shutting the socket
    /// down. Time limits hold without it too, but then a thread whose call
    /// never returns is left behind, with what it holds.
    pub fn from_io(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        interrupt: Option<Box<dyn FnOnce() + Send>>,
        options: SessionOptions,
    ) -> Result<Self> {
        let started = (options.clock)();
        Self::start(Pipes::new(read, write, None, interrupt)?, options, started)
    }

    fn start(mut pipes: Pipes, options: SessionOptions, started: Instant) -> Result<Self> {
        pipes.clock = options.clock;
        run(Client::start(pipes, options, started)).map(|client| Self { client })
    }

    shared_methods!(block);

    /// Copy a remote file to `sink` and return its size. The sink is flushed.
    ///
    /// On an error the sink has received part of the file.
    pub fn download(&mut self, path: impl AsRef<[u8]>, sink: impl Write) -> Result<u64> {
        let mut checkpoint = DownloadCheckpoint::default();
        self.download_with(path, sink, &DownloadOptions::default(), &mut checkpoint)
    }

    /// As [`Sftp::download`], with options, starting at `checkpoint` and
    /// keeping it up to date. See [`DownloadCheckpoint`] for how to resume.
    /// Returns the size of the file, including what came before the resume.
    pub fn download_with(
        &mut self,
        path: impl AsRef<[u8]>,
        sink: impl Write,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let mut sink = Blocking(sink);
        run(self
            .client
            .download(path.as_ref(), &mut sink, options, checkpoint))
    }

    /// Download into a local file, from the start or from `checkpoint`.
    ///
    /// A fresh checkpoint creates or empties the file. Otherwise the file is
    /// cut back to the checkpoint and continued; it must be the one written
    /// before. It is not touched until the remote file is open and has passed
    /// the checks. The data is not synced to disk.
    pub fn download_file(
        &mut self,
        path: impl AsRef<[u8]>,
        local: impl AsRef<Path>,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let sink = LocalFile {
            path: local.as_ref(),
            offset: checkpoint.offset,
            file: None,
        };
        self.download_with(path, sink, options, checkpoint)
    }

    /// Read a whole remote file of at most `max_size` bytes.
    pub fn read(&mut self, path: impl AsRef<[u8]>, max_size: u64) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        let options = DownloadOptions {
            max_size: Some(max_size),
            ..DownloadOptions::default()
        };
        let mut checkpoint = DownloadCheckpoint::default();
        self.download_with(path, &mut data, &options, &mut checkpoint)?;
        Ok(data)
    }

    /// Copy `source` to a remote file, created or replaced, and return the
    /// number of bytes. Readers can see the file grow; see
    /// [`Sftp::upload_atomic`].
    pub fn upload(&mut self, path: impl AsRef<[u8]>, source: impl Read) -> Result<u64> {
        let mut checkpoint = UploadCheckpoint::default();
        self.upload_with(path, source, &UploadOptions::default(), &mut checkpoint)
    }

    /// As [`Sftp::upload`], with options, starting at `checkpoint` and keeping
    /// it up to date. See [`UploadCheckpoint`] for how to resume. Returns the
    /// size of the file, including what came before the resume.
    pub fn upload_with(
        &mut self,
        path: impl AsRef<[u8]>,
        source: impl Read,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let mut source = Blocking(source);
        run(self
            .client
            .upload(path.as_ref(), &mut source, options, checkpoint))
    }

    /// Upload a local file, from the start or from `checkpoint`.
    pub fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl AsRef<[u8]>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let mut file = File::open(local).map_err(Error::Local)?;
        file.seek(SeekFrom::Start(checkpoint.offset))
            .map_err(Error::Local)?;
        self.upload_with(path, file, options, checkpoint)
    }

    /// Upload to a temporary name in the same directory and then rename it to
    /// `path`, so that nobody sees part of the file.
    ///
    /// Replaces `path`, or with [`UploadOptions::exclusive`] fails if it
    /// exists. The latter uses the protocol's plain rename. OpenSSH checks and
    /// renames in one step; another server may let two uploads race.
    ///
    /// With [`UploadOptions::mode`] the file is private until it is complete.
    /// Without it the server's default permissions hold from the start. On failure the temporary file is removed if possible;
    /// [`Sftp::interrupted_upload`] tells what is left. If the connection is
    /// lost during the rename the error is [`Error::CommitUnknown`].
    pub fn upload_atomic(
        &mut self,
        path: impl AsRef<[u8]>,
        source: impl Read,
        options: &UploadOptions,
    ) -> Result<u64> {
        let mut source = Blocking(source);
        run(self
            .client
            .upload_atomic(path.as_ref(), &mut source, options))
    }

    /// Wait until the server has answered everything, then close the
    /// connection and let the process end. If it does not within the idle
    /// timeout it is killed.
    pub fn close(mut self) -> Result<()> {
        run(self.client.close())
    }
}

impl Drop for Sftp {
    fn drop(&mut self) {
        self.client.abort();
    }
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("usable", &self.is_usable())
            .finish_non_exhaustive()
    }
}
