//! The blocking driver.
//!
//! A read from a pipe cannot be given a time limit, and a write can block
//! because the other side is blocked writing to us. So one thread reads, one
//! writes, and the caller only ever waits on a condition variable. When time
//! is up the caller leaves at once; killing the process then frees the
//! threads. Nobody waits for them.

use crate::limits::{RECEIVE_BUFFER, SEND_BUFFER};

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::pin::pin;
use std::process::{Child, Command};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, Result};
use crate::local_resume::LocalResume;
use crate::session::Session;
use crate::ssh::{SshConfig, Tail, ValidatedSshConfig};
use crate::transport::{Blocking, StepError, Transport, retry};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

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
        let room = SEND_BUFFER.saturating_sub(state.outgoing.len());
        let count = room.min(session.output().len());
        if count != 0 && !state.write_failed {
            // Copied, so the session's output keeps its allocation.
            state.outgoing.extend_from_slice(&session.output()[..count]);
            session.consume_output(count);
            self.changed.notify_all();
        }
    }

    fn read_loop(&self, mut from: impl Read) {
        let mut buf = vec![0; crate::limits::IO_BUFFER];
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
                let part = &rest[..rest.len().min(crate::limits::IO_BUFFER)];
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
    host_key_log: Option<Arc<crate::ssh::HostKeyLog>>,
    stderr: Arc<Mutex<Tail>>,
}

impl Process {
    /// What is known now, and whether more could come.
    fn failure(&mut self) -> (Failure, bool) {
        let (exit, wait_error) = match self.child.try_wait() {
            Ok(exit) => (exit, None),
            Err(error) => (
                None,
                Some(PipeFailure::new("waiting for the SFTP process", &error)),
            ),
        };
        let tail = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        let complete = (exit.is_some() || wait_error.is_some()) && tail.ended;
        let mut failure = tail.failure(exit.map(|exit| exit.to_string().into()));
        failure.io = failure.io.or(wait_error);
        (failure, complete)
    }
}

struct Pipes {
    clock: fn() -> Instant,
    shared: Arc<Shared>,
    process: Option<Process>,
    interrupt: Option<Interrupt>,
    /// What `State::written` was when `step` last returned.
    written: u64,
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
        };
        let reader = Arc::clone(&shared);
        spawn("sftp-read", move || reader.read_loop(read))?;
        spawn("sftp-write", move || shared.write_loop(write))?;
        Ok(pipes)
    }

    fn step(
        &mut self,
        session: &mut Session,
        deadline: Instant,
    ) -> std::result::Result<(), StepError> {
        if (self.clock)() >= deadline {
            return Err(StepError::Deadline);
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
                return session.receive(&bytes).map_err(Into::into);
            }
            // With a failed write, replies to earlier requests may still come,
            // and the end of the other pipe follows.
            if state.read_ended {
                return Err(Error::Closed(Failure::default()).into());
            }
            if wrote {
                return Ok(());
            }
            if (self.clock)() >= deadline {
                return Err(StepError::Deadline);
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

    fn stop(&mut self) -> Option<PipeFailure> {
        let mut failure = None;
        self.shared.lock().stop = true;
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block.
            drop(spawn("sftp-interrupt", interrupt));
        }
        if let Some(mut process) = self.process.take() {
            match process.child.try_wait() {
                Ok(Some(_)) => return None,
                Ok(None) => {}
                Err(error) => {
                    failure = Some(PipeFailure::new("reaping the SFTP process", &error));
                }
            }
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
            if let Err(error) = process.child.kill() {
                failure.get_or_insert(PipeFailure::new("killing the SFTP process", &error));
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopFailed {
                    kind: error.kind()
                });
            }
            // It is gone at once as a rule. If not, do not wait here.
            match process.child.try_wait() {
                Ok(Some(_)) => {}
                Ok(None) => {
                    drop(spawn("sftp-reap", move || {
                        drop(process.child.wait());
                        drop(process.host_key_log.take());
                    }));
                }
                Err(error) => {
                    failure.get_or_insert(PipeFailure::new("reaping the SFTP process", &error));
                }
            }
        }
        failure
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        let _failure = self.stop();
    }
}

impl Transport for Pipes {
    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Instant,
    ) -> Poll<std::result::Result<(), StepError>> {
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
        last.cleanup = self.stop();
        last.io = self.shared.lock().failure.or(last.io);
        Poll::Ready(last)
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
        let _failure = self.stop();
    }
}

/// The standard library cannot wait for a process with a time limit.
fn poll_until(clock: fn() -> Instant, deadline: Instant, mut done: impl FnMut() -> bool) {
    let mut pause = crate::limits::REAP_BACKOFF_INITIAL;
    while !done() {
        let left = deadline.saturating_duration_since(clock());
        if left.is_zero() {
            return;
        }
        thread::sleep(pause.min(left));
        pause = (pause * 2).min(crate::limits::REAP_BACKOFF_MAX);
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
// Only the shared client futures may reach this dispatcher. Every blocking
// transport and local adapter poll completes synchronously, so no wakeup or
// executor is required to run one operation.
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
            let resume = LocalResume {
                offset: self.offset,
            };
            let mut file = OpenOptions::new()
                .write(true)
                .create(resume.create_download())
                .truncate(false)
                .open(self.path)?;
            let seek = resume.checked_seek(file.metadata()?.len())?;
            file.set_len(resume.offset)?;
            file.seek(seek)?;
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
    (method $operation:expr) => {
        $operation
    };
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
        let deadline = options.validate((options.clock)())?;
        let (command, log) = config.command(options.connect_timeout)?.for_driver();
        let result = Self::from_process(command, options, true, deadline, log.clone());
        match log {
            Some(log) => log.finish(result),
            None => result,
        }
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub fn connect_validated(config: &ValidatedSshConfig, options: SessionOptions) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        let (command, log) = config.command(options.connect_timeout)?.for_driver();
        let result = Self::from_process(command, options, true, deadline, log.clone());
        match log {
            Some(log) => log.finish(result),
            None => result,
        }
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    pub fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        Self::from_process(command, options, false, deadline, None)
    }

    fn from_process(
        mut command: Command,
        options: SessionOptions,
        is_ssh: bool,
        deadline: Instant,
        host_key_log: Option<Arc<crate::ssh::HostKeyLog>>,
    ) -> Result<Self> {
        let spawn_error = crate::ssh::prepare_process(&mut command);
        let mut child = command.spawn().map_err(&spawn_error)?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(spawn_error(io::Error::other("the pipes are missing")));
        };
        let tail = Arc::new(Mutex::new(Tail::default()));
        let process = Process {
            child,
            host_key_log,
            stderr: Arc::clone(&tail),
        };
        let pipes = Pipes::new(stdout, stdin, Some(process), None)?;
        #[cfg(unix)]
        {
            use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
            let flags = fcntl_getfl(&stderr).map_err(|error| spawn_error(error.into()))?;
            fcntl_setfl(&stderr, flags | OFlags::NONBLOCK)
                .map_err(|error| spawn_error(error.into()))?;
        }
        #[cfg(not(windows))]
        let mut stderr = stderr;
        #[cfg(windows)]
        let mut stderr = crate::windows_pipe::ProcessStderr(File::from(
            std::os::windows::io::OwnedHandle::from(stderr),
        ));
        let shared = Arc::clone(&pipes.shared);
        spawn("sftp-stderr", move || {
            let mut buf = [0; crate::limits::STDERR_BUFFER];
            let mut pause = crate::limits::REAP_BACKOFF_INITIAL;
            loop {
                if shared.lock().stop {
                    return;
                }
                let read = retry(|| stderr.read(&mut buf));
                if read
                    .as_ref()
                    .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
                {
                    let state = shared.lock();
                    if state.stop {
                        return;
                    }
                    drop(shared.wait_until(state, pause));
                    pause = (pause * 2).min(crate::limits::REAP_BACKOFF_MAX);
                    continue;
                }
                pause = crate::limits::REAP_BACKOFF_INITIAL;
                if tail
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_read(&buf, read)
                {
                    return;
                }
            }
        })?;
        Self::start(pipes, options, deadline, is_ssh)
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
        interrupt: Option<Interrupt>,
        options: SessionOptions,
    ) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        Self::start(
            Pipes::new(read, write, None, interrupt)?,
            options,
            deadline,
            false,
        )
    }

    fn start(
        mut pipes: Pipes,
        options: SessionOptions,
        deadline: Instant,
        is_ssh: bool,
    ) -> Result<Self> {
        pipes.clock = options.clock;
        run(Client::start(pipes, options, deadline, is_ssh)).map(|client| Self { client })
    }

    shared_methods!(block, Blocking, [Read], [Write]);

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
            .map_err(|error| error.with_local_path(local.as_ref()))
    }

    /// Upload a local file, from the start or from `checkpoint`.
    pub fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl AsRef<[u8]>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let result = (|| {
            let mut file = File::open(local).map_err(Error::Local)?;
            let resume = LocalResume {
                offset: checkpoint.offset,
            };
            let len = file.metadata().map_err(Error::Local)?.len();
            let seek = resume.checked_seek(len).map_err(Error::Local)?;
            file.seek(seek).map_err(Error::Local)?;
            self.upload_with(path, file, options, checkpoint)
        })();
        result.map_err(|error: Error| error.with_local_path(local))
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
