//! The blocking driver.
//!
//! A read from a pipe cannot be given a time limit, and a write can block
//! because the other side is blocked writing to us. So one thread reads, one
//! writes, and the caller only ever waits on a condition variable. When time
//! is up the caller leaves at once; killing the process then frees the
//! threads. Nobody waits for them. A descendant of the process can keep the pipes
//! open. On Unix the threads end all the same. On Windows those on standard input
//! and output can last as long as that descendant.
//!
//! When the system has no thread to give is the likely moment for a session to
//! end. So every thread it can need, up to its last cleanup, is started before
//! there is anything to clean up, and ending it starts none. A thread is given
//! what it works on afterwards: what a failed start would drop must not be
//! something whose drop waits for the session to end.

use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::Path;
use std::pin::pin;
use std::process::{Child, Command};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};
use straumr_base::{Lock, Signal};

use straumr_time::{Clock, Deadline, SystemClock, Timer};

use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, PipeOp, Res, Result};
use crate::limits::{RECEIVE_BUFFER, SEND_BUFFER};
use crate::local::{BlockingFile, open_blocking_upload};
use crate::login::Login;
use crate::process::ProcessFailure;
use crate::session::Session;
use crate::ssh::{SshConfig, ValidatedSshConfig};
use crate::transport::{Blocking, StepError, Transport, TransportEnd, checked_read, checked_write};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

// Names of a `NamedThread`. The sftp-idle bench counts the threads for stderr.
const READ_THREAD: &str = "read";
const WRITE_THREAD: &str = "write";
const PROCESS_THREAD: &str = "stderr";
const INTERRUPT_THREAD: &str = "intr";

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
    /// Offered in the one write whose result is still unknown.
    writing: usize,
    /// No more writes, even from the writer's current batch.
    output_stopped: bool,
    write_failed: bool,
    /// Finish writing, then close the pipe.
    finish: bool,
    writer_gone: bool,
    /// Drop everything.
    stop: bool,
    /// Something changed for the caller since it last looked, or its clock
    /// woke it. Only the caller clears this.
    news: bool,
}

#[derive(Default)]
struct Shared {
    state: Lock<State>,
    changed: Signal,
}

/// How the clock of a session wakes the caller.
impl Wake for Shared {
    fn wake(self: Arc<Self>) {
        self.tell(|_| {});
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.tell(|_| {});
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock()
    }

    fn wait<'a>(&self, guard: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed.wait(guard)
    }

    /// Wait for a change, or for `limit`.
    fn wait_for<'a>(&self, guard: MutexGuard<'a, State>, limit: Duration) -> MutexGuard<'a, State> {
        self.changed.wait_timeout(guard, limit).0
    }

    /// Change something that the caller waits for. What the caller itself does
    /// for the threads is not news.
    fn tell(&self, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        state.news = true;
        drop(state);
        self.changed.notify_all();
    }

    /// Whether the writer has failed. It has counted what it got rid of, and the
    /// rest of what it was handed went nowhere.
    fn is_mute(&self, session: &mut Session) -> bool {
        let state = self.lock();
        if state.write_failed {
            session.retract_sent(state.written);
        }
        state.write_failed
    }

    /// Keep the first failure. An error of the caller's own reader or writer can
    /// do anything when it is dropped, so that happens without the lock.
    ///
    /// All that a failure means is said at once, so nobody sees half of it.
    fn fail(&self, mut failure: Option<PipeFailure>, end: impl FnOnce(&mut State)) {
        self.tell(|state| {
            if state.failure.is_none() {
                state.failure = failure.take();
            }
            end(state);
        });
        drop(failure);
    }

    fn hand_over(&self, state: &mut State, session: &mut Session) {
        let room = SEND_BUFFER.saturating_sub(state.outgoing.len());
        let count = room.min(session.output().len());
        // Nor is anything sent that a server which has ended cannot answer.
        if count != 0 && !state.write_failed && !state.read_ended {
            // Copied, so the session's output keeps its allocation.
            state.outgoing.extend_from_slice(&session.output()[..count]);
            session.consume_output(count);
            self.changed.notify_all();
        }
    }

    /// Repeat a call as long as it is interrupted. `None` once it is `over`,
    /// which is asked before each time: what makes a blocked call return at the
    /// end of the session may do so with an interruption.
    fn attempt<T>(
        &self,
        over: impl Fn(&State) -> bool,
        mut call: impl FnMut() -> io::Result<T>,
    ) -> Option<io::Result<T>> {
        while !over(&self.lock()) {
            match call() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return Some(result),
            }
        }
        None
    }

    fn read_loop(&self, mut from: impl Read) {
        let mut buf = vec![0; crate::limits::IO_BUFFER];
        loop {
            let mut failure = None;
            let count = self
                .attempt(|state| state.stop, || from.read(&mut buf))
                .unwrap_or(Ok(0))
                .and_then(|count| checked_read(count, buf.len()))
                .unwrap_or_else(|error| {
                    failure = Some(PipeFailure::new(PipeOp::ReadOutput, error));
                    0
                });
            let mut state = self.lock();
            while state.received.len() >= RECEIVE_BUFFER && !state.stop {
                state = self.wait(state);
            }
            let end = count == 0 || state.stop;
            drop(state);
            // Nobody else adds to it, so there is still room.
            self.fail(failure, |state| {
                state.received.extend_from_slice(&buf[..count]);
                state.read_ended = end;
            });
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
                if state.stop || state.output_stopped {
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
            if let Err(failure) = self.write_batch(&mut to, &buffer) {
                // Before the writer is dropped, which can take a while.
                self.fail(Some(failure), |state| {
                    state.writing = 0;
                    state.write_failed = true;
                });
                break;
            }
        }
        // This closes the pipe, which tells the server to finish.
        drop(to);
        self.tell(|state| state.writer_gone = true);
    }

    fn write_batch(
        &self,
        to: &mut impl Write,
        mut rest: &[u8],
    ) -> std::result::Result<(), PipeFailure> {
        while !rest.is_empty() {
            let part = &rest[..rest.len().min(crate::limits::IO_BUFFER)];
            // Claim one write under the same lock as stop_output. Nothing
            // beyond this slice can be sent if the session ends meanwhile.
            {
                let mut state = self.lock();
                if state.stop || state.output_stopped {
                    return Ok(());
                }
                state.writing = part.len();
            }
            let result = to.write(part);
            if matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
                self.lock().writing = 0;
                continue;
            }
            let count = result
                .and_then(|n| checked_write(n, part.len()))
                .map_err(|error| PipeFailure::new(PipeOp::WriteInput, error))?;
            rest = &rest[count..];
            self.tell(|state| {
                state.writing = 0;
                state.written += count as u64;
            });
        }
        self.attempt(|state| state.stop || state.output_stopped, || to.flush())
            .unwrap_or(Ok(()))
            .map_err(|error| PipeFailure::new(PipeOp::FlushInput, error))
    }

    /// Collect the child's stderr into `tail` until it ends or the session stops.
    /// A quiet session costs no wake-ups, however long a `ProxyCommand` descendant
    /// keeps stderr open, and one that goes on writing does not hold up the stop.
    #[cfg(unix)]
    fn collect(&self, mut stderr: Stderr, tail: &Lock<ProcessFailure>) {
        let mut buf = [0; crate::limits::STDERR_BUFFER];
        while let Some(read) = self.attempt(|state| state.stop, || stderr.read(&mut buf)) {
            if crate::process::record(tail, &buf, read) {
                return;
            }
        }
    }

    /// Collect the child's stderr into `tail` until it ends or the session stops.
    ///
    /// An anonymous pipe has no overlapped reads to wait on beside a stop event,
    /// and a blocking read cannot be cancelled without a race, so this peeks and
    /// waits a while between tries.
    #[cfg(windows)]
    fn collect(&self, mut stderr: Stderr, tail: &Lock<ProcessFailure>) {
        let mut buf = [0; crate::limits::STDERR_BUFFER];
        let mut backoff = crate::process::Backoff::default();
        while let Some(read) = self.attempt(|state| state.stop, || stderr.read(&mut buf)) {
            if read
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
            {
                let state = self.lock();
                if state.stop {
                    return;
                }
                drop(self.wait_for(state, backoff.next()));
                continue;
            }
            backoff = crate::process::Backoff::default();
            if crate::process::record(tail, &buf, read) {
                return;
            }
        }
    }
}

/// A pipe to the child whose calls end with the session.
///
/// Killing the child closes its ends, but not those of a descendant, such as the
/// `ssh` that a shell script runs. A blocked call would last as long as that one
/// does. So the pipe is non-blocking, and waiting is done in poll(2) on the pipe
/// and on `wake`, whose only writer `Pipes::stop` drops.
#[cfg(unix)]
struct ChildPipe<T> {
    pipe: T,
    wake: Arc<io::PipeReader>,
}

#[cfg(unix)]
impl<T: std::os::fd::AsFd> ChildPipe<T> {
    fn new(pipe: T, wake: &Arc<io::PipeReader>) -> io::Result<Self> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        let flags = fcntl_getfl(&pipe)?;
        fcntl_setfl(&pipe, flags | OFlags::NONBLOCK)?;
        Ok(Self {
            pipe,
            wake: Arc::clone(wake),
        })
    }

    /// Repeat a call that would block, each time the pipe is ready for `wanted`.
    /// `None` if the session stopped meanwhile.
    fn call<R>(
        &mut self,
        wanted: rustix::event::PollFlags,
        mut call: impl FnMut(&mut T) -> io::Result<R>,
    ) -> io::Result<Option<R>> {
        use rustix::event::{PollFd, PollFlags, poll};
        let mut broken = false;
        loop {
            match call(&mut self.pipe) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result.map(Some),
            }
            // It would wake poll again at once: end instead of spinning.
            if broken {
                return Err(io::Error::other("the pipe failed without saying why"));
            }
            let mut fds = [
                PollFd::new(&self.pipe, wanted),
                PollFd::new(&*self.wake, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            if !fds[1].revents().is_empty() {
                return Ok(None);
            }
            // An empty pipe whose other end closed may report only that. The
            // call says which it is.
            broken = fds[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL);
        }
    }
}

#[cfg(unix)]
impl<T: Read + std::os::fd::AsFd> Read for ChildPipe<T> {
    /// Nothing, as at the end of the pipe, once the session has stopped.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.call(rustix::event::PollFlags::IN, |pipe| pipe.read(buf))?;
        Ok(count.unwrap_or(0))
    }
}

#[cfg(unix)]
impl<T: Write + std::os::fd::AsFd> Write for ChildPipe<T> {
    /// Interrupted once the session has stopped. The writer looks at that before
    /// it tries again.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = self.call(rustix::event::PollFlags::OUT, |pipe| pipe.write(buf))?;
        count.ok_or_else(|| io::ErrorKind::Interrupted.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pipe.flush()
    }
}

type Interrupt = Box<dyn FnOnce() + Send>;

#[cfg(unix)]
type Stderr = ChildPipe<std::process::ChildStderr>;
#[cfg(windows)]
type Stderr = crate::windows_pipe::ProcessStderr;

/// What the thread that looks after a process is given. Both can be left out, and
/// then it ends when nothing can come any more.
enum Chore {
    /// Comes first.
    Collect(Stderr),
    /// Wait for a process that had not ended yet when the session did.
    Reap(Child),
}

struct Process {
    child: Child,
    stderr: Arc<Lock<ProcessFailure>>,
    keeper: SyncSender<Chore>,
}

impl Process {
    /// Look at the process and at what is known of it.
    fn observe(&mut self) -> MutexGuard<'_, ProcessFailure> {
        crate::process::observe(&self.stderr, || self.child.try_wait())
    }
}

struct Pipes {
    /// On the clock of the session. It wakes `shared`.
    timer: Timer,
    shared: Arc<Shared>,
    process: Option<Process>,
    /// Tells the thread that has the caller's interrupt to call it.
    interrupt: Option<SyncSender<()>>,
    /// What `State::written` was when `step` last returned.
    written: u64,
    /// The only writer of the pipe behind [`ChildPipe::wake`]. Dropping it in
    /// `stop` ends every wait there.
    #[cfg(unix)]
    wake: Option<io::PipeWriter>,
}

impl Pipes {
    /// Without threads or a process yet. Dropping it stops what was started.
    fn new(clock: Arc<dyn Clock>) -> Self {
        let shared = Arc::new(Shared::default());
        Self {
            timer: Timer::new(clock, Waker::from(Arc::clone(&shared))),
            shared,
            process: None,
            interrupt: None,
            written: 0,
            #[cfg(unix)]
            wake: None,
        }
    }

    /// Start the threads that read and write, and return where they expect the
    /// reader and the writer.
    fn start_io<R: Read + Send + 'static, W: Write + Send + 'static>(
        &self,
    ) -> Result<(SyncSender<R>, SyncSender<W>)> {
        let (reader, writer) = (Arc::clone(&self.shared), Arc::clone(&self.shared));
        Ok((
            worker(READ_THREAD, move |read: R| reader.read_loop(read))?,
            worker(WRITE_THREAD, move |write: W| writer.write_loop(write))?,
        ))
    }

    /// Start the thread that looks after a process, before there is one.
    fn start_keeper(&self, tail: &Arc<Lock<ProcessFailure>>) -> Result<SyncSender<Chore>> {
        let mut collector = Some((Arc::clone(&self.shared), Arc::clone(tail)));
        // Room for all it is ever given, so nobody waits to give it.
        let (keeper, chores) = mpsc::sync_channel(2);
        spawn(PROCESS_THREAD, move || {
            for chore in chores {
                // Whatever comes first, no process that cannot be killed keeps
                // the session's buffers.
                let collector = collector.take();
                match chore {
                    Chore::Collect(stderr) => {
                        if let Some((shared, tail)) = collector {
                            shared.collect(stderr, &tail);
                        }
                    }
                    Chore::Reap(mut child) => {
                        drop(collector);
                        if let Err(error) = child.wait() {
                            crate::process::report_reap_failure(error);
                        }
                        return;
                    }
                }
            }
        })?;
        Ok(keeper)
    }

    /// Whether nothing more can come that anybody waits for.
    fn is_over(&self, session: &mut Session) -> bool {
        let state = self.shared.lock();
        let ended = state.read_ended && state.received.is_empty();
        drop(state);
        ended || self.shared.is_mute(session) && !session.awaits_reply()
    }

    /// Wait until a thread or the clock has something new, or `cap` of real
    /// time is over. Whether `deadline` has passed is for the caller to ask.
    ///
    /// The caller clears `news` and looks at the state under one lock, so
    /// whatever changes after that look ends this wait.
    fn wait(&mut self, deadline: Deadline, cap: Option<Duration>) {
        // real-time: a pause between two looks at a process, which knows no other.
        let cap = cap.map(|cap| Instant::now() + cap);
        // Not under the lock: it can wake us before it returns, and the
        // clock can hold a lock of its own while it wakes.
        let end = self.timer.wait(deadline);
        let mut state = self.shared.lock();
        while !state.news
            && let Some(left) = end.left(cap).filter(|left| !left.is_zero())
        {
            state = self.shared.wait_for(state, left);
        }
    }

    fn step(
        &mut self,
        session: &mut Session,
        deadline: Deadline,
    ) -> std::result::Result<(), StepError> {
        loop {
            if deadline.passed(self.now()) {
                return Err(StepError::Deadline);
            }
            let mut state = self.shared.lock();
            state.news = false;
            self.shared.hand_over(&mut state, session);
            // Progress made since the last call counts, wherever the caller
            // was when it happened.
            let wrote = std::mem::replace(&mut self.written, state.written) != state.written;
            if !state.received.is_empty() {
                let bytes = std::mem::take(&mut state.received);
                drop(state);
                self.shared.changed.notify_all();
                return session.receive_input(&bytes).map_err(Into::into);
            }
            // With a failed write, replies to earlier requests may still come,
            // and the end of the other pipe follows.
            drop(state);
            if self.is_over(session) {
                return Err(StepError::End(TransportEnd::Ended));
            }
            if wrote {
                return Ok(());
            }
            self.wait(deadline, None);
        }
    }

    fn close(
        &mut self,
        session: &mut Session,
        deadline: Deadline,
    ) -> std::result::Result<bool, TransportEnd> {
        loop {
            let late = deadline.passed(self.now());
            let mut state = self.shared.lock();
            state.news = false;
            if state.write_failed {
                return Err(TransportEnd::Ended);
            }
            if late {
                return Ok(false);
            }
            self.shared.hand_over(&mut state, session);
            state.finish |= session.output().is_empty();
            let gone = state.writer_gone;
            drop(state);
            self.shared.changed.notify_all();
            if gone {
                break;
            }
            self.wait(deadline, None);
        }
        Ok(self.wait_for_process(deadline, |process| process.observe().has_ended()))
    }

    /// Ask until `done` or `deadline`, once at least. Whether it is done. The standard library
    /// cannot wait for a process with a time limit, so this asks again after a
    /// pause, in real time like the process. Only the deadline is on the
    /// session's clock.
    fn wait_for_process(
        &mut self,
        deadline: Deadline,
        mut done: impl FnMut(&mut Process) -> bool,
    ) -> bool {
        let mut backoff = crate::process::Backoff::default();
        loop {
            self.shared.lock().news = false;
            if self.process.as_mut().is_none_or(&mut done) {
                return true;
            }
            if deadline.passed(self.now()) {
                return false;
            }
            self.wait(deadline, Some(backoff.next()));
        }
    }

    fn stop(&mut self) -> Option<PipeFailure> {
        self.disarm();
        self.shared.lock().stop = true;
        // Behind the flag, which is what those it wakes look at.
        #[cfg(unix)]
        drop(self.wake.take());
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block, so nobody waits for it.
            give(&interrupt, ());
        }
        let Process {
            child,
            stderr,
            keeper,
        } = self.process.take()?;
        if crate::process::retire(&stderr) {
            return None;
        }
        crate::process::stop(child, look, Child::kill, |child| {
            give(&keeper, Chore::Reap(child));
        })
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        let _failure = self.stop();
    }
}

impl Transport for Pipes {
    fn now(&self) -> Instant {
        self.timer.now()
    }

    fn disarm(&mut self) {
        self.timer.disarm();
    }

    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>> {
        Poll::Ready(self.step(session, deadline))
    }

    fn pump(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
    ) -> std::result::Result<(), TransportEnd> {
        let mut state = self.shared.lock();
        self.shared.hand_over(&mut state, session);
        let bytes = std::mem::take(&mut state.received);

        drop(state);
        self.shared.changed.notify_all();
        session.receive_input(&bytes)?;
        if self.is_over(session) {
            return Err(TransportEnd::Ended);
        }
        Ok(())
    }

    fn poll_deadline(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        if deadline.passed(self.now()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn stop_output(&mut self, session: &mut Session) {
        let mut state = self.shared.lock();
        state.output_stopped = true;
        session.retract_sent(state.written + state.writing as u64);
        drop(state);
        self.shared.changed.notify_all();
    }

    fn is_broken(&self) -> bool {
        let state = self.shared.lock();
        state.write_failed || state.read_ended
    }

    fn take_end(&mut self, session: &mut Session) -> Option<TransportEnd> {
        let mute = self.shared.is_mute(session);
        let mut state = self.shared.lock();
        if state.read_ended && state.received.is_empty() {
            return Some(TransportEnd::Ended);
        }
        if session.awaits_reply() || !state.read_ended && !mute {
            return None;
        }
        // The reader runs ahead: it can have seen the end behind bytes that nobody has
        // asked for.
        let bytes = std::mem::take(&mut state.received);
        drop(state);
        let result = session.receive_input(&bytes);
        Some(result.map_or_else(Into::into, |()| TransportEnd::Ended))
    }

    fn bytes_written(&self) -> u64 {
        self.shared.lock().written
    }

    fn known_failure(&mut self) -> Failure {
        let mut failure = match &mut self.process {
            Some(process) => process.observe().last_words(),
            None => Failure::default(),
        };
        // Before stopping, which can make the threads fail as well.
        let own = self.shared.lock().failure.clone();
        if own.is_some() {
            failure.io = own;
        }
        failure.cleanup = self.stop();
        failure
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        let _complete = self.wait_for_process(deadline, |process| process.observe().is_complete());
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<bool, TransportEnd>> {
        Poll::Ready(self.close(session, deadline))
    }

    fn abort(&mut self) {
        let _failure = self.stop();
    }
}

/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> (Arc<dyn Clock>, Deadline) {
    let clock = options.clock.clone();
    let clock = clock.unwrap_or_else(|| Arc::new(SystemClock));
    let deadline = Deadline::after(clock.now(), options.connect_timeout.get());
    (clock, deadline)
}

/// Start a thread that waits for what it works on. It ends without calling `body`
/// if that never comes. A `body` that could not be started is dropped here.
fn worker<T: Send + 'static>(
    name: &'static str,
    body: impl FnOnce(T) + Send + 'static,
) -> Result<SyncSender<T>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    spawn(name, move || {
        if let Ok(given) = receiver.recv() {
            body(given);
        }
    })?;
    Ok(sender)
}

/// Hand something to a thread that waits for it. There is room, and the thread is
/// there until it has got all it is to have, or its sender is gone.
fn give<T>(worker: &SyncSender<T>, given: T) {
    drop(worker.send(given));
}

/// Whether the process has ended, as `stop` asks.
fn look(child: &mut Child) -> io::Result<Option<std::process::ExitStatus>> {
    #[cfg(test)]
    if faults::is_slow() {
        return Ok(None);
    }
    child.try_wait()
}

fn spawn(name: &'static str, body: impl FnOnce() + Send + 'static) -> Result<()> {
    #[cfg(test)]
    let refused = faults::refuses(name);
    #[cfg(not(test))]
    let refused = false;
    let started = if refused {
        // As the system's refusal does.
        drop(body);
        Err(io::ErrorKind::WouldBlock.into())
    } else {
        straumr_diagnostics::NamedThread::new(name).spawn(body)
    };
    started.map(drop).map_err(|error| Error::WorkerSpawn {
        name,
        source: error.into(),
    })
}

/// Poll once. The blocking driver does its waiting inside the poll.
// Only the shared client futures may reach this dispatcher. Every blocking
// transport and local adapter poll completes synchronously, so no wakeup or
// executor is required to run one operation.
fn run<F: Future>(operation: F) -> std::result::Result<F::Output, Error> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err(Error::Internal(crate::InternalFault::BlockingPending)),
    }
}

macro_rules! block {
    ($client:expr, $method:ident($($argument:expr),*)) => {{
        $client.begin();
        let result: Res<_> = run($client.$method($($argument),*))
            .map_err(Into::into)
            .and_then(|result| result);
        $client.deliver(result)
    }};
}

/// A blocking SFTP session.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client<Pipes>,
}

impl Sftp {
    /// Snapshot the bounded tail of process stderr collected so far. It may
    /// contain server-controlled text. An external stderr file yields empty text.
    pub fn messages(&self) -> crate::ForeignText {
        let Some(process) = &self.client.transport.process else {
            return crate::ForeignText::default();
        };
        let state = process.stderr.lock();
        state.failure().message
    }

    /// Connect with `ssh` and the default options.
    pub fn connect(config: &SshConfig) -> Result<Self> {
        Self::connect_with(config, SessionOptions::default())
    }

    /// Connect with `ssh`.
    pub fn connect_with(config: &SshConfig, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options);
        let launch = config.command(options.connect_timeout)?.launch();
        Self::from_process(
            launch.command,
            None,
            options,
            clock,
            deadline,
            launch.login,
            launch.default_program,
        )
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub fn connect_validated(config: &ValidatedSshConfig, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options);
        let launch = config.command(options.connect_timeout).launch();
        Self::from_process(
            launch.command,
            None,
            options,
            clock,
            deadline,
            launch.login,
            launch.default_program,
        )
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    ///
    /// When the session ends, the process is killed, but not what it has started.
    /// On Windows one of those that holds its standard input or output can also
    /// keep a thread of this session for as long as it runs.
    pub fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options);
        Self::from_process(command, None, options, clock, deadline, None, false)
    }

    /// As [`Sftp::from_command`], with the standard error of the process going to
    /// `stderr`, such as a log of your own, and not to this session.
    ///
    /// The process writes to the file itself. Nothing of that is held back, cut
    /// off or kept here, so [`Failure::message`] is empty, and nobody reports a
    /// write that fails. What the process has started can go on writing after the
    /// session has ended. To read the file afterwards, open it again, or keep a
    /// handle of your own, which shares its position with that of the process.
    ///
    /// If `stderr` is really a pipe, somebody has to read from it: a process that
    /// blocks on it answers no more.
    pub fn from_command_with_stderr(
        command: Command,
        stderr: File,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options);
        Self::from_process(command, Some(stderr), options, clock, deadline, None, false)
    }

    fn from_process(
        mut command: Command,
        stderr: Option<File>,
        options: SessionOptions,
        clock: Arc<dyn Clock>,
        deadline: Deadline,
        login: Option<Login>,
        default_program: bool,
    ) -> Result<Self> {
        let collects = stderr.is_none();
        let tail = Arc::new(Lock::new(ProcessFailure::new(collects, login)));
        let mut pipes = Pipes::new(clock);
        let keeper = pipes.start_keeper(&tail)?;
        let (reader, writer) = pipes.start_io()?;
        crate::process::prepare_process(&mut command, stderr);
        let child = command
            .spawn()
            .map_err(|source| crate::process::spawn_error(source, default_program))?;
        tail.lock().started(Some(child.id()));
        // From here `pipes` owns the child: an error below stops it.
        let child = &mut pipes
            .process
            .insert(Process {
                child,
                stderr: Arc::clone(&tail),
                keeper,
            })
            .child;
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        if !collects {
            // It holds the caller's file too. The rest of it stays: dropping what
            // the caller has put in there can take until the session has begun.
            command.stderr(std::process::Stdio::null());
        }
        let (Some(stdin), Some(stdout)) = (stdin, stdout) else {
            return Err(crate::process::pipes_error(io::Error::other(
                "the pipes are missing",
            )));
        };
        if collects != stderr.is_some() {
            return Err(crate::process::pipes_error(io::Error::other(
                "the stderr pipe is missing",
            )));
        }
        #[cfg(unix)]
        let (stdin, stdout, stderr) = {
            // Made after the spawn and close-on-exec, so no child holds it.
            let (wake, writer) = io::pipe().map_err(crate::process::pipes_error)?;
            pipes.wake = Some(writer);
            let wake = Arc::new(wake);
            (
                ChildPipe::new(stdin, &wake).map_err(crate::process::pipes_error)?,
                ChildPipe::new(stdout, &wake).map_err(crate::process::pipes_error)?,
                stderr
                    .map(|stderr| ChildPipe::new(stderr, &wake))
                    .transpose()
                    .map_err(crate::process::pipes_error)?,
            )
        };
        #[cfg(windows)]
        let stderr = stderr.map(|stderr| {
            let stderr = std::os::windows::io::OwnedHandle::from(stderr);
            crate::windows_pipe::ProcessStderr(File::from(stderr))
        });
        if let Some(stderr) = stderr
            && let Some(process) = &pipes.process
        {
            give(&process.keeper, Chore::Collect(stderr));
        }
        give(&reader, stdout);
        give(&writer, stdin);
        Self::start(pipes, options, deadline, Some(tail))
    }

    /// Speak SFTP over a reader and a writer that are already connected to a
    /// server, such as two clones of a socket.
    ///
    /// Each gets its own thread, and so does `interrupt`. That is called once, when
    /// the session ends or fails to come about, and nobody waits for it. It has to
    /// make the calls on the reader and the writer return, the one that is blocked
    /// as well as any later one, for example by shutting the socket down. Time
    /// limits hold without it too, but then a thread whose call never returns is
    /// left behind, with what it holds.
    ///
    /// If its thread cannot be started, `interrupt` is not called: that is
    /// [`Error::WorkerSpawn`], and the reader and the writer have not been used.
    /// Whenever a thread cannot be started, those two are dropped before this
    /// returns.
    pub fn from_io(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        interrupt: Option<Interrupt>,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options);
        let mut pipes = Pipes::new(clock);
        if let Some(interrupt) = interrupt {
            pipes.interrupt = Some(worker(INTERRUPT_THREAD, move |()| interrupt())?);
        }
        let (reader, writer) = pipes.start_io().inspect_err(|_| {
            // Before `read` and `write` go: dropping them can wait for the
            // interrupt.
            drop(pipes.stop());
        })?;
        give(&reader, read);
        give(&writer, write);
        Self::start(pipes, options, deadline, None)
    }

    fn start(
        pipes: Pipes,
        options: SessionOptions,
        deadline: Deadline,
        ssh: Option<Arc<Lock<ProcessFailure>>>,
    ) -> Result<Self> {
        run(Client::start(pipes, options, deadline, ssh))?.map(|client| Self { client })
    }

    shared_methods!(block, Blocking, [Read], [Write]);

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    pub fn close_file(&mut self, file: crate::RemoteFile) -> Result<()> {
        let id = self.client.begin_close(file);
        let result: Res<()> = run(self.client.finish_close(id))
            .map_err(Into::into)
            .and_then(|result| result);
        self.client.deliver(result)
    }

    /// Download into a regular local file, from the start or from `checkpoint`.
    ///
    /// A fresh checkpoint creates or empties the file. Otherwise the file is
    /// cut back to the checkpoint and continued; it must be the one written
    /// before. It is not touched until the remote file is open and has passed
    /// the checks. The data is not synced to disk.
    pub fn download_file(
        &mut self,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        local: impl AsRef<Path>,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let sink = BlockingFile::new(local, checkpoint.offset);
        self.download_with(path, sink, options, checkpoint)
            .map_err(|error| error.with_local_path(local))
    }

    /// Upload a regular local file, from the start or from `checkpoint`.
    pub fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let offset = checkpoint.offset();
        let open = |_: &mut Context<'_>| Poll::Ready(open_blocking_upload(local, offset));
        block!(
            self.client,
            upload_file(open, Blocking, path.borrow(), options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
    }
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("usable", &self.is_usable())
            .finish_non_exhaustive()
    }
}

/// What the tests make the system refuse on their own thread.
#[cfg(test)]
mod faults {
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// The thread that cannot be started. Empty for any.
        static REFUSED: Cell<Option<&'static str>> = const { Cell::new(None) };
        static ASKED: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        static SLOW: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn refuse(name: &'static str) {
        REFUSED.set(Some(name));
    }

    /// The threads asked for since this was last called.
    pub(super) fn asked() -> Vec<&'static str> {
        ASKED.take()
    }

    pub(super) fn refuses(name: &'static str) -> bool {
        ASKED.with_borrow_mut(|asked| asked.push(name));
        REFUSED
            .get()
            .is_some_and(|refused| refused.is_empty() || refused == name)
    }

    /// No process is seen to end as the session does.
    #[cfg(unix)]
    pub(super) fn slow() {
        SLOW.set(true);
    }

    pub(super) fn is_slow() -> bool {
        SLOW.get()
    }
}

/// Run `test` on a thread of its own, for what [`faults`] keeps there, and so that
/// it cannot hang the others.
#[cfg(test)]
fn watched(test: impl FnOnce() + Send + 'static) {
    straumr_test_support::watched(straumr_test_support::patience(), test);
}

#[cfg(test)]
mod thread_tests {
    use super::*;

    /// The reader has run ahead to the end, and left bytes that answer nothing.
    #[test]
    fn what_came_before_a_known_end_is_looked_at() {
        const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];
        for (rest, broken, mute) in [
            (VERSION, true, false),
            (VERSION, true, true),
            (&[0], false, false),
            (&[], false, false),
        ] {
            let mut session = Session::new();
            session.take_output();
            assert!(session.receive_input(VERSION).is_ok());
            let mut pipes = Pipes::new(Arc::new(SystemClock));
            pipes.shared.lock().received = rest.to_vec();
            assert!(pipes.take_end(&mut session).is_none());
            pipes.shared.lock().read_ended = true;
            pipes.shared.lock().write_failed = mute;
            let end = pipes.take_end(&mut session);
            assert!(match end {
                Some(TransportEnd::Session(_)) => broken,
                Some(TransportEnd::Ended) => !broken,
                None => false,
            });
        }
    }

    /// Blocks in every call but a first read, and when it is dropped, until the
    /// other end of `free` is gone.
    struct Stuck {
        first: &'static [u8],
        blocked: mpsc::Sender<()>,
        free: mpsc::Receiver<()>,
    }

    impl Stuck {
        fn block(&self) {
            // Nobody may be listening any more.
            let _heard = self.blocked.send(());
            assert!(self.free.recv().is_err());
        }
    }

    impl Read for Stuck {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.first.is_empty() {
                self.block();
            }
            self.first.read(buf)
        }
    }

    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.block();
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Stuck {
        fn drop(&mut self) {
            assert!(self.free.recv().is_err());
        }
    }

    struct Ends {
        read: Stuck,
        write: Stuck,
        /// Hears of each call that blocks, until both are gone.
        blocked: mpsc::Receiver<()>,
        interrupt: Interrupt,
        called: mpsc::Receiver<()>,
    }

    /// Only a call of `interrupt` lets go of the two. That it is dropped does not.
    fn ends() -> Ends {
        let (one, first) = mpsc::channel::<()>();
        let (two, second) = mpsc::channel::<()>();
        let (call, called) = mpsc::channel();
        let (blocks, blocked) = mpsc::channel();
        let held = std::mem::ManuallyDrop::new((one, two));
        let interrupt = move || {
            call.send(()).unwrap();
            drop(std::mem::ManuallyDrop::into_inner(held));
        };
        Ends {
            read: Stuck {
                // The server's opening message.
                first: &[0, 0, 0, 5, 2, 0, 0, 0, 3],
                blocked: blocks.clone(),
                free: first,
            },
            write: Stuck {
                first: &[],
                blocked: blocks,
                free: second,
            },
            blocked,
            interrupt: Box::new(interrupt),
            called,
        }
    }

    fn short() -> SessionOptions {
        SessionOptions {
            connect_timeout: crate::SessionTimeout::new(Duration::from_millis(50)).unwrap(),
            ..SessionOptions::default()
        }
    }

    #[test]
    fn the_interrupt_is_called_however_few_threads_there_are_left() {
        for refused in [READ_THREAD, WRITE_THREAD] {
            watched(move || {
                faults::refuse(refused);
                let ends = ends();
                let result = Sftp::from_io(ends.read, ends.write, Some(ends.interrupt), short());
                assert!(
                    matches!(&result, Err(Error::WorkerSpawn { name, .. }) if *name == refused),
                    "{result:?}"
                );
                ends.called.recv().unwrap();
                assert!(ends.called.recv().is_err(), "called once");
                assert!(ends.blocked.recv().is_err(), "never used");
                assert_eq!(faults::asked()[0], INTERRUPT_THREAD);
            });
        }
        // Both threads are blocked when the session ends.
        watched(|| {
            let ends = ends();
            let options = SessionOptions::default();
            let sftp = Sftp::from_io(ends.read, ends.write, Some(ends.interrupt), options).unwrap();
            assert_eq!(
                faults::asked(),
                [INTERRUPT_THREAD, READ_THREAD, WRITE_THREAD]
            );
            ends.blocked.recv().unwrap();
            ends.blocked.recv().unwrap();
            faults::refuse("");
            drop(sftp);
            ends.called.recv().unwrap();
            assert!(ends.blocked.recv().is_err(), "both are gone");
            assert_eq!(faults::asked(), [""; 0], "the end starts none");
        });
    }

    #[test]
    fn nothing_is_used_if_the_interrupt_has_no_thread() {
        watched(|| {
            faults::refuse(INTERRUPT_THREAD);
            let (sender, called) = mpsc::channel::<()>();
            let interrupt = Box::new(move || sender.send(()).unwrap());
            let result = Sftp::from_io(io::empty(), io::sink(), Some(interrupt), short());
            assert!(
                matches!(&result, Err(Error::WorkerSpawn { name, .. }) if *name == INTERRUPT_THREAD),
                "{result:?}"
            );
            assert!(called.recv().is_err(), "dropped and not called");
            assert_eq!(faults::asked(), [INTERRUPT_THREAD]);
        });
    }

    /// The interrupt can hang for ever, and only its own thread does.
    #[test]
    fn nobody_waits_for_the_interrupt() {
        watched(|| {
            let (_open, never) = mpsc::channel::<()>();
            let (call, called) = mpsc::channel();
            let interrupt = Box::new(move || {
                call.send(()).unwrap();
                assert!(never.recv().is_err());
            });
            let (read, _far) = io::pipe().unwrap();
            let result = Sftp::from_io(read, io::sink(), Some(interrupt), short());
            assert!(matches!(result, Err(Error::TimedOut { .. })), "{result:?}");
            called.recv().unwrap();
        });
    }

    /// An interruption is no reason to call again once the session is over.
    #[test]
    fn an_interrupted_call_is_not_repeated_after_the_end() {
        let shared = Shared::default();
        let mut calls = 0;
        let read = shared.attempt(
            |state| state.stop,
            || {
                calls += 1;
                if calls == 3 {
                    shared.lock().stop = true;
                }
                Err::<(), _>(io::ErrorKind::Interrupted.into())
            },
        );
        assert!(read.is_none());
        assert_eq!(calls, 3);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::thread;

    /// Without the thread for it the process is not even started, and with it
    /// one that ends late is reaped, whatever the system refuses by then.
    #[test]
    fn a_process_is_reaped_without_another_thread() {
        watched(reaped_without_another_thread);
    }

    fn reaped_without_another_thread() {
        let scratch = straumr_test_support::Scratch::new("sftp-reap");
        for name in [PROCESS_THREAD, READ_THREAD, WRITE_THREAD] {
            faults::refuse(name);
            // This program is missing, which nobody finds out.
            let result =
                Sftp::from_command(Command::new("/nonexistent"), SessionOptions::default());
            assert!(
                matches!(&result, Err(Error::WorkerSpawn { name: refused, .. }) if *refused == name),
                "{result:?}"
            );
        }
        faults::refuse("none");

        faults::slow();
        // Collected, left to a file, and stopped before the pipe was handed over.
        for (piped, given) in [(true, true), (false, false), (true, false)] {
            let tail = Arc::new(Lock::new(ProcessFailure::new(piped, None)));
            let mut pipes = Pipes::new(Arc::new(SystemClock));
            let keeper = pipes.start_keeper(&tail).unwrap();
            let file = (!piped).then(|| File::create(scratch.path().join("log")).unwrap());
            let mut command = straumr_test_support::require_peer("sleep");
            command.arg("30");
            crate::process::prepare_process(&mut command, file);
            let child = command.spawn().unwrap();
            let pid = rustix::process::Pid::from_child(&child);
            let (wake, writer) = io::pipe().unwrap();
            pipes.wake = Some(writer);
            // Open until the process is reaped, as a descendant can hold it.
            let (stderr, _held) = io::pipe().unwrap();
            if given {
                let stderr = std::os::fd::OwnedFd::from(stderr).into();
                let stderr = ChildPipe::new(stderr, &Arc::new(wake)).unwrap();
                give(&keeper, Chore::Collect(stderr));
            }
            pipes.process = Some(Process {
                child,
                stderr: tail,
                keeper,
            });
            faults::asked();
            assert!(pipes.stop().is_none());
            assert_eq!(faults::asked(), [""; 0]);
            // A process that has ended can still be asked for until it is reaped.
            straumr_test_support::eventually("the process to be reaped", || {
                rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH)
            });
        }
    }

    /// The far ends stay open, as a descendant of the process can keep them.
    #[test]
    fn a_stop_ends_every_wait_on_a_pipe_that_stays_open() {
        let (near_reader, mut far_writer) = io::pipe().unwrap();
        let (far_reader, near_writer) = io::pipe().unwrap();
        let (wake, stop) = io::pipe().unwrap();
        let wake = Arc::new(wake);
        let mut reader = ChildPipe::new(near_reader, &wake).unwrap();
        let mut writer = ChildPipe::new(near_writer, &wake).unwrap();
        far_writer.write_all(b"x").unwrap();
        assert_eq!(reader.read(&mut [0; 4]).unwrap(), 1);
        let reading = thread::spawn(move || reader.read(&mut [0; 4]));
        let writing = thread::spawn(move || {
            loop {
                match writer.write(&[0; 4096]) {
                    Ok(count) => assert_ne!(count, 0),
                    Err(error) => return error.kind(),
                }
            }
        });
        drop(stop);
        assert_eq!(reading.join().unwrap().unwrap(), 0);
        assert_eq!(writing.join().unwrap(), io::ErrorKind::Interrupted);
        drop((far_reader, far_writer));
    }
}
