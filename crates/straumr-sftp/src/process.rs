//! Shared process failure and stderr collection.

use std::io;
use std::process::ExitStatus;
use std::time::Duration;
use straumr_base::Lock;

use crate::ForeignText;
use crate::error::{Failure, PipeFailure, PipeOp};
use crate::limits::{REAP_BACKOFF_INITIAL, REAP_BACKOFF_MAX, STDERR_TAIL};
use crate::login::{Login, Verdict};

/// Process outcome and bounded stderr collected independently by the driver.
/// No Debug, which would show the output.
#[derive(Default)]
pub(crate) struct ProcessFailure {
    exit: Option<ExitStatus>,
    wait_error: Option<PipeFailure>,
    tail: Tail,
    /// Reads what an `ssh` that was started here says, on its way to `tail`.
    login: Option<Login>,
    read_error: Option<PipeFailure>,
    /// Whether the stream has ended.
    ended: bool,
    /// Whether somebody has the last words. What is read after them changes nothing,
    /// so that the verdict is about the text that goes with it.
    closed: bool,
    /// Whether the process is being cleaned up, and nobody looks at it here any more.
    retired: bool,
    /// Whom to wake when the stream or the process ends.
    #[cfg(feature = "tokio")]
    pub(crate) waker: Option<std::task::Waker>,
}

/// The last of what was written.
#[derive(Clone, Default)]
struct Tail {
    bytes: Vec<u8>,
    /// Whether `bytes` begins inside a line.
    cut: bool,
}

impl Tail {
    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > STDERR_TAIL {
            let surplus = self.bytes.len() - STDERR_TAIL;
            self.cut = self.bytes[surplus - 1] != b'\n';
            self.bytes.drain(..surplus);
        }
    }

    fn text(&self) -> ForeignText {
        // The CR of every CRLF goes, and no other.
        let mut text = Vec::with_capacity(self.bytes.len());
        for (at, &byte) in self.bytes.iter().enumerate() {
            if byte != b'\r' || self.bytes.get(at + 1) != Some(&b'\n') {
                text.push(byte);
            }
        }
        let mut text = text.as_slice();
        if self.cut {
            // The first line has lost its start and could now read as another.
            let end = text.iter().position(|&b| b == b'\n');
            text = end.map_or(&[], |end| &text[end + 1..]);
        }
        ForeignText::new(text.trim_ascii())
    }
}

/// Record a read of standard error, and return whether it was the last.
///
/// The observer and the waker are somebody else's code, which can ask here again.
/// They are called without the lock.
pub(crate) fn record(state: &Lock<ProcessFailure>, buf: &[u8], result: io::Result<usize>) -> bool {
    let result = result.map_err(|error| PipeFailure::new(PipeOp::ReadStderr, error));
    let mut state = state.lock();
    let ended = state.record_read(buf, result);
    let new_host_key = state.login.as_mut().is_some_and(Login::take_new_host_key);
    #[cfg(feature = "tokio")]
    let waker = if ended { state.waker.take() } else { None };
    drop(state);
    if new_host_key {
        straumr_diagnostics::report!(straumr_diagnostics::Event::SftpHostKeyAccepted);
    }
    #[cfg(feature = "tokio")]
    if let Some(waker) = waker {
        waker.wake();
    }
    ended
}

/// Wake whoever waits for the end of the process.
#[cfg(feature = "tokio")]
pub(crate) fn wake(state: &Lock<ProcessFailure>) {
    let mut state = state.lock();
    let waker = state.waker.take();
    // As in `record`.
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Look at the process and at what is known of it.
///
/// Once its end is known, or that nobody can learn of it, `look` is not called again:
/// asking in a loop would fail and be told each time. It is called under the lock, so
/// that of two who ask at the same time only one does, and none after [`retire`].
/// The observer is not, as in [`record`].
pub(crate) fn observe(
    state: &Lock<ProcessFailure>,
    look: impl FnOnce() -> io::Result<Option<ExitStatus>>,
) -> std::sync::MutexGuard<'_, ProcessFailure> {
    let mut known = state.lock();
    if known.has_ended() || known.retired {
        return known;
    }
    match look() {
        Ok(exit) => {
            known.exit = exit;
            known
        }
        Err(error) => {
            let failure = PipeFailure::untold(PipeOp::Wait, error);
            known.wait_error = Some(failure.clone());
            drop(known);
            failure.report();
            state.lock()
        }
    }
}

/// From now on the process belongs to whoever cleans it up. Whether there is nothing to
/// do for that, since a look has found that it is [gone](is_gone), which whoever looked tells.
pub(crate) fn retire(state: &Lock<ProcessFailure>) -> bool {
    let mut state = state.lock();
    state.retired = true;
    state
        .wait_error
        .as_ref()
        .is_some_and(|failure| is_gone(&failure.source))
}

/// Whether a failed wait says that there is no such child any more: somebody else has
/// reaped it, or the application ignores `SIGCHLD`. Its number can belong to another
/// process by now, which must not be killed.
fn is_gone(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error())
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

impl ProcessFailure {
    /// Without a pipe there is no end of it to wait for.
    pub(crate) fn new(collects_stderr: bool, login: Option<Login>) -> Self {
        Self {
            ended: !collects_stderr,
            login,
            ..Self::default()
        }
    }

    /// The process runs. Said before anything of it is recorded.
    pub(crate) fn started(&mut self, pid: Option<u32>) {
        if let Some(login) = &mut self.login {
            login.started(pid);
        }
    }

    /// What `ssh` has said of the login so far.
    pub(crate) fn verdict(&self) -> Option<Verdict> {
        self.login.as_ref().and_then(Login::verdict)
    }

    fn record_read(&mut self, buf: &[u8], result: Result<usize, PipeFailure>) -> bool {
        let count = result.unwrap_or_else(|error| {
            self.read_error = Some(error);
            0
        });
        self.push(&buf[..count]);
        self.ended = count == 0;
        self.ended
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.closed {
            return;
        }
        match &mut self.login {
            Some(login) => self.tail.push(&login.read(bytes)),
            None => self.tail.push(bytes),
        }
    }

    /// Whether nothing more is to be learned from the process itself.
    pub(crate) fn has_ended(&self) -> bool {
        self.exit.is_some() || self.wait_error.is_some()
    }

    /// Whether [`observe`] does not look any more.
    #[cfg(feature = "tokio")]
    pub(crate) fn is_settled(&self) -> bool {
        self.has_ended() || self.retired
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.has_ended() && self.ended
    }

    /// What is known now, and nothing that comes later counts.
    pub(crate) fn last_words(&mut self) -> Failure {
        self.closed = true;
        self.failure()
    }

    pub(crate) fn failure(&self) -> Failure {
        let message = match self.login.as_ref().map(Login::pending) {
            None | Some([]) => self.tail.text(),
            Some(pending) => {
                let mut tail = self.tail.clone();
                tail.push(pending);
                tail.text()
            }
        };
        Failure {
            exit_code: self.exit.and_then(|exit| exit.code()),
            #[cfg(unix)]
            signal: self
                .exit
                .and_then(|exit| std::os::unix::process::ExitStatusExt::signal(&exit)),
            #[cfg(not(unix))]
            signal: None,
            message,
            login_marks: self.login.as_ref().map(|login| login.marks),
            rejected_option: self.login.as_ref().and_then(|login| login.hint),
            io: self
                .read_error
                .as_ref()
                .or(self.wait_error.as_ref())
                .cloned(),
            cleanup: None,
        }
    }
}

pub(crate) struct Backoff(straumr_time::Backoff);

impl Default for Backoff {
    fn default() -> Self {
        Self(straumr_time::Backoff::new(
            REAP_BACKOFF_INITIAL,
            REAP_BACKOFF_MAX,
        ))
    }
}

impl Backoff {
    pub(crate) fn next(&mut self) -> Duration {
        self.0.pause()
    }
}

/// Kill the process unless it has ended. If it is still there after that, `reap` gets it,
/// to wait for its end. Returns the first cleanup error.
///
/// One that is [gone](is_gone) is neither killed nor handed over.
///
/// The observer is somebody else's code. By the time it is called, and may panic, the
/// child is reaped, gone or handed to `reap`.
pub(crate) fn stop<C>(
    mut child: C,
    mut try_wait: impl FnMut(&mut C) -> io::Result<Option<ExitStatus>>,
    kill: impl FnOnce(&mut C) -> io::Result<()>,
    reap: impl FnOnce(C),
) -> Option<PipeFailure> {
    let before = match try_wait(&mut child) {
        Ok(Some(_)) => return None,
        Ok(None) => None,
        Err(error) if is_gone(&error) => return Some(PipeFailure::new(PipeOp::Reap, error)),
        Err(error) => Some(error),
    };
    let refused = kill(&mut child).err();
    let after = match try_wait(&mut child) {
        Ok(Some(_)) => None,
        Err(error) if is_gone(&error) => Some(error),
        result => {
            reap(child);
            result.err()
        }
    };
    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
    // Report every failure, even though the caller gets only the first.
    let mut failure = None;
    for (op, error) in [
        (PipeOp::Reap, before),
        (PipeOp::Kill, refused),
        (PipeOp::Reap, after),
    ] {
        if let Some(error) = error {
            failure.get_or_insert(PipeFailure::new(op, error));
        }
    }
    failure
}

pub(crate) fn report_reap_failure(error: io::Error) {
    PipeFailure::new(PipeOp::Reap, error);
}

pub(crate) fn pipe_stdio(command: &mut std::process::Command) {
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
}

/// Without a file, standard error is a pipe too.
pub(crate) fn prepare_process(command: &mut std::process::Command, stderr: Option<std::fs::File>) {
    pipe_stdio(command);
    if let Some(stderr) = stderr {
        command.stderr(stderr);
    }
}

pub(crate) fn spawn_error(source: std::io::Error, default_program: bool) -> crate::Error {
    crate::Error::Spawn {
        default_program,
        source: source.into(),
    }
}

pub(crate) fn pipes_error(source: std::io::Error) -> crate::Error {
    crate::Error::Pipes {
        source: source.into(),
    }
}

/// What is told on the thread of a test. There is one observer for all of them.
#[cfg(test)]
pub(crate) mod told {
    use std::cell::{Cell, RefCell};
    use straumr_diagnostics::Event;

    use super::PipeOp;

    thread_local! {
        static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
        static ASIDE: Cell<fn()> = const { Cell::new(|| {}) };
    }

    /// Call `aside` with each failure from now on.
    pub(crate) fn listen(aside: fn()) {
        ASIDE.set(aside);
        // Another test can have been first.
        let _set = straumr_diagnostics::set_observer(|event| {
            if matches!(event, Event::SftpPipeFailed { .. }) {
                ASIDE.get()();
            }
            EVENTS.with_borrow_mut(|events| events.push(event));
        });
    }

    /// All since this was last called.
    pub(crate) fn events() -> Vec<Event> {
        EVENTS.take()
    }

    /// The operations that failed, as [`events`].
    pub(crate) fn ops() -> Vec<PipeOp> {
        let failed = |event| match event {
            Event::SftpPipeFailed { op, .. } => Some(op),
            _ => None,
        };
        events().into_iter().filter_map(failed).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The verdict does not depend on what is kept, and a line without an end is
    /// kept too.
    #[test]
    fn a_verdict_outlives_the_text_it_was_read_from() {
        let mut state = ProcessFailure::new(true, Some(Login::new(true, true, false)));
        state.started(Some(7));
        state.push(b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n");
        assert_eq!(state.failure().message, "no");
        assert_eq!(state.verdict(), Some(Verdict::HostKey));
        state.push(&vec![b'x'; STDERR_TAIL * 2]);
        state.push(b"\nthe end");
        assert_eq!(state.failure().message, "the end");
        assert_eq!(state.verdict(), Some(Verdict::HostKey));
    }

    #[test]
    fn an_option_hint_survives_the_stderr_tail() {
        let mut state = ProcessFailure::new(true, Some(Login::new(false, true, false)));
        state.push(b"command-line: line 0: Bad configuration option: permitremoteopen\n");
        state.push(&vec![b'x'; STDERR_TAIL * 2]);
        state.push(b"\nthe end");
        let failure = state.last_words();
        assert_eq!(failure.message, "the end");
        assert_eq!(failure.login_marks, Some(crate::LoginMarks::NoPid));
        assert_eq!(
            failure.rejected_option,
            Some(crate::RejectedOption::PermitRemoteOpen)
        );
        assert_eq!(state.verdict(), None);
    }

    #[test]
    fn the_verdict_is_that_of_the_last_words() {
        let refusal = b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n";
        let mut state = ProcessFailure::new(true, Some(Login::new(true, true, false)));
        state.started(Some(7));
        assert_eq!(state.last_words().message, "");
        assert!(!state.record_read(refusal, Ok(refusal.len())));
        assert_eq!(state.verdict(), None);
        assert_eq!(state.failure().message, "");
        assert!(state.record_read(&[], Ok(0)));
    }

    /// The tail is not longer for the line that is still held back.
    #[test]
    fn a_line_without_an_end_counts_for_the_limit() {
        let mut state = ProcessFailure::new(true, Some(Login::new(true, true, false)));
        state.push(b"cut\n");
        for _ in 0..STDERR_TAIL / 16 - 1 {
            state.push(b"fifteen letters\n");
        }
        state.push(b"fifteen letters.");
        let message = state.failure().message;
        assert!(message.as_bytes().starts_with(b"fifteen letters\n"));
        assert_eq!(message.as_bytes().len(), STDERR_TAIL);
    }

    #[test]
    fn wait_failure_and_stderr_end_are_both_required_for_completion() {
        let state = Lock::new(ProcessFailure::default());
        let mut state = observe(&state, || Err(io::ErrorKind::PermissionDenied.into()));
        assert!(!state.is_complete());
        assert!(!state.record_read(b"detail", Ok(6)));
        assert!(state.record_read(&[], Ok(0)));
        assert!(state.is_complete());
        let failure = state.failure();
        assert_eq!(failure.message, "detail");
        assert_eq!(
            failure.io.unwrap().source.kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_whole_line_behind_a_cut_one_is_kept() {
        for end in ["", "\n"] {
            let mut state = ProcessFailure::default();
            state.push(b"cut\n");
            state.push(&vec![b'x'; STDERR_TAIL - 1]);
            state.push(end.as_bytes());
            assert_eq!(state.failure().message.as_bytes().len(), STDERR_TAIL - 1);
        }
    }

    #[test]
    fn process_events_run_unlocked_and_after_handing_off_the_child() {
        thread_local! {
            static STATE: Lock<ProcessFailure> = Lock::new(ProcessFailure::default());
            static REAPED: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
            static HANDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        told::listen(|| {
            STATE.with(|state| assert!(state.try_lock().is_some()));
            REAPED.with_borrow_mut(|reaped| reaped.push(HANDED.get()));
        });
        STATE.with(|state| {
            assert!(record(state, &[], Err(io::ErrorKind::InvalidData.into())));
            assert!(observe(state, || Err(io::ErrorKind::PermissionDenied.into())).has_ended());
            // It is known by now, and neither asked for nor told again.
            assert!(observe(state, || unreachable!()).has_ended());
        });
        let failure = stop(
            (),
            |()| Err(io::ErrorKind::InvalidInput.into()),
            |()| Err(io::ErrorKind::PermissionDenied.into()),
            |()| HANDED.set(true),
        );
        assert_eq!(failure.unwrap().operation, PipeOp::Reap);
        assert_eq!(
            told::ops(),
            [
                PipeOp::ReadStderr,
                PipeOp::Wait,
                PipeOp::Reap,
                PipeOp::Kill,
                PipeOp::Reap
            ]
        );
        assert_eq!(REAPED.take(), [false, false, true, true, true]);
    }

    #[test]
    fn nobody_looks_at_a_process_that_is_being_cleaned_up() {
        let state = Lock::new(ProcessFailure::default());
        assert!(!retire(&state));
        assert!(!observe(&state, || unreachable!()).has_ended());
    }

    /// Its number can be that of another process.
    #[cfg(unix)]
    #[test]
    fn a_process_that_somebody_else_has_reaped_is_not_killed() {
        told::listen(|| {});
        let gone = || Err(rustix::io::Errno::CHILD.into());
        let failure = stop((), |()| gone(), |()| unreachable!(), |()| unreachable!());
        assert_eq!(failure.unwrap().operation, PipeOp::Reap);
        assert_eq!(told::ops(), [PipeOp::Reap]);

        // Between the two looks.
        let mut looks = 0;
        let look = |(): &mut ()| {
            looks += 1;
            if looks == 1 { Ok(None) } else { gone() }
        };
        let failure = stop((), look, |()| Ok(()), |()| unreachable!());
        assert_eq!(failure.unwrap().operation, PipeOp::Reap);
        assert_eq!(told::ops(), [PipeOp::Reap]);

        let state = Lock::new(ProcessFailure::default());
        assert!(observe(&state, gone).has_ended());
        assert!(retire(&state));
        assert_eq!(told::ops(), [PipeOp::Wait]);
    }

    #[test]
    fn cleanup_retains_kill_error_and_requests_deferred_reap() {
        let mut reaped = false;
        let failure = stop(
            (),
            |()| Ok(None),
            |()| Err(io::ErrorKind::PermissionDenied.into()),
            |()| reaped = true,
        );
        assert!(reaped);
        assert_eq!(failure.unwrap().operation, PipeOp::Kill);
    }
}
