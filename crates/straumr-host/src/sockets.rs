//! What waiting for a non-blocking socket takes on each system, for whoever keeps the
//! time: [`TimedSocket`](crate::TimedSocket) here, and the blocking drivers of
//! straumr-server, which have a clock of their own and look for a stop between two waits. And
//! when the Unix sockets that are polled look again.
//! It is hidden since it is for the sibling crates alone. They require exactly their own version of
//! this crate, so it can change with every release.
use crate::{Socket, system::SystemSleep};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::AsFd,
    io::Errno,
    net::sockopt::{set_socket_linger, socket_linger},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

/// How long to leave a socket alone that says it is ready and is not, or that cannot be
/// waited for.
pub use crate::waits::PACE;
pub use crate::{SAMPLE, waits::Vain};

/// The longest wait at a time. Shutting a socket down ends no wait for it on
/// Windows, so whoever waits there has to look up now and then.
pub(crate) const STEP: Duration = crate::tuning::WAIT_STEP;

/// As much of `data` as goes into one write. Winsock can take a send whole, of whatever
/// size, although there is little room. What it has taken is beyond every timeout: none
/// sees that the peer takes nothing of it, and it is the system's memory.
#[must_use]
pub fn first(data: &[u8]) -> &[u8] {
    data.chunks(crate::tuning::SEND_SLICE)
        .next()
        .unwrap_or(data)
}

/// The error of a write to a socket, with the kind that it has elsewhere. If the output of the
/// socket was shut down before, Winsock says so with a code of its own, which the standard library
/// takes for [`BrokenPipe`](io::ErrorKind::BrokenPipe) only in newer versions of Rust. In
/// older ones the kind says nothing, and whoever goes by it takes an end that this side
/// made for a failure. That error becomes the payload of one with the right kind.
///
/// It is for writes alone. A read says the same of the other direction, and that is its end.
#[must_use]
pub fn write_failed(error: io::Error) -> io::Error {
    let shut = cfg!(windows) && error.raw_os_error() == Some(Errno::SHUTDOWN.raw_os_error());
    if shut && error.kind() != io::ErrorKind::BrokenPipe {
        io::Error::new(io::ErrorKind::BrokenPipe, error)
    } else {
        error
    }
}

#[cfg(test)]
#[test]
fn a_write_behind_the_end_of_the_output_is_a_broken_pipe() {
    use std::{
        io::Write,
        net::{Shutdown, TcpListener, TcpStream},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _far = listener.accept().unwrap();
    near.shutdown(Shutdown::Write).unwrap();
    let error = write_failed(near.write(b"x").unwrap_err());
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    // One that has the right kind, or is about anything else, stays what it is.
    #[cfg(unix)]
    assert_eq!(error.raw_os_error(), Some(Errno::PIPE.raw_os_error()));
    for code in [Errno::CONNRESET, Errno::CONNABORTED] {
        let error = write_failed(code.into());
        assert_eq!(error.raw_os_error(), Some(code.raw_os_error()));
    }
}

/// A call of a non-blocking socket, for whoever waits and keeps the time around it. One that a
/// signal has cut short says nothing, so it is made again. But not even signals without end may hold
/// the caller up, so a full turn of interruptions returns [`crate::deferred`].
pub fn at_once<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut budget = crate::Budget::default();
    while budget.spend() {
        match attempt() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            done => return done,
        }
    }
    Err(crate::deferred())
}

#[cfg(test)]
#[test]
fn an_attempt_that_is_always_cut_short_ends() {
    let after = |cuts: usize| {
        let mut calls = 0;
        at_once(|| {
            calls += 1;
            if calls > cuts {
                Ok(calls)
            } else {
                Err(io::ErrorKind::Interrupted.into())
            }
        })
    };
    assert_eq!(after(0).unwrap(), 1);
    assert_eq!(
        after(crate::Budget::LIMIT - 1).unwrap(),
        crate::Budget::LIMIT
    );
    assert!(matches!(
        crate::after_read(&after(usize::MAX).unwrap_err()),
        crate::AfterRead::Deferred
    ));
}

/// Input to read. Winsock counts urgent data in `POLLIN`, which no ordinary read takes,
/// so a wait would end at once for as long as it is there.
pub const READABLE: PollFlags = if cfg!(windows) {
    PollFlags::RDNORM
} else {
    PollFlags::IN
};

/// Whether a poll for room alone came back for the end of the peer's input alone.
/// Winsock reports that whatever it is asked for, and at once every time, so nothing
/// waits for room after it. Elsewhere a hangup is that of both sides.
#[must_use]
pub fn no_room_yet(events: PollFlags) -> bool {
    cfg!(windows) && events == PollFlags::HUP
}

/// A timeout as the system takes it, a day at most: old Linux kernels refuse one past 24
/// days.
#[must_use]
pub fn timespec(timeout: Duration) -> Timespec {
    Timespec::try_from(straumr_base::time::wait_step(timeout))
        .expect("the timeout is at most a day")
}

/// The longest wait for room in this socket at a time. After that only another write
/// can tell whether there will ever be any.
#[must_use]
pub fn room_step<S: Socket>(_: &S) -> Duration {
    S::WRITE_STEP
}

/// A resource failure of poll is never a timeout or socket backpressure.
/// Keep the system error as the cause and fail even on the first refusal.
/// Retrying an unlimited wait could otherwise hide the failure indefinitely.
pub(crate) fn poll_failure(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::Error::other(error)
    } else {
        error
    }
}

/// Waits until `socket` may be ready for what `flags` name, `limit` at most.
///
/// False means that nothing was seen, and it can come back early with that: after a step
/// of [`room_step`] if room is among the flags, and where nothing can wait for room, after
/// a pause of [`PACE`]. So whoever calls this tries the socket again in either case, and
/// has the end of its time itself. No clock ends this, so whoever goes by one that may not keep the
/// system's time gives a short `limit`, such as [`SAMPLE`], and asks it again. An error or a hangup of the socket counts as ready: the
/// next attempt says which. The errors are those of `poll`, an interruption included.
pub fn wait<S: Socket>(socket: &S, flags: PollFlags, limit: Duration) -> io::Result<bool> {
    let step = if flags.contains(PollFlags::OUT) {
        S::WRITE_STEP
    } else {
        STEP
    };
    let mut fds = [PollFd::new(socket, flags)];
    #[cfg(test)]
    if let Some(entered) = ON_WAIT.take() {
        entered.send(()).map_err(io::Error::other)?;
    }
    // real-time: the system does the waiting.
    let start = Instant::now();
    // real-time: as above.
    let ready = poll(&mut fds, Some(&timespec(limit.min(step))))
        .map_err(|error| poll_failure(error.into()))?
        != 0;
    if ready && flags == PollFlags::OUT && no_room_yet(fds[0].revents()) {
        // real-time: as above.
        std::thread::sleep(limit.saturating_sub(start.elapsed()).min(PACE));
        return Ok(false);
    }
    Ok(ready)
}

/// When somebody who is polled, and waits for room in a Unix socket, tries the socket again.
///
/// Linux tells no reactor that the write side was shut down, or that the peer reads no more. So
/// while a write waits, whoever holds the socket makes another one by this, with what the
/// caller has by then. It goes by the system's clock, whatever clock the driver above has.
///
/// It stays over a write that goes well, so that a busy socket sets no timer for each.
#[derive(Default)]
pub struct Look(Option<SystemSleep>);

impl Look {
    /// Ready if it is time to try the socket itself. If that finds no room either, ask again:
    /// only `Pending` has set the next look, and wakes the task for it.
    pub fn poll_due(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let sleep = self
            .0
            // real-time: it samples the socket. The driver's time may stand still.
            .get_or_insert_with(|| SystemSleep::until(Instant::now() + SAMPLE));
        ready!(Pin::new(sleep).poll(cx));
        self.0 = None;
        Poll::Ready(())
    }
    #[cfg(all(test, unix, feature = "tokio-socket"))]
    pub(crate) fn is_set(&self) -> bool {
        self.0.is_some()
    }
}

/// Turns lingering off, for a connected TCP socket. One that lingers makes whoever closes
/// it wait, past every timeout, and Winsock does not close a non-blocking one at all then.
/// A linger time of zero, which resets, is no wait and stays.
pub fn no_linger(socket: &impl AsFd) -> io::Result<()> {
    if Stage::ReadLinger
        .check(socket_linger(socket.as_fd()).map_err(io::Error::from))?
        .is_none_or(|time| time.is_zero())
    {
        return Ok(());
    }
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    let set = set_socket_linger(socket.as_fd(), None);
    set_option(OptionName::Linger, set.map_err(io::Error::from)).map(drop)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum OptionName {
    Linger,
    NoDelay,
    Keepalive,
    UserTimeout,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Stage {
    ReadTimeout,
    WriteTimeout,
    ReadLinger,
    Set(OptionName),
    Nonblocking,
    Blocking,
}

pub struct SetupError {
    pub stage: Stage,
    pub cause: io::Error,
}
impl std::fmt::Debug for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupError")
            .field("stage", &self.stage)
            .field("source", &straumr_base::Shown::new(&self.cause))
            .finish()
    }
}
impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "socket setup failed at {:?}", self.stage)
    }
}
impl std::error::Error for SetupError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl straumr_base::QuotesNobody for SetupError {}
impl Stage {
    pub fn check<T>(self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|cause| io::Error::new(cause.kind(), SetupError { stage: self, cause }))
    }
}

#[test]
fn setup_shows_the_stage_and_only_known_causes() {
    let setup = |cause| {
        Stage::Set(OptionName::Linger)
            .check::<()>(Err(cause))
            .unwrap_err()
    };
    let error = setup(io::Error::other("foreign text"));
    for text in [
        format!("{error:?}"),
        format!("{:?}", straumr_base::Shown::new(&error)),
    ] {
        assert!(text.contains("stage: Set(Linger)"), "{text}");
        assert!(text.contains("Other"), "{text}");
        assert!(!text.contains("foreign text"), "{text}");
    }
    let count = straumr_base::Transfer::Write.check(1, 2).unwrap_err();
    assert!(format!("{:?}", setup(count.into())).contains("BadCount"));
    let deep = (0..20).fold(error, |cause, _| setup(cause));
    assert!(format!("{deep:?}").contains("..."));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Set,
    AlreadyOver,
}

/// What setting an option of a connected socket came to, where a connection that is over is no
/// failure. What came before its end can still be read, and the next call on it says how it
/// ended. The value has to be one that the system takes.
///
/// Other systems take the option all the same. macOS says `EINVAL` to every one if the socket
/// is shut in both directions, which a reset by the peer does too. If TCP has let go of the
/// connection, it says `ECONNRESET` to an option of TCP. By the sources of the system it does not
/// for one of the socket itself, such as the linger time, where it drops what TCP says. Therefore a reset on linger
/// is propagated. Only setters with documented Apple behavior qualify.
///
/// It is taken for granted that no filter of the network says either to a valid option.
pub fn set_option(name: OptionName, set: io::Result<()>) -> io::Result<Applied> {
    classify(name, set, cfg!(target_vendor = "apple"))
}

fn classify(name: OptionName, set: io::Result<()>, apple: bool) -> io::Result<Applied> {
    match set {
        Ok(()) => Ok(Applied::Set),
        Err(error)
            if apple
                && name != OptionName::UserTimeout
                && (error.raw_os_error() == Some(Errno::INVAL.raw_os_error())
                    || (name != OptionName::Linger
                        && error.raw_os_error() == Some(Errno::CONNRESET.raw_os_error()))) =>
        {
            Ok(Applied::AlreadyOver)
        }
        Err(error) => Stage::Set(name).check(Err(error)),
    }
}

#[test]
fn only_eligible_apple_setters_can_report_an_ended_connection() {
    for name in [
        OptionName::NoDelay,
        OptionName::Keepalive,
        OptionName::UserTimeout,
        OptionName::Linger,
    ] {
        assert_eq!(set_option(name, Ok(())).unwrap(), Applied::Set);
        for code in [Errno::INVAL, Errno::CONNRESET, Errno::NOPROTOOPT] {
            for apple in [false, true] {
                let result = classify(name, Err(code.into()), apple);
                if apple
                    && name != OptionName::UserTimeout
                    && (code == Errno::INVAL
                        || code == Errno::CONNRESET && name != OptionName::Linger)
                {
                    assert_eq!(result.unwrap(), Applied::AlreadyOver);
                } else {
                    let failure = result.unwrap_err().downcast::<SetupError>().unwrap();
                    assert_eq!(failure.stage, Stage::Set(name));
                    assert_eq!(failure.cause.raw_os_error(), Some(code.raw_os_error()));
                }
            }
        }
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::ConnectionReset] {
            assert_eq!(
                classify(name, Err(kind.into()), true).unwrap_err().kind(),
                kind
            );
        }
    }
    for stage in [
        Stage::ReadTimeout,
        Stage::WriteTimeout,
        Stage::ReadLinger,
        Stage::Nonblocking,
        Stage::Blocking,
    ] {
        let error = stage.check::<()>(Err(Errno::INVAL.into())).unwrap_err();
        assert_eq!(error.downcast::<SetupError>().unwrap().stage, stage);
    }
}

// A one-shot signal, local to the thread that must reach the socket poll.
#[cfg(test)]
std::thread_local! {
    pub(crate) static ON_WAIT: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::Cell::new(None) };
}
