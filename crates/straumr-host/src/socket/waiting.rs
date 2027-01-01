//! What a single wait for a non-blocking socket takes on each system.
use super::Socket;
use crate::{
    stream::{
        Budget,
        transport::{Pacing, Woke},
    },
    tuning::WAIT_STEP as STEP,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
};
use std::{
    io,
    time::{Duration, Instant},
};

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
/// the caller up, so a full turn of interruptions returns [`crate::stream::deferred`].
pub fn at_once<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut budget = Budget::default();
    while budget.spend() {
        match attempt() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            done => return done,
        }
    }
    Err(crate::stream::deferred())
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
    assert_eq!(after(Budget::LIMIT - 1).unwrap(), Budget::LIMIT);
    assert!(matches!(
        crate::stream::after_read(&after(usize::MAX).unwrap_err()),
        crate::stream::AfterRead::Deferred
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
/// It can come back early with [`NothingSeen`](Woke::NothingSeen): after a step
/// of [`room_step`] if room is among the flags, and where nothing can wait for room, after
/// a pause of [`Pacing::SOCKET`]. So whoever calls this tries the socket again in either case, and
/// has the end of its time itself. No clock ends this, so whoever goes by one that may not keep the
/// system's time gives a short `limit`, such as [`SAMPLE`](crate::SAMPLE), and asks it again. An error or a hangup of the socket counts as
/// [`MaybeReady`](Woke::MaybeReady): the next attempt says which. The errors are those of `poll`, an interruption included.
pub fn wait<S: Socket>(socket: &S, flags: PollFlags, limit: Duration) -> io::Result<Woke> {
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
        let pace = Pacing::SOCKET.length();
        // real-time: as above.
        std::thread::sleep(limit.saturating_sub(start.elapsed()).min(pace));
        return Ok(Woke::NothingSeen);
    }
    Ok(if ready {
        Woke::MaybeReady
    } else {
        Woke::NothingSeen
    })
}

// A one-shot signal, local to the thread that must reach the socket poll.
#[cfg(test)]
std::thread_local! {
    pub(crate) static ON_WAIT: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> = const { std::cell::Cell::new(None) };
}
