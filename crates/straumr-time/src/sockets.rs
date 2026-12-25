//! What waiting for a non-blocking socket takes on each system, for whoever keeps the
//! time: [`TimedSocket`](crate::TimedSocket) here, and the blocking drivers of
//! straumr-server, which have a clock of their own and look for a stop between two waits.
//! Sibling crates depend on this hidden API under the same compatibility rules as the visible API.
use crate::{MAX_WAIT, Socket};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::AsFd,
    io::Errno,
    net::sockopt::{set_socket_linger, socket_linger},
};
use std::{
    io,
    time::{Duration, Instant},
};

/// How long to leave a socket alone that says it is ready and is not, or that cannot be
/// waited for.
pub use crate::waits::PACE;

/// How often a wait that nothing may wake looks for a reason to end.
pub const SAMPLE: Duration = Duration::from_millis(100);

/// The longest wait at a time. Shutting a socket down ends no wait for it on
/// Windows, so whoever waits there has to look up now and then.
pub(crate) const STEP: Duration = if cfg!(windows) { SAMPLE } else { MAX_WAIT };

/// As much of `data` as goes into one write. Winsock can take a send whole, of whatever
/// size, although there is little room. What it has taken is beyond every timeout: none
/// sees that the peer takes nothing of it, and it is the system's memory.
#[must_use]
pub fn first(data: &[u8]) -> &[u8] {
    const MOST: usize = if cfg!(windows) { 1 << 16 } else { usize::MAX };
    data.chunks(MOST).next().unwrap_or(data)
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
    Timespec::try_from(crate::wait_step(timeout)).expect("the timeout is at most a day")
}

/// The longest wait for room in this socket at a time. After that only another write
/// can tell whether there will ever be any.
#[must_use]
pub fn room_step<S: Socket>(_: &S) -> Duration {
    S::WRITE_STEP
}

/// Waits until `socket` may be ready for what `flags` name, `limit` at most.
///
/// False means that nothing was seen, and it can come back early with that: after a step
/// of [`room_step`] if room is among the flags, and where nothing can wait for room, after
/// a pause of [`PACE`]. So whoever calls this tries the socket again in either case, and
/// has the end of its time itself. An error or a hangup of the socket counts as ready: the
/// next attempt says which. The errors are those of `poll`, an interruption included.
pub fn wait<S: Socket>(socket: &S, flags: PollFlags, limit: Duration) -> io::Result<bool> {
    let step = if flags.contains(PollFlags::OUT) {
        S::WRITE_STEP
    } else {
        STEP
    };
    let mut fds = [PollFd::new(socket, flags)];
    let start = Instant::now();
    let ready = poll(&mut fds, Some(&timespec(limit.min(step))))? != 0;
    if ready && flags == PollFlags::OUT && no_room_yet(fds[0].revents()) {
        std::thread::sleep(limit.saturating_sub(start.elapsed()).min(PACE));
        return Ok(false);
    }
    Ok(ready)
}

/// Turns lingering off, for a connected TCP socket. One that lingers makes whoever closes
/// it wait, past every timeout, and Winsock does not close a non-blocking one at all then.
/// A linger time of zero, which resets, is no wait and stays.
pub fn no_linger(socket: &impl AsFd) -> io::Result<()> {
    if socket_linger(socket.as_fd())?.is_none_or(|time| time.is_zero()) {
        return Ok(());
    }
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    match set_socket_linger(socket.as_fd(), None) {
        // macOS says this to every option of a socket that is shut in both directions,
        // which a reset by the peer does too. What came before that can still be read,
        // and the next call says how the connection ended.
        Err(Errno::INVAL) if cfg!(target_vendor = "apple") => Ok(()),
        result => Ok(result?),
    }
}
