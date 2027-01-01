//! Poll rebuilds the set for each wait, so its cost grows with parked connections.

use super::{Bell, Duration, Endpoint, HashMap, Interest, io};
use crate::{locks::WatchedLock, tuning::PACE};
use rustix::event::{PollFd, PollFlags, poll};
use std::collections::HashSet;
use straumr_host::socket::{READABLE, no_room_yet, timespec};

type Watched = (Endpoint, Interest);

/// What a poll has said to one registration.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Nothing,
    /// The end of the input, which it did not wait for. It would be told so at once every time.
    OtherEnd,
    Ready,
}
fn told(interest: Interest, events: PollFlags) -> Told {
    if events.is_empty() {
        Told::Nothing
    } else if !interest.input() && no_room_yet(events) {
        Told::OtherEnd
    } else {
        Told::Ready
    }
}

#[derive(Default)]
struct Set {
    sockets: HashMap<super::WatchToken, Watched>,
    /// A wait has the sockets as they were when it began, and keeps them
    /// open.
    waiting: bool,
}
pub(super) const NAME: &str = "poll";
pub(super) struct Sys {
    set: WatchedLock<Set>,
    bell: Bell,
}
impl Sys {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            set: WatchedLock::default(),
            bell: Bell::new().map_err(|e| super::watch_error("open bell", e))?,
        })
    }
    fn set(&self) -> straumr_base::RankedGuard<'_, Set> {
        self.set.lock()
    }
    #[cfg(test)]
    pub fn is_waiting(&self) -> bool {
        self.set().waiting
    }
    pub fn add(
        &self,
        socket: &Endpoint,
        key: super::WatchToken,
        interest: Interest,
    ) -> io::Result<()> {
        self.set().sockets.insert(key, (socket.clone(), interest));
        // The wait in progress does not watch it yet.
        self.bell.ring();
        Ok(())
    }
    pub fn delete(
        &self,
        _socket: &Endpoint,
        key: super::WatchToken,
        _: Interest,
    ) -> io::Result<()> {
        let mut set = self.set();
        let removed = set.sockets.remove(&key).is_some();
        // Whoever takes the connection may close it, and the peer is to
        // hear of that now and not when something else ends the wait.
        if removed && set.waiting {
            self.bell.ring();
        }
        Ok(())
    }
    pub fn ring(&self) {
        self.bell.ring();
    }
    /// An interruption is an error as well, of that kind.
    pub fn wait(&self, keys: &mut Vec<super::WatchToken>, timeout: Duration) -> io::Result<()> {
        let set: Vec<(super::WatchToken, Watched)> = {
            let mut set = self.set();
            set.waiting = true;
            set.sockets.iter().map(|(k, s)| (*k, s.clone())).collect()
        };
        let result = self.wait_for(&set, keys, timeout);
        drop(set);
        self.set().waiting = false;
        result
    }
    fn wait_for(
        &self,
        set: &[(super::WatchToken, Watched)],
        keys: &mut Vec<super::WatchToken>,
        timeout: Duration,
    ) -> io::Result<()> {
        // Those that cannot be waited for. They are left out of one more
        // poll, a short one that ends when this one would have at most.
        let mut held = HashSet::new();
        // real-time: the timeout is that of a poll of the system's.
        let start = std::time::Instant::now();
        let (before, mut timeout) = (keys.len(), timeout);
        loop {
            let watched = || set.iter().filter(|(key, _)| !held.contains(key));
            let mut fds = Vec::with_capacity(set.len() + 1);
            fds.push(PollFd::new(&self.bell.0, PollFlags::IN));
            for (_, (socket, interest)) in watched() {
                let mut flags = PollFlags::empty();
                if interest.input() {
                    flags |= READABLE;
                }
                if interest.room() {
                    flags |= PollFlags::OUT;
                }
                fds.push(socket.poll_fd(flags));
            }
            let limit = timespec(timeout);
            // real-time: on a clock of another time, the timer rings the bell.
            match poll(&mut fds, Some(&limit)) {
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
            let rung = !fds[0].revents().is_empty();
            let sound = !rung || self.bell.drain();
            let mut waiting = Vec::new();
            for (fd, (key, (_, interest))) in fds[1..].iter().zip(watched()) {
                match told(*interest, fd.revents()) {
                    Told::Nothing => {}
                    Told::OtherEnd => waiting.push(*key),
                    Told::Ready => keys.push(*key),
                }
            }
            if waiting.is_empty() || !held.is_empty() || rung || keys.len() > before {
                return super::sound(sound);
            }
            drop(fds);
            held.extend(waiting);
            // real-time: as above.
            timeout = timeout.saturating_sub(start.elapsed()).min(PACE);
        }
    }
}

/// Over TCP nothing else shows it for sure: room can turn up while a test looks.
#[cfg(test)]
#[test]
fn whoever_waits_for_room_alone_is_not_told_of_the_end_of_the_input() {
    assert_eq!(NAME, "poll");
    let both = |input, room| Interest::Duplex { input, room };
    let end = PollFlags::HUP;
    // Elsewhere that is the end of both sides.
    let alone = if cfg!(windows) {
        Told::OtherEnd
    } else {
        Told::Ready
    };
    for interest in [Interest::Room, Interest::Later, both(false, true)] {
        assert_eq!(told(interest, end), alone, "{interest:?}");
    }
    for interest in [Interest::Input, both(true, true), both(true, false)] {
        assert_eq!(told(interest, end), Told::Ready, "{interest:?}");
    }
    for interest in [Interest::Room, Interest::Input, both(true, true)] {
        assert_eq!(told(interest, PollFlags::empty()), Told::Nothing);
        for events in [PollFlags::OUT, PollFlags::OUT | end, PollFlags::ERR | end] {
            assert_eq!(
                told(interest, events),
                Told::Ready,
                "{interest:?} {events:?}"
            );
        }
    }
}
