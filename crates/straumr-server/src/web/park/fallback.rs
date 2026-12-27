//! Poll rebuilds the set for each wait, so its cost grows with parked connections.

use super::{Bell, Duration, Endpoint, HashMap, Interest, io};
use crate::locks::WatchedLock;
use rustix::event::{PollFd, PollFlags, poll};
use std::collections::HashSet;
use straumr_time::sockets::{PACE, READABLE, no_room_yet, timespec};

type Watched = (Endpoint, Interest);

#[derive(Default)]
struct Set {
    sockets: HashMap<u64, Watched>,
    /// A wait has the sockets as they were when it began, and keeps them
    /// open.
    waiting: bool,
}
pub(super) struct Sys {
    set: WatchedLock<Set>,
    bell: Bell,
}
impl Sys {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            set: WatchedLock::default(),
            bell: Bell::new()?,
        })
    }
    fn set(&self) -> straumr_base::RankedGuard<'_, Set> {
        self.set.lock()
    }
    #[cfg(test)]
    pub fn is_waiting(&self) -> bool {
        self.set().waiting
    }
    pub fn add(&self, socket: &Endpoint, key: u64, interest: Interest) -> io::Result<()> {
        self.set().sockets.insert(key, (socket.clone(), interest));
        // The wait in progress does not watch it yet.
        self.bell.ring();
        Ok(())
    }
    pub fn delete(&self, _socket: &Endpoint, key: u64, _: Interest) {
        let mut set = self.set();
        let removed = set.sockets.remove(&key).is_some();
        // Whoever takes the connection may close it, and the peer is to
        // hear of that now and not when something else ends the wait.
        if removed && set.waiting {
            self.bell.ring();
        }
    }
    pub fn ring(&self) {
        self.bell.ring();
    }
    /// An interruption is an error as well, of that kind.
    pub fn wait(&self, keys: &mut Vec<u64>, timeout: Duration) -> io::Result<()> {
        let set: Vec<(u64, Watched)> = {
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
        set: &[(u64, Watched)],
        keys: &mut Vec<u64>,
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
            if rung {
                self.bell.drain();
            }
            let mut waiting = Vec::new();
            for (fd, (key, (_, interest))) in fds[1..].iter().zip(watched()) {
                let events = fd.revents();
                if !interest.input() && no_room_yet(events) {
                    waiting.push(*key);
                } else if !events.is_empty() {
                    keys.push(*key);
                }
            }
            if waiting.is_empty() || !held.is_empty() || rung || keys.len() > before {
                return Ok(());
            }
            drop(fds);
            held.extend(waiting);
            // real-time: as above.
            timeout = timeout.saturating_sub(start.elapsed()).min(PACE);
        }
    }
}
