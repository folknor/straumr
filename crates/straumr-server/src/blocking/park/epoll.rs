use super::{Bell, Duration, Endpoint, Interest, io};
use crate::blocking::endpoint::timespec;
use rustix::{
    buffer::spare_capacity,
    event::epoll::{self, CreateFlags, EventData, EventFlags},
    fd::OwnedFd,
};

/// The key of the bell, which wakes the poller's thread.
const BELL: u64 = 0;

pub(super) const NAME: &str = "epoll";
pub(super) struct Sys {
    epoll: OwnedFd,
    bell: Bell,
}
impl Sys {
    pub fn new() -> io::Result<Self> {
        let epoll = epoll::create(CreateFlags::CLOEXEC)
            .map_err(|e| super::watch_error("create queue", e.into()))?;
        let bell = Bell::new().map_err(|e| super::watch_error("open bell", e))?;
        epoll::add(&epoll, bell.fd(), EventData::new_u64(BELL), EventFlags::IN)
            .map_err(|e| super::watch_error("register bell", e.into()))?;
        Ok(Self { epoll, bell })
    }
    /// Watch until the next event, which removes the watch but for
    /// [`delete`](Self::delete).
    pub fn add(
        &self,
        socket: &Endpoint,
        key: super::WatchToken,
        interest: Interest,
    ) -> io::Result<()> {
        let mut flags = EventFlags::ONESHOT;
        if interest.input() {
            flags |= EventFlags::IN | EventFlags::RDHUP;
        }
        if interest.room() {
            flags |= EventFlags::OUT;
        }
        Ok(epoll::add(
            &self.epoll,
            socket.fd(),
            EventData::new_u64(key.0.get() as u64),
            flags,
        )?)
    }
    pub fn delete(
        &self,
        socket: &Endpoint,
        _key: super::WatchToken,
        _: Interest,
    ) -> io::Result<()> {
        super::removed(epoll::delete(&self.epoll, socket.fd()).map_err(Into::into))
    }
    pub fn ring(&self) {
        self.bell.ring();
    }
    /// An interruption is an error as well, of that kind.
    pub fn wait(&self, keys: &mut Vec<super::WatchToken>, timeout: Duration) -> io::Result<()> {
        let mut events = Vec::with_capacity(crate::tuning::streaming::READY_EVENTS);
        let timeout = timespec(timeout);
        // real-time: on a clock of another time, the timer rings the bell.
        match epoll::wait(&self.epoll, spare_capacity(&mut events), Some(&timeout)) {
            Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
        let mut sound = true;
        for event in &events {
            let data = event.data;
            match data.u64() {
                BELL => sound &= self.bell.drain(),
                key => keys.push(
                    usize::try_from(key)
                        .ok()
                        .and_then(super::WatchToken::new)
                        .ok_or(io::ErrorKind::InvalidData)?,
                ),
            }
        }
        super::sound(sound)
    }
}
