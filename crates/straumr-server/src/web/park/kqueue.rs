use super::{Bell, Duration, Endpoint, Interest, io};
use rustix::{
    buffer::spare_capacity,
    event::kqueue::{self, Event, EventFilter, EventFlags},
    fd::{AsRawFd, OwnedFd},
};

/// The bell's key as the queue has it: as wide as a pointer.
const RUNG: usize = usize::MAX;

/// The key of a connection, if it fits and is not the bell's.
fn narrow(key: u64) -> io::Result<usize> {
    usize::try_from(key)
        .ok()
        .filter(|key| *key != RUNG)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

pub(super) const NAME: &str = "kqueue";
pub(super) struct Sys {
    kqueue: OwnedFd,
    bell: Bell,
}
impl Sys {
    pub fn new() -> io::Result<Self> {
        let sys = Self {
            kqueue: kqueue::kqueue().map_err(|e| super::watch_error("create queue", e.into()))?,
            bell: Bell::new().map_err(|e| super::watch_error("open bell", e))?,
        };
        let bell = sys.bell.0.as_raw_fd();
        sys.change(EventFilter::Read(bell), EventFlags::ADD, RUNG)
            .map_err(|e| super::watch_error("register bell", e))?;
        Ok(sys)
    }
    fn change(&self, filter: EventFilter, flags: EventFlags, key: usize) -> io::Result<()> {
        let udata = std::ptr::without_provenance_mut(key);
        let change = [Event::new(filter, flags, udata)];
        // No room for events. With any, this would go on to take some, or
        // wait for one, and an event of a oneshot registration comes only
        // once. The error of the change is returned here as well then,
        // rather than as an event.
        let mut none: [Event; 0] = [];
        // SAFETY: rustix asks for every descriptor to stay valid for as
        // long as the queue. A socket here does not, and need not: the
        // descriptor is borrowed from an open one for this call, and the
        // kernel ends a registration when the socket is closed. An event
        // that is on its way by then is used for its key alone, and never
        // for a descriptor or a pointer.
        #[allow(unsafe_code)]
        unsafe {
            kqueue::kevent(&self.kqueue, &change, &mut none, None)?;
        }
        Ok(())
    }
    /// One for each direction, which fire apart.
    fn filters(socket: &Endpoint, interest: Interest) -> impl Iterator<Item = EventFilter> {
        let fd = socket.fd().as_raw_fd();
        let input = interest.input().then_some(EventFilter::Read(fd));
        let room = interest.room().then_some(EventFilter::Write(fd));
        input.into_iter().chain(room)
    }
    pub fn add(&self, socket: &Endpoint, key: u64, interest: Interest) -> io::Result<()> {
        let flags = EventFlags::ADD | EventFlags::ONESHOT;
        let narrowed = narrow(key)?;
        for filter in Self::filters(socket, interest) {
            if let Err(error) = self.change(filter, flags, narrowed) {
                // Nothing is watched then, and nobody deletes it.
                self.delete(socket, key, interest)
                    .map_err(|e| super::watch_error("roll back watch", e))?;
                return Err(error);
            }
        }
        Ok(())
    }
    pub fn delete(&self, socket: &Endpoint, _key: u64, interest: Interest) -> io::Result<()> {
        let mut result = Ok(());
        // Found by its descriptor and filter, and gone already if it fired.
        for filter in Self::filters(socket, interest) {
            result = result.and(super::removed(self.change(filter, EventFlags::DELETE, 0)));
        }
        result
    }
    pub fn ring(&self) {
        self.bell.ring();
    }
    /// An interruption is an error as well, of that kind.
    pub fn wait(&self, keys: &mut Vec<u64>, timeout: Duration) -> io::Result<()> {
        let mut events = Vec::with_capacity(crate::tuning::web::READY_EVENTS);
        // SAFETY: as in `change`.
        #[allow(unsafe_code)]
        let result = unsafe {
            kqueue::kevent(
                &self.kqueue,
                &[],
                spare_capacity(&mut events),
                // real-time: on a clock of another time, the timer rings the bell.
                Some(timeout),
            )
        };
        match result {
            Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
        let mut sound = true;
        for event in &events {
            match event.udata().addr() {
                RUNG => sound &= self.bell.drain(),
                key => keys.push(key as u64),
            }
        }
        super::sound(sound)
    }
}
