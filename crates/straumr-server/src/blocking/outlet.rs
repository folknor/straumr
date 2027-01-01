//! Where the output of a connection goes: to its socket, or to what the server sends for a session
//! that has no thread. Plain streams and TLS have the same choice, and make it here.
//!
//! A session's output is below TLS. So an operation that waits for nothing, which is for whoever
//! waits above it, goes past the queue and straight to the socket, but for the end of the output:
//! that comes behind all that is queued.
use super::endpoint::Endpoint;
#[cfg(feature = "web")]
use super::outbox::Outbox;
use super::{Duration, Stream, io};
#[cfg(any(feature = "tls", feature = "web"))]
use crate::time::Deadline;
#[cfg(feature = "tls")]
use crate::time::Halt;
#[cfg(feature = "web")]
use std::{cell::Cell, sync::Arc};
#[cfg(feature = "web")]
use straumr_base::time::Clock;
use straumr_base::time::Remaining;

pub(crate) enum Outlet {
    Socket,
    #[cfg(feature = "web")]
    Queue(Arc<Outbox>),
}
impl Outlet {
    /// That of a parked session.
    #[cfg(feature = "web")]
    pub fn queue(&self) -> Option<&Arc<Outbox>> {
        match self {
            Self::Socket => None,
            Self::Queue(outbox) => Some(outbox),
        }
    }
    pub fn is_queued(&self) -> bool {
        match self {
            Self::Socket => false,
            #[cfg(feature = "web")]
            Self::Queue(_) => true,
        }
    }
    /// See [`Outbox::push`]. `None` leaves the write to the caller, also where there is a queue,
    /// and then some of the time until `end` can have passed.
    #[cfg(any(feature = "tls", feature = "web"))]
    #[cfg_attr(
        not(feature = "web"),
        expect(unused_variables, reason = "the socket is the caller's to write to")
    )]
    pub fn push(&self, data: &[u8], end: Deadline) -> io::Result<Option<usize>> {
        match self {
            Self::Socket => Ok(None),
            #[cfg(feature = "web")]
            Self::Queue(outbox) => outbox.push(data, end).map_err(|e| outbox.reported(e)),
        }
    }
    /// Whether what was written before has failed since. This waits for none of it to be sent.
    pub fn check(&self) -> io::Result<()> {
        match self {
            Self::Socket => Ok(()),
            #[cfg(feature = "web")]
            Self::Queue(outbox) => outbox.check().map_err(|e| outbox.reported(e)),
        }
    }
    /// End the output, behind all of it, with `shut` if that is the socket's.
    pub fn finish(&self, shut: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        match self {
            Self::Socket => shut(),
            #[cfg(feature = "web")]
            Self::Queue(outbox) => outbox.finish().map_err(|e| outbox.reported(e)),
        }
    }
    /// Whether the peer has taken all of it, which `socket` says of the socket's.
    pub fn has_left(&self, socket: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Socket => socket(),
            #[cfg(feature = "web")]
            Self::Queue(outbox) => outbox.has_left(),
        }
    }
    /// A write that has run out of time. For a parked session that is the end of the connection,
    /// and this is what it is told of that. Otherwise `halt` comes back.
    #[cfg(feature = "tls")]
    pub fn fail(&self, halt: Halt) -> Result<io::Error, Halt> {
        match self {
            Self::Socket => Err(halt),
            #[cfg(feature = "web")]
            Self::Queue(outbox) => Ok(outbox.reported(outbox.fail(halt))),
        }
    }
}

/// A connection without TLS.
pub(crate) struct Plain {
    socket: Endpoint,
    outlet: Outlet,
    /// When the next write has to end, if that is queued.
    #[cfg(feature = "web")]
    end: Cell<Deadline>,
}
impl Plain {
    pub fn new(socket: Endpoint) -> Self {
        Self {
            socket,
            outlet: Outlet::Socket,
            #[cfg(feature = "web")]
            end: Cell::new(Deadline::Never),
        }
    }
    #[cfg(feature = "web")]
    pub fn set_outlet(&mut self, outlet: Outlet) {
        self.outlet = outlet;
        self.end.set(Deadline::Never);
    }
    #[cfg(feature = "web")]
    pub fn outlet(&self) -> &Outlet {
        &self.outlet
    }
    pub fn socket(&self) -> &Endpoint {
        &self.socket
    }
    /// The end of the output, which waits for nothing.
    pub fn finish(&self) -> io::Result<()> {
        self.outlet
            .finish(|| (&self.socket).finish_writing(Remaining::Unlimited))
    }
}
impl Stream for &Plain {
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: Remaining,
    ) -> io::Result<usize> {
        (&self.socket).read_within(buf, wait, left)
    }
    fn write_within(&mut self, data: &[u8], left: Remaining) -> io::Result<usize> {
        #[cfg(feature = "web")]
        if let Some(outbox) = self.outlet.queue() {
            let end = Deadline::after(outbox.now(), left.timeout())
                .earlier(self.end.replace(Deadline::Never))
                .expect("one connection clock");
            if let Some(n) = self.outlet.push(data, end)? {
                return Ok(n);
            }
            // The wait for the queue was a part of it.
            let left = end.left(outbox.now()).expect("one server clock");
            return (&self.socket).write_within(data, left.min(outbox.look()));
        }
        (&self.socket).write_within(data, left)
    }
    #[cfg(feature = "web")]
    fn end_at(&mut self, clock: &Arc<dyn Clock>, end: Deadline) {
        if self
            .outlet
            .queue()
            .is_some_and(|outbox| outbox.keeps(clock))
        {
            self.end.set(end);
        }
    }
    fn flush_within(&mut self, _: Remaining) -> io::Result<()> {
        self.outlet.check()
    }
    fn finish_writing(&mut self, _: Remaining) -> io::Result<()> {
        self.finish()
    }
    fn has_left(&self) -> bool {
        self.outlet.has_left(|| self.socket.has_left())
    }
    /// A queue has the time of a write for itself, and looks for the end of it on its own.
    fn steps(&self) -> bool {
        !self.outlet.is_queued()
    }
}
