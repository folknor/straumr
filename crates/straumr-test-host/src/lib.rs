//! Test peers, thread roles and clocks built on straumr-host. Keeping these here
//! lets the tests of the engines share fixtures without building the host.
#![deny(unsafe_code)]

mod clock;
mod head;
mod net;
mod peer;
mod roles;
mod server;

pub use clock::{AskedClock, SkewedClock};
pub use head::{Head, head_so_far, next_head, read_head, read_head_async, receive_head};
pub use net::ClosedPort;
pub use peer::{Peer, accept_until};
pub use roles::{LiveThreads, current_thread_is, live_threads};
pub use server::{Expecting, Server};
pub use straumr_host::ThreadRole;

/// Inject the system's socket abort, distinct from a local cancellation
/// with the same I/O kind. On Windows this is WSAECONNABORTED.
pub fn socket_abort() -> std::io::Error {
    rustix::io::Errno::CONNABORTED.into()
}
