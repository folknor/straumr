//! Which connection of a client an event is about, and whose client that is.
use std::num::NonZeroU64;

/// A connection that a client dials, from its first step on. The number and the purpose belong
/// together and go to everything that is told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientConnection {
    /// No other connection of the process has it, those of a server included.
    pub id: NonZeroU64,
    pub purpose: ClientPurpose,
}

impl ClientConnection {
    /// One more connection. Its number and its purpose come from nowhere else.
    #[doc(hidden)]
    pub fn next(purpose: ClientPurpose) -> Self {
        Self {
            id: next_number(),
            purpose,
        }
    }
}

/// Whose client dials. That holds for all connections of a client, also after a redirect, and
/// does not say what a single request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientPurpose {
    /// The application's, a WebSocket and a connector that it calls itself included. It is this
    /// also if the application uses it for proxies, as in a reader of settings of its own.
    Application,
    /// The one with which straumr-proxy fetches a PAC script, or looks for one at an address that it
    /// has guessed. The origin of such a connection is the server of the script. Windows and
    /// macOS can fetch it themselves, and nothing is told of that.
    PacScript,
}

/// The number for one more connection, whoever makes it. The clients, the servers and the proxy
/// connector take theirs from here, so no two connections of a process have the same one. The
/// first is one, and zero is none.
#[doc(hidden)]
pub fn next_connection_id() -> u64 {
    next_number().get()
}

fn next_number() -> NonZeroU64 {
    use std::sync::atomic::AtomicU64;
    static GIVEN: AtomicU64 = AtomicU64::new(0);
    allocate(&GIVEN)
}

/// Allocate within one namespace. Exhaustion is permanent, even if a panic is caught.
#[doc(hidden)]
pub fn allocate(last: &std::sync::atomic::AtomicU64) -> NonZeroU64 {
    use std::sync::atomic::Ordering::Relaxed;
    let previous = last
        .fetch_update(Relaxed, Relaxed, |n| n.checked_add(1))
        .expect("diagnostic identifiers exhausted");
    NonZeroU64::new(previous + 1).expect("checked increment")
}

#[test]
fn exhausted_numbers_never_restart() {
    let last = std::sync::atomic::AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate(&last).get(), u64::MAX);
    for _ in 0..2 {
        assert!(std::panic::catch_unwind(|| allocate(&last)).is_err());
    }
}
