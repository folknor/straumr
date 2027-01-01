//! What a connection waits for when it gives its thread back.
//!
//! A future says only that it is pending. If nobody tells the executor what for, the
//! connection sleeps on. So there is one way to wait, [`ParkCell::wait`], which takes the
//! reason and gives the `Pending` for it.

use crate::blocking::{
    outbox::Outbox,
    park::{Interest, Times},
};
use std::{
    sync::{Arc, atomic::AtomicBool},
    task::Poll,
};

/// What a connection that waits asks of its executor.
pub(super) enum Ask {
    /// A connection that waits for a request is to run again when there is input, or when the
    /// server stops or wants its place.
    Idle {
        times: Times,
        /// None for a timed retry after interruption, otherwise input
        /// and possibly room for what TLS still owes the peer.
        room: Option<bool>,
    },
    /// A parked session is to run again when there is input. This also has whatever can have
    /// ended the wait before it began: the session was `rung`, its output failed on
    /// another thread, or the connection was woken by a stop or an eviction that the session
    /// has not been `told` of.
    Session {
        times: Times,
        rung: Arc<AtomicBool>,
        outbox: Arc<Outbox>,
        told: bool,
    },
    /// To run again when the peer has taken all there is, or will not.
    Sent(Times, Arc<Outbox>),
    /// The application has no outstanding stop notification.
    Application(Interest),
    /// Both calls and notifications, independently of socket interest. Each of the
    /// flags is a fact of its own, and they come in every combination: an HTTP/2 connection can
    /// wait for input, for room, for both or for its handlers alone, and whether it has made
    /// progress or has heard of a stop by then says nothing about that.
    #[cfg(feature = "h2")]
    Duplex {
        input: bool,
        room: bool,
        wake: straumr_base::time::Deadline,
        retry: bool,
        told: bool,
        /// Something went either way since the last time it asked.
        moved: bool,
    },
}
impl Ask {
    /// To run again when somebody calls, which is for the application to see to. A stop
    /// alone is no news to it, and the end that comes of it wakes everybody.
    pub fn called() -> Self {
        Self::Application(Interest::Called)
    }
}

#[derive(Default)]
pub(super) struct ParkCell(crate::locks::AskedLock<Option<Ask>>);
impl ParkCell {
    /// Nothing else on a connection may be pending, but for one that has called its own
    /// waker already.
    pub fn wait<T>(&self, ask: Ask) -> Poll<T> {
        let mut slot = self.0.lock();
        let duplicate = slot.is_some();
        if !duplicate {
            *slot = Some(ask);
        }
        drop(slot);
        assert!(!duplicate, "two waits in one poll");
        Poll::Pending
    }
    /// Pending once, while the connection waits on the poller, which then hands
    /// it to a thread again.
    pub async fn park(&self, ask: Ask) {
        let mut ask = Some(ask);
        std::future::poll_fn(|_| ask.take().map_or(Poll::Ready(()), |ask| self.wait(ask))).await;
    }
    pub fn take(&self) -> Option<Ask> {
        self.0.lock().take()
    }
}

#[test]
fn duplicate_wait_preserves_the_original() {
    let cell = ParkCell::default();
    assert!(cell.wait::<()>(Ask::called()).is_pending());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || cell.wait::<()>(Ask::called())
        ))
        .is_err()
    );
    assert!(cell.take().is_some());
    assert!(cell.take().is_none());
}
