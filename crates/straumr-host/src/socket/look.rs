//! When the Unix sockets that are polled look again.
use crate::{SAMPLE, system::SystemSleep};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
    time::Instant,
};

/// When somebody who is polled, and waits for room in a Unix socket, tries the socket again.
///
/// Linux tells no reactor that the write side was shut down, or that the peer reads no more. So
/// while a write waits, whoever holds the socket makes another one by this, with what the
/// caller has by then. It goes by the system's clock, whatever clock the driver above has.
///
/// It stays over a write that goes well, so that a busy socket sets no timer for each.
#[derive(Default)]
pub(super) struct Look(Option<SystemSleep>);

impl Look {
    /// Ready if it is time to try the socket itself. If that finds no room either, ask again:
    /// only `Pending` has set the next look, and wakes the task for it.
    pub(super) fn poll_due(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let sleep = self
            .0
            // real-time: it samples the socket. The driver's time may stand still.
            .get_or_insert_with(|| SystemSleep::until(Instant::now() + SAMPLE));
        ready!(Pin::new(sleep).poll(cx));
        self.0 = None;
        Poll::Ready(())
    }
    #[cfg(test)]
    pub(super) fn is_set(&self) -> bool {
        self.0.is_some()
    }
}
