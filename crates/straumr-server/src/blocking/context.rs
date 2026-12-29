use super::rest::{Rest, Rested};
use super::*;
use std::task::Waker;

/// What came of a wait. That no answer will come does not establish whether a job ran. The
/// application must arbitrate withdrawal against claim on both failure paths.
#[derive(Debug, PartialEq, Eq)]
pub enum Wait<T> {
    Ready(T),
    /// The [`ReplySender`] was dropped, or the answer was taken before.
    Closed,
    Expired,
}

/// Borrowed for one callback. Cancellation is cooperative. After a successful
/// body with [Config::cancel_on_disconnect], a wait also ends when the client
/// leaves, and a check looks for that.
/// A FIN (including a write half-close) counts as disconnect. Extra bytes
/// cannot be another request in this mode and are discarded in bounded batches.
/// A claim can always race detection. The application owns the atomic choice
/// between withdrawing an unclaimed job and letting claimed work finish.
pub struct Context<'a> {
    driver: &'a Driver,
    #[cfg(feature = "tls")]
    transport: Option<&'a Transport>,
    monitor: Option<&'a Transport>,
    cancelled: Cell<Option<Cancelled>>,
}

/// What a look has found at a wait that is not over.
struct Quiet {
    /// When it is, on the clock of the server.
    until: Deadline,
    /// The client may have sent more than the look has taken.
    more: bool,
}

/// Has the answer and the server wake the thread, for as long as this is there. A job that
/// outlives the wait keeps nothing of it.
struct Listed<'a, T> {
    replied: &'a ReplyReceiver<T>,
    slot: Option<&'a Slot>,
}
impl<'a, T> Listed<'a, T> {
    fn new(replied: &'a ReplyReceiver<T>, slot: Option<&'a Slot>, waker: &Waker) -> Self {
        let listed = Self { replied, slot };
        listed.set(Some(waker));
        listed
    }
    fn set(&self, waker: Option<&Waker>) {
        self.replied.wakes(waker.cloned());
        if let Some(slot) = self.slot {
            slot.wakes(waker.cloned());
        }
    }
}
impl<T> Drop for Listed<'_, T> {
    fn drop(&mut self) {
        self.set(None);
    }
}

impl<'a> Context<'a> {
    pub(super) fn new(
        driver: &'a Driver,
        transport: Option<&'a Transport>,
        complete: bool,
    ) -> Self {
        Self {
            driver,
            #[cfg(feature = "tls")]
            transport,
            monitor: transport.filter(|_| complete && driver.config.cancel_on_disconnect),
            cancelled: Cell::new(None),
        }
    }

    /// Accepted connection number, shared by all its exchanges.
    pub fn id(&self) -> u64 {
        self.driver.io.id()
    }

    /// What the TLS handshake settled, or nothing on a plain connection.
    #[cfg(feature = "tls")]
    pub fn tls(&self) -> Option<&crate::tls::Info> {
        self.transport?.info().map(AsRef::as_ref)
    }

    /// The time by the clock of the server, for the deadline of a [`wait`](Self::wait).
    pub fn now(&self) -> Instant {
        self.driver.io.now()
    }

    /// Remaining connection and shutdown budget, or MAX when unbounded.
    pub fn remaining(&self) -> Duration {
        self.driver.io.remaining().unwrap_or_default()
    }

    /// The time, and when the connection ends.
    fn live(&self) -> Result<(Instant, Deadline), Cancelled> {
        if let Some(reason) = self.cancelled.get() {
            return Err(reason);
        }
        self.driver.io.budget().map_err(|e| self.cancel(e))
    }

    fn cancel(&self, reason: Cancelled) -> Cancelled {
        self.cancelled.set(Some(reason));
        reason
    }

    /// Check before starting work and periodically during long operations.
    /// Cancellation is latched even if the callback ignores the result.
    pub fn check(&self) -> Result<(), Cancelled> {
        self.live()?;
        self.probe().map(drop)
    }

    /// Whether the client may have sent more than this has taken, or is owed something.
    fn probe(&self) -> Result<bool, Cancelled> {
        let Some(stream) = self.monitor else {
            return Ok(false);
        };
        let result = self.driver.io.probe(stream);
        // A shutdown waking the probe is local cancellation, not peer EOF.
        self.live()?;
        result.map_err(|e| {
            self.cancel(crate::time::cancelled(&e).unwrap_or(Cancelled::PeerDisconnected(e.kind())))
        })
    }

    /// Wait for a worker until an absolute application deadline. Keep the
    /// withdrawal guard alive around this call so that `?` drops it on
    /// cancellation. Ready replies win ties with the job deadline. The
    /// connection deadline and forced shutdown take priority over both. The deadline is one
    /// of the server's clock, see [`now`](Self::now).
    ///
    /// The thread sleeps until one of these comes.
    /// [`Config::disconnect_poll_interval`] names the exceptions.
    pub fn wait<T>(
        &self,
        replied: &ReplyReceiver<T>,
        deadline: impl Into<Deadline>,
    ) -> Result<Wait<T>, Cancelled> {
        let deadline = deadline.into();
        // What is there costs no descriptor.
        if let Ok(over) = self.look(replied, deadline)? {
            return Ok(over);
        }
        let slot = self.driver.io.slot();
        let clock = self.driver.io.clock();
        let mut rest = match slot.filter(|_| self.monitor.is_some()) {
            Some(slot) => Rest::beside(slot, clock),
            None => Rest::alone(clock),
        };
        loop {
            let _listed = Listed::new(replied, slot, &rest.waker());
            if let Some(over) = self.rounds(replied, deadline, &mut rest)? {
                return Ok(over);
            }
            rest = Rest::alone(clock);
        }
    }

    /// Look and rest in turn until the wait is over. `None` if this rest is no good any more.
    fn rounds<T>(
        &self,
        replied: &ReplyReceiver<T>,
        deadline: Deadline,
        rest: &mut Rest<'_>,
    ) -> Result<Option<Wait<T>>, Cancelled> {
        let mut roused = false;
        loop {
            // Whatever comes behind this ends the rest, and what came before is found.
            if !rest.begin() {
                return Ok(None);
            }
            let quiet = match self.look(replied, deadline)? {
                Ok(over) => return Ok(Some(over)),
                Err(quiet) => quiet,
            };
            // After its socket has ended a rest the client is left alone for a while, or one that
            // sends on and on would keep this thread busy, and so would a socket that is ready
            // for nothing. If there may be more, or this rest does not hear of the client, it is time
            // that brings the next look.
            let leave =
                self.monitor.is_some() && (quiet.more || roused || !rest.hears_the_client());
            let cap = leave.then(|| {
                let interval = self.driver.config.disconnect_poll_interval.get();
                // real-time: a clock that stands still must not keep anybody from the socket.
                Instant::now() + straumr_time::wait_step(interval)
            });
            roused = match rest.rest(quiet.until, cap) {
                Rested::Again => false,
                Rested::Client => true,
                Rested::Broken => return Ok(None),
            };
        }
    }

    /// What has come, unless the connection had ended before that. So this looks at the connection
    /// once it knows of the answer: one that comes after an abort was never in time.
    fn answer<T>(&self, replied: &ReplyReceiver<T>) -> Result<Option<Wait<T>>, Cancelled> {
        if !replied.has_come() {
            return Ok(None);
        }
        self.live()?;
        Ok(replied.take())
    }

    /// Whether the wait is over, in the order in which that counts.
    fn look<T>(
        &self,
        replied: &ReplyReceiver<T>,
        deadline: Deadline,
    ) -> Result<Result<Wait<T>, Quiet>, Cancelled> {
        self.live()?;
        if let Some(over) = self.answer(replied)? {
            return Ok(Ok(over));
        }
        let more = self.probe()?;
        // One sample for both ends, or the later one could hide that the connection's has passed.
        let (now, end) = self.live()?;
        if deadline.passed(now) {
            return Ok(Ok(self.answer(replied)?.unwrap_or(Wait::Expired)));
        }
        let until = deadline.min(end);
        Ok(Err(Quiet { until, more }))
    }
}
