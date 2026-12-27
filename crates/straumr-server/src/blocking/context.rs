use super::*;

/// A reply channel closing does not establish whether a job ran. The
/// application must arbitrate withdrawal against claim on both failure paths.
#[derive(Debug, PartialEq, Eq)]
pub enum Wait<T> {
    Ready(T),
    Closed,
    Expired,
}

/// Borrowed for one callback. Cancellation is cooperative. After a successful
/// body with [Config::cancel_on_disconnect], checks also sample TCP.
/// A FIN (including a write half-close) counts as disconnect. Extra bytes
/// cannot be another request in this mode and are discarded in bounded batches.
/// A claim can always race detection. The application owns the atomic choice
/// between withdrawing an unclaimed job and letting claimed work finish.
pub struct Context<'a> {
    driver: &'a Driver,
    monitor: bool,
    cancelled: Cell<Option<Cancelled>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(driver: &'a Driver, complete: bool) -> Self {
        Self {
            driver,
            monitor: complete && driver.config.cancel_on_disconnect,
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
        self.driver.transport.as_ref()?.info().map(AsRef::as_ref)
    }

    /// The time by the clock of the server, for the deadline of a [`wait`](Self::wait).
    pub fn now(&self) -> Instant {
        self.driver.io.now()
    }

    /// Remaining connection and shutdown budget, or MAX when unbounded.
    pub fn remaining(&self) -> Duration {
        self.driver.io.remaining().unwrap_or_default()
    }

    fn live(&self) -> Result<Duration, Cancelled> {
        if let Some(reason) = self.cancelled.get() {
            return Err(reason);
        }
        self.driver.io.remaining().map_err(|e| self.cancel(e))
    }

    fn cancel(&self, reason: Cancelled) -> Cancelled {
        self.cancelled.set(Some(reason));
        reason
    }

    /// Check before starting work and periodically during long operations.
    /// Cancellation is latched even if the callback ignores the result.
    pub fn check(&self) -> Result<(), Cancelled> {
        self.live()?;
        if self.monitor {
            let result = self.driver.io.probe(
                self.driver
                    .transport
                    .as_ref()
                    .expect("monitoring requires a listener"),
            );
            // A shutdown waking the probe is local cancellation, not peer EOF.
            self.live()?;
            result.map_err(|e| self.cancel(Cancelled::PeerDisconnected(e.kind())))?;
        }
        Ok(())
    }

    /// Wait for a worker until an absolute application deadline. Keep the
    /// withdrawal guard alive around this call so that `?` drops it on
    /// cancellation. Ready replies win ties with the job deadline. The
    /// connection deadline and forced shutdown take priority over both. The deadline is one
    /// of the server's clock, see [`now`](Self::now).
    pub fn wait<T>(
        &self,
        rx: &mpsc::Receiver<T>,
        deadline: impl Into<Deadline>,
    ) -> Result<Wait<T>, Cancelled> {
        use mpsc::{RecvTimeoutError, TryRecvError};
        let deadline = deadline.into();
        loop {
            self.live()?;
            match rx.try_recv() {
                Ok(reply) => return Ok(Wait::Ready(reply)),
                Err(TryRecvError::Disconnected) => return Ok(Wait::Closed),
                Err(TryRecvError::Empty) => {}
            }
            self.check()?;
            let left = self.live()?;
            let wait = deadline.left(self.driver.io.now());
            if wait.is_zero() {
                return Ok(match rx.try_recv() {
                    Ok(reply) => Wait::Ready(reply),
                    Err(TryRecvError::Disconnected) => Wait::Closed,
                    Err(TryRecvError::Empty) => Wait::Expired,
                });
            }
            // real-time: neither a stop nor a clock ends a wait for the channel, so this looks now and then.
            let outcome = rx.recv_timeout(wait.min(left).min(self.wait_slice()));
            self.live()?;
            match outcome {
                Ok(reply) => return Ok(Wait::Ready(reply)),
                Err(RecvTimeoutError::Disconnected) => return Ok(Wait::Closed),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    pub(super) fn wait_slice(&self) -> std::time::Duration {
        if self.monitor {
            straumr_time::wait_step(self.driver.config.disconnect_poll_interval.get())
        } else {
            self.driver.io.read_slice()
        }
    }
}
