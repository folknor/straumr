use super::*;

/// The connection expired, was aborted, or lost its peer. Returning this
/// abandons the exchange without claiming to have answered the request.
#[derive(Debug, Clone, Copy)]
pub struct Cancelled(io::ErrorKind);

/// A reply channel closing does not establish whether a job ran. The
/// application must arbitrate withdrawal against claim on both failure paths.
#[derive(Debug, PartialEq, Eq)]
pub enum Wait<T> {
    Ready(T),
    Closed,
    Expired,
}

/// Borrowed for one callback. Cancellation is cooperative. After a successful
/// body with [ConnectionPolicy::CancelOnDisconnect], checks also sample TCP.
/// A FIN (including a write half-close) counts as disconnect. Extra bytes
/// cannot be another request in this mode and are discarded in bounded batches.
/// A claim can always race detection. The application owns the atomic choice
/// between withdrawing an unclaimed job and letting claimed work finish.
pub struct Context<'a> {
    driver: &'a Driver<'a>,
    monitor: bool,
    cancelled: Cell<Option<Cancelled>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(driver: &'a Driver<'a>, complete: bool) -> Self {
        Self {
            driver,
            monitor: complete && driver.config.connection == ConnectionPolicy::CancelOnDisconnect,
            cancelled: Cell::new(None),
        }
    }

    /// Accepted connection number, shared by all its exchanges.
    pub fn id(&self) -> u64 {
        self.driver.id()
    }

    /// What the TLS handshake settled, or nothing on a plain connection.
    #[cfg(feature = "tls")]
    pub fn tls(&self) -> Option<&crate::tls::Info> {
        self.driver.tls.map(secure::Session::info)
    }

    /// Remaining connection and shutdown budget, or MAX when unbounded.
    pub fn remaining(&self) -> Duration {
        self.driver.remaining().unwrap_or_default()
    }

    fn live(&self) -> Result<Duration, Cancelled> {
        if let Some(reason) = self.cancelled.get() {
            return Err(reason);
        }
        self.driver.remaining().map_err(|e| self.cancel(e.kind()))
    }

    fn cancel(&self, kind: io::ErrorKind) -> Cancelled {
        let reason = Cancelled(kind);
        self.cancelled.set(Some(reason));
        reason
    }

    /// Check before starting work and periodically during long operations.
    /// Cancellation is latched even if the callback ignores the result.
    pub fn check(&self) -> Result<(), Cancelled> {
        self.live()?;
        if self.monitor {
            let result = self.driver.probe();
            // A shutdown waking the probe is local cancellation, not peer EOF.
            self.live()?;
            result.map_err(|e| self.cancel(e.kind()))?;
        }
        Ok(())
    }

    /// Wait for a worker until an absolute application deadline. Keep the
    /// withdrawal guard alive around this call so that `?` drops it on
    /// cancellation. Ready replies win ties with the job deadline. The
    /// connection deadline and forced shutdown take priority over both.
    pub fn wait<T>(&self, rx: &mpsc::Receiver<T>, deadline: Instant) -> Result<Wait<T>, Cancelled> {
        use mpsc::{RecvTimeoutError, TryRecvError};
        loop {
            self.live()?;
            match rx.try_recv() {
                Ok(reply) => return Ok(Wait::Ready(reply)),
                Err(TryRecvError::Disconnected) => return Ok(Wait::Closed),
                Err(TryRecvError::Empty) => {}
            }
            self.check()?;
            let left = self.live()?;
            let wait = deadline.saturating_duration_since((self.driver.clock)());
            if wait.is_zero() {
                return Ok(match rx.try_recv() {
                    Ok(reply) => Wait::Ready(reply),
                    Err(TryRecvError::Disconnected) => Wait::Closed,
                    Err(TryRecvError::Empty) => Wait::Expired,
                });
            }
            let outcome = rx.recv_timeout(wait.min(left).min(Duration::from_millis(5)));
            self.live()?;
            match outcome {
                Ok(reply) => return Ok(Wait::Ready(reply)),
                Err(RecvTimeoutError::Disconnected) => return Ok(Wait::Closed),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl From<Cancelled> for io::Error {
    fn from(reason: Cancelled) -> Self {
        reason.0.into()
    }
}

impl Driver<'_> {
    fn probe(&self) -> io::Result<()> {
        #[cfg(feature = "tls")]
        if let Some(session) = self.tls {
            let budget = self.remaining()?.min(self.config.write_timeout);
            return session.probe(budget, &self.discarded);
        }
        probe(self.slot.expect("socket monitor").socket(), &self.discarded)
    }
}

// Only the driving thread performs I/O. Restore the mode even on EOF/error.
// Peeking would hide FIN behind unconsumed data indefinitely.
fn probe(mut socket: &endpoint::Endpoint, discarded: &Cell<bool>) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let mut buf = [0; 4096];
    let mut result = Ok(());
    for _ in 0..16 {
        match socket.read(&mut buf) {
            Ok(0) => {
                result = Err(io::ErrorKind::ConnectionAborted.into());
                break;
            }
            Ok(_) => discarded.set(true),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    socket.set_nonblocking(false)?;
    result
}
