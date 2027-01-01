use std::io::{self, ErrorKind};

/// One turn of immediate attempts. Polling drivers charge every call.
/// Blocking drivers charge consecutive interruptions and reset on progress
/// or on an answer such as "not now". A wait is no attempt and costs nothing.
#[derive(Debug)]
pub struct Budget(usize);

impl Default for Budget {
    fn default() -> Self {
        Self(Self::LIMIT)
    }
}

impl Budget {
    /// Attempts permitted in a fresh turn.
    pub const LIMIT: usize = crate::tuning::ATTEMPTS;

    /// Reserve one attempt before polling.
    #[must_use]
    pub fn spend(&mut self) -> bool {
        if self.0 == 0 {
            return false;
        }
        self.0 -= 1;
        true
    }

    /// Charge a completed inconclusive attempt before retrying.
    pub fn retry(&mut self) -> io::Result<()> {
        if self.spend() && self.0 > 0 {
            Ok(())
        } else {
            Err(crate::stream::deferred())
        }
    }

    /// Pass interruptions to the driver until it must give control back.
    pub fn observe<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::Interrupted)
        {
            self.retry()?;
        } else {
            *self = Self::default();
        }
        result
    }
}
