//! What a connection starts with, for the two that make many of the same kind.
//!
//! It is no public object that is checked as a whole. No value of one setting forbids one of
//! another, a deadline belongs to one opening, and the clock is chosen with the driver.

use core::time::Duration;

use crate::{Connection, Keepalive, Limits};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionSettings {
    pub(crate) limits: Limits,
    pub(crate) keepalive: Keepalive,
    /// None is off.
    pub(crate) write_timeout: Option<Duration>,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionSettings {
    pub(crate) const fn new() -> Self {
        Self {
            limits: Limits::new(),
            keepalive: Keepalive::new(),
            write_timeout: None,
        }
    }

    pub(crate) fn apply(&self, connection: Connection) -> Connection {
        connection
            .with_limits(self.limits)
            .with_keepalive(self.keepalive)
            .write_limit(self.write_timeout)
    }
}
