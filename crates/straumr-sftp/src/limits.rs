//! Session and driver resource limits.
//!
//! The blocking driver also bounds its receive and send queues. The Tokio
//! driver's outgoing queue is bounded indirectly by the session's request
//! count and the wire packet limit. Transfers use at most half the available
//! request slots for their window.
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

pub(crate) const IO_BUFFER: usize = 64 * 1024;
pub(crate) const STDERR_BUFFER: usize = 4096;
pub(crate) const DEFAULT_CHUNK: u32 = 32 * 1024;
pub(crate) const DEFAULT_WINDOW: usize = 64;
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 1_000_000;
// Recycle a few large DATA buffers to avoid an allocation per read reply.
pub(crate) const SPARE_DATA: usize = 4;

/// The largest message accepted, excluding its four-byte length prefix.
pub const MAX_PACKET: usize = 256 * 1024;

/// The longest handle the protocol allows.
pub const MAX_HANDLE: usize = 256;

/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(86_400);

pub(crate) fn validate_timeout(timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > MAX_TIMEOUT {
        return Err(Error::InvalidConfig(
            "timeouts must be positive and at most one day".into(),
        ));
    }
    Ok(())
}

pub(crate) fn deadline(start: Instant, timeout: Duration) -> Result<Instant> {
    validate_timeout(timeout)?;
    checked_deadline(start, timeout)
        .ok_or_else(|| Error::InvalidConfig("the deadline cannot be represented".into()))
}

pub(crate) fn checked_deadline(start: Instant, timeout: Duration) -> Option<Instant> {
    start.checked_add(timeout)
}

/// Room for everything in a write request besides its data.
pub(crate) const OVERHEAD: u64 = 1024;

/// Memory one listing may take.
pub(crate) const MAX_LISTING: usize = 256 * 1024 * 1024;

/// Received bytes held for the caller before the reader stops reading.
pub(crate) const RECEIVE_BUFFER: usize = 1024 * 1024;

/// Once this much is held for the writer, the rest stays in the session. A
/// default window fits, so a caller that blocks in its own source has left nothing
/// behind.
pub(crate) const SEND_BUFFER: usize = 4 * 1024 * 1024;

/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;

pub(crate) const STDERR_TAIL: usize = 16 * 1024;
pub(crate) const REAP_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
pub(crate) const REAP_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// Maximum buffered request bytes, including framing and the close reserve.
pub(crate) const OUTPUT_BUFFER: usize =
    MAX_OUTSTANDING * (MAX_PACKET + 4) + CLOSE_RESERVE * (MAX_HANDLE + 13);
