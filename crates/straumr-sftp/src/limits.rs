//! Resource limits and defaults for SFTP sessions.

use crate::proto;
use std::num::NonZeroU32;
use std::time::Duration;

pub(crate) const IO_BUFFER: usize = 64 * 1024;
pub(crate) const STDERR_BUFFER: usize = 4096;

/// Received bytes held for the caller before the reader stops reading.
pub(crate) const RECEIVE_BUFFER: usize = 1024 * 1024;
/// Once this much is held for the writer, the rest stays in the session. A
/// default window fits, so a caller that blocks in its own source has left nothing
/// behind.
pub(crate) const SEND_BUFFER: usize = 4 * 1024 * 1024;

pub(crate) const STDERR_TAIL: usize = 16 * 1024;
pub(crate) const REAP_BACKOFF_INITIAL: Duration = Duration::from_millis(1);
pub(crate) const REAP_BACKOFF_MAX: Duration = Duration::from_millis(50);

#[test]
fn sftp_peer_waits_longer_than_a_session_pauses() {
    assert!(straumr_test_support::HEIR_PAUSE >= 4 * REAP_BACKOFF_MAX);
}
/// The pauses double. They start over after each piece of stderr on Windows, so slower growth
/// would ask many times more, and being late costs only the end of a session.
pub(crate) const REAP_BACKOFF_PART: NonZeroU32 = NonZeroU32::MIN;

/// The size of the buffer from which OpenSSH log.c do_log writes a line of its log, with
/// everything in it escaped. So a longer line is none of those, and is not looked at.
pub(crate) const LINE_MAX: usize = 4 * 1024 + 128;

/// How many ended changes, and how many atomic uploads, are kept for a caller
/// that does not ask.
pub(crate) const MOST_KEPT: usize = 1024;

// A v3 peer must accept 34000-byte packets. Leave room for request
// fields and the handle even when the configured chunk grows.
pub(crate) const UNSTATED_LIMIT: u32 = 32 * 1024;
/// Room for everything in a write request besides its data.
pub(crate) const OVERHEAD: u64 = 1024;

/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;
/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;
/// Compact the consumed prefix when another maximum-size frame would cross this threshold.
/// Outstanding request slots and the per-frame encoder bound the queued bytes.
pub(crate) const OUTPUT_COMPACT_AT: usize =
    MAX_OUTSTANDING * proto::frame_len(proto::MAX_PACKET) + CLOSE_RESERVE * proto::MAX_CLOSE_FRAME;

/// The largest message accepted, excluding its four-byte length prefix.
pub const MAX_PACKET: usize = 256 * 1024;
/// The longest handle the protocol allows.
pub const MAX_HANDLE: usize = 256;
// Recycle a few large DATA buffers to avoid an allocation per read reply.
pub(crate) const SPARE_DATA: usize = 4;

pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(86_400);
pub(crate) const DEFAULT_CHUNK: u32 = 32 * 1024;
pub(crate) const DEFAULT_WINDOW: usize = 64;
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 1_000_000;

// A full default window of framed writes fits in the blocking send buffer.
const _: () = assert!(
    DEFAULT_WINDOW as u64 * (proto::frame_len(DEFAULT_CHUNK as usize) as u64 + OVERHEAD)
        <= SEND_BUFFER as u64
);
const _: () = assert!(DEFAULT_WINDOW <= MAX_OUTSTANDING / 2);
