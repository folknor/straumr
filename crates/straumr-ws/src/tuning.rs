//! Internal resource limits and scheduling defaults.

/// Stream calls or immediate repolls per driver turn.
pub(crate) const TURN: usize = 64;
/// Stack buffer for opening and idle reads.
pub(crate) const STACK_READ: usize = 4096;
/// How long to wait for a refused client to close, and how much to throw away of what
/// it still sends. As much as straumr-server does by default.
pub(crate) const GOODBYE_TIME: core::time::Duration = core::time::Duration::from_secs(1);
pub(crate) const GOODBYE_BYTES: usize = 1024 * 1024;
/// Offered names across all subprotocol fields.
pub(crate) const MAX_PROTOCOLS: usize = 64;
/// The largest head accepted, request line and fields together.
pub(crate) const MAX_HEAD: usize = 16 * 1024;
// A parts adapter may need both the full retained-text allowance and
// a separate allowance for field names, separators and unretained fields.
pub(crate) const MAX_PARTS: usize = 2 * MAX_HEAD;
/// What one read counts for at least, whatever it brought, so that a stream
/// that gives a byte at a time, or none, ends the search as well.
pub(crate) const SEARCH_READ: usize = 1024;
/// Bytes per masking refill from either source (four bytes per key).
pub(crate) const OS_BATCH: usize = 1024;
/// Smallest input allocation.
pub(crate) const INPUT_MIN: usize = 4096;
/// Data messages at least this long are moved out of the reader by
/// `poll_message`; shorter ones are copied, and their buffer reused.
pub(crate) const MOVE_MIN: usize = 4096;
/// Output already written beyond this is compacted away eagerly.
pub(crate) const OUT_COMPACT: usize = 64 * 1024;
/// How far ahead of the bytes that arrived a claim may reserve: eight
/// times them (or the input buffer, when more). A 1 MiB frame then regrows
/// once, from 64 KiB, instead of doubling up from the first read.
pub(crate) const AHEAD_FACTOR: usize = 8;
