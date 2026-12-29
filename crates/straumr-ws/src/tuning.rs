//! Internal resource limits and scheduling defaults.

/// Stream calls or immediate repolls per driver turn.
pub(crate) const TURN: usize = 64;
/// So many different things are told of one turn with the connection that each is about. A
/// turn is that of one connection, and only a transport that drives others adds to it.
#[cfg(feature = "tokio")]
pub(crate) const REPORTS_KEPT: usize = 8;
/// Stack buffer for opening and idle reads.
pub(crate) const STACK_READ: usize = 4096;
/// Offered names across all subprotocol fields.
pub(crate) const MAX_PROTOCOLS: usize = 64;
/// The largest opening request, request line and fields together, that a server reads and
/// a client writes unless it is told otherwise.
pub(crate) const REQUEST_HEAD: usize = 16 * 1024;
/// All response heads of one opening together, by default. A refusal can come from a whole website, with
/// its cookies and policies.
pub(crate) const RESPONSE_HEADS: usize = 64 * 1024;
/// The bounds of both settings. A head of the most is still within the limits that HTTP core
/// has for each of its parts.
pub(crate) const HEAD_MIN: usize = 256;
pub(crate) const HEAD_MOST: usize = 16 * 1024 * 1024;
/// What one read counts for at least, whatever it brought, so that a stream
/// that gives a byte at a time, or none, ends the search as well.
pub(crate) const SEARCH_READ: usize = 1024;
/// Immediate retries after the last-answer deadline, across driver turns.
pub(crate) const SEARCH_RETRIES: usize = 64;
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

// Independent buffer budgets even where the initial sizes agree.
pub(crate) const DEFAULT_SEND_FRAME: u64 = 1024 * 1024;
pub(crate) const DEFAULT_MAX_MESSAGE: u64 = 16 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_OUTPUT: u64 = 32 * 1024 * 1024;
pub(crate) const DEFAULT_INPUT_BUFFER: usize = 64 * 1024;
pub(crate) const DEFAULT_RETAIN: usize = 64 * 1024;
pub(crate) const DEFAULT_SEND_AHEAD: usize = 64 * 1024;
pub(crate) const DEFAULT_CLOSE_SEARCH: usize = 1024 * 1024;
pub(crate) const MIN_INPUT_BUFFER: usize = 256;
pub(crate) const MAX_INPUT_BUFFER: usize = 1024 * 1024;
#[cfg(feature = "dial")]
pub(crate) const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const DEFAULT_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub(crate) const DEFAULT_MESSAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const OPENING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Reservation for a typical switching-protocols answer. Longer answers grow.
pub(crate) const RESPONSE_RESERVE: usize = 160;

#[test]
fn settings_guide() {
    let guide = include_str!("../../../docs/timeouts-and-errors.md");
    assert!(guide.contains(&format!("from {HEAD_MIN} B to {} MiB", HEAD_MOST >> 20)));
    assert!(guide.contains(&format!(
        "Input buffer ({MIN_INPUT_BUFFER} B to {} MiB)",
        MAX_INPUT_BUFFER >> 20
    )));
    assert!(guide.contains(&format!("at least {} KiB per read", SEARCH_READ >> 10)));
}
