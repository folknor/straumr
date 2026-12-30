//! Resource limits and defaults for SFTP sessions.

use crate::proto;
use std::num::NonZeroU32;
use std::time::Duration;

pub(crate) const IO_BUFFER: usize = 64 * 1024;
pub(crate) const STDERR_BUFFER: usize = 4096;

/// Threshold checked after reading, before appending. The shared queue
/// holds at most RECEIVE_BUFFER - 1 + IO_BUFFER bytes, plus one IO_BUFFER
/// in the reader so EOF is visible even with a full queue. These are live
/// byte counts. Vector spare capacity and the protocol session are separate.
pub(crate) const RECEIVE_BUFFER: usize = 1024 * 1024;
/// One swapped batch in the writer and one refilling queue each have this
/// much room, in addition to the session output. A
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
pub(crate) const OVERHEAD: u32 = 1024;

/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;

/// Maximum high-level file handles awaiting release per session.
pub const MAX_OPEN_FILES: usize = 4096;
/// Aggregate size of checked replies waiting for collection.
pub const REPLY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const HISTORY_BYTES: usize = 8 * 1024 * 1024;
/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;
/// Compact the consumed prefix when another maximum-size frame would cross this threshold.
/// Outstanding request slots and the per-frame encoder bound the queued bytes.
pub(crate) const OUTPUT_COMPACT_AT: usize =
    MAX_OUTSTANDING * proto::frame_len(proto::MAX_PACKET) + CLOSE_RESERVE * proto::MAX_CLOSE_FRAME;

/// The largest message accepted, excluding its four-byte length prefix.
pub const MAX_PACKET: usize = MAX_PACKET_BYTES as usize;
const MAX_PACKET_BYTES: u32 = 256 * 1024;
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
    DEFAULT_WINDOW as u64 * (proto::frame_len(DEFAULT_CHUNK as usize) as u64 + OVERHEAD as u64)
        <= SEND_BUFFER as u64
);
pub(crate) const MAX_WINDOW: usize = MAX_OUTSTANDING / 2;
pub(crate) const MAX_CHUNK: u32 = MAX_PACKET_BYTES - OVERHEAD;
// CLOSE already includes the length, type, request id and counted handle.
// WRITE adds the offset and the byte count.
const WRITE_FRAMING: usize = proto::MAX_CLOSE_FRAME + size_of::<u64>() + size_of::<u32>();
const _: () = assert!(OVERHEAD as usize >= WRITE_FRAMING);
const _: () = assert!(WRITE_FRAMING + UNSTATED_LIMIT as usize <= 34_000);
const _: () = assert!(MAX_PACKET <= u32::MAX as usize);

use crate::types::{ChunkSize, SessionTimeout, TransferWindow};
pub(crate) const CONNECT: SessionTimeout =
    SessionTimeout::checked(Duration::from_secs(30)).unwrap();
pub(crate) const IDLE: SessionTimeout = SessionTimeout::checked(Duration::from_secs(60)).unwrap();
pub(crate) const SHUTDOWN: SessionTimeout =
    SessionTimeout::checked(Duration::from_secs(5)).unwrap();
pub(crate) const LAST_WORDS: SessionTimeout =
    SessionTimeout::checked(Duration::from_secs(2)).unwrap();
pub(crate) const CHUNK: ChunkSize = ChunkSize::new(DEFAULT_CHUNK).unwrap();
pub(crate) const WINDOW: TransferWindow = TransferWindow::new(DEFAULT_WINDOW).unwrap();
pub(crate) const LISTING_BYTES: usize = 256 * 1024 * 1024;

// OpenSSH askpass line, legacy key prompt and DNS presentation bounds.
pub(crate) const SECRET_BYTES: usize = 1023;
pub(crate) const PROMPT_BYTES: usize = 100;
pub(crate) const HOST_BYTES: usize = 253;

// Evidence retained by the codec and the display budgets are independent.
pub(crate) const CAPTURE: usize = 120;
pub(crate) const QUOTED_TEXT: usize = 120;
pub(crate) const EXAMPLES: usize = 3;
const _: () = assert!(CAPTURE >= proto::PREFIX && QUOTED_TEXT >= 8);

/// Probe unknown lengths with one request before growing the pipeline.
pub(crate) const FIRST_READS: usize = 1;
pub(crate) fn ramp(current: usize, maximum: usize) -> usize {
    (current * 2).min(maximum)
}

#[test]
fn settings_session() {
    let opts = crate::SessionOptions::default();
    let guide = include_str!("../../../docs/timeouts-and-errors.md");
    for (field, time) in [
        ("connect_timeout", opts.connect_timeout),
        ("idle_timeout", opts.idle_timeout),
        ("shutdown_timeout", opts.shutdown_timeout),
        ("last_words_timeout", opts.last_words_timeout),
    ] {
        assert!(guide.contains(&format!("| `{field}` | {} s |", time.get().as_secs())));
    }
    let mut n = FIRST_READS;
    for expected in [1, 2, 4, 7, 7] {
        assert_eq!(n, expected);
        n = ramp(n, 7);
    }
    let mut out = Vec::new();
    let data = vec![0; MAX_CHUNK as usize];
    proto::Request::Write {
        handle: &crate::Handle::raw(vec![0; MAX_HANDLE]),
        offset: crate::Offset::default(),
        data: &data,
    }
    .encode(crate::RequestId::new(1), &mut out)
    .unwrap();
    assert_eq!(out.len(), WRITE_FRAMING + data.len());
}

/// Bound the number and combined path length of missing directories in create_dir_all.
pub(crate) const MISSING_DIRS: usize = 1024;
pub(crate) const MISSING_DIR_BYTES: usize = 8 * 1024 * 1024;
