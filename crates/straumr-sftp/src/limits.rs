//! Resource limits and defaults for SFTP sessions.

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
/// The size of the buffer from which OpenSSH log.c do_log writes a line of its log, with
/// everything in it escaped. So a longer line is none of those, and is not looked at.
pub(crate) const LINE_MAX: usize = 4 * 1024 + 128;

/// How many ended changes, and how many atomic uploads, are kept for a caller
/// that does not ask.
pub(crate) const MOST_KEPT: usize = 1024;

// A v3 peer must accept 34000-byte packets. Leave room for request
// fields and the handle even when the configured chunk grows.
pub(crate) const UNSTATED_LIMIT: u32 = 32 * 1024;
/// How many requests may await a reply.
pub const MAX_OUTSTANDING: usize = 1024;

/// Maximum high-level file handles awaiting release per session.
pub const MAX_OPEN_FILES: usize = 4096;
/// Aggregate size of checked replies waiting for collection.
pub const REPLY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const HISTORY_BYTES: usize = 8 * 1024 * 1024;
/// How many more may be outstanding to close handles during cleanup.
pub(crate) const CLOSE_RESERVE: usize = 1024;
/// The largest message accepted, excluding its four-byte length prefix.
pub const MAX_PACKET: usize = MAX_PACKET_BYTES as usize;
pub(crate) const MAX_PACKET_BYTES: u32 = 256 * 1024;
/// The longest handle the protocol allows.
pub const MAX_HANDLE: usize = 256;
/// What a write with the longest handle has besides its data: type, request number, handle,
/// offset and length. The codec asserts it.
pub(crate) const WRITE_HEADER: u32 = 1 + 4 + (4 + 256) + 8 + 4;
/// The most data that any write can carry.
pub(crate) const MAX_CHUNK: u32 = MAX_PACKET_BYTES - WRITE_HEADER;
// Recycle a few large DATA buffers to avoid an allocation per read reply.
pub(crate) const SPARE_DATA: usize = 4;

pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(86_400);
pub(crate) const CONNECT: Duration = Duration::from_secs(30);
pub(crate) const IDLE: Duration = Duration::from_secs(60);
pub(crate) const SHUTDOWN: Duration = Duration::from_secs(5);
pub(crate) const LAST_WORDS: Duration = Duration::from_secs(2);
pub(crate) const DEFAULT_CHUNK: u32 = 32 * 1024;
pub(crate) const DEFAULT_WINDOW: usize = 64;
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 1_000_000;

pub(crate) const MAX_WINDOW: usize = MAX_OUTSTANDING / 2;
pub(crate) const LISTING_BYTES: usize = 256 * 1024 * 1024;

// OpenSSH askpass line, legacy key prompt and DNS presentation bounds.
pub(crate) const SECRET_BYTES: usize = 1023;
pub(crate) const PROMPT_BYTES: usize = 100;
pub(crate) const HOST_BYTES: usize = 253;

// Evidence retained by the codec and the display budgets are independent.
pub(crate) const CAPTURE: usize = 120;
pub(crate) const QUOTED_TEXT: usize = 120;
pub(crate) const EXAMPLES: usize = 3;
const _: () = assert!(QUOTED_TEXT >= 8);

/// Probe unknown lengths with one request before growing the pipeline.
pub(crate) const FIRST_READS: usize = 1;
pub(crate) fn ramp(current: usize, maximum: usize) -> usize {
    (current * 2).min(maximum)
}

/// Bound the number and combined path length of missing directories in create_dir_all.
pub(crate) const MISSING_DIRS: usize = 1024;
pub(crate) const MISSING_DIR_BYTES: usize = 8 * 1024 * 1024;

/// Threads of all blocking sessions. Descendants and foreign readers can hold a pipe, and its
/// thread with it, indefinitely.
pub(crate) const WORKERS: usize = 1024;
/// Processes that are being prepared or started on blocking threads of a runtime.
#[cfg(feature = "tokio")]
pub(crate) const STARTS: usize = 32;
/// Steps on local files on blocking threads of a runtime.
#[cfg(feature = "tokio")]
pub(crate) const LOCAL_JOBS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_peer_waits_longer_than_a_session_pauses() {
        assert!(straumr_test_support::HEIR_PAUSE >= 4 * straumr_host::process::LIVE_POLL_MAX);
    }

    #[test]
    fn the_window_grows_to_its_maximum() {
        let mut n = FIRST_READS;
        for expected in [1, 2, 4, 7, 7] {
            assert_eq!(n, expected);
            n = ramp(n, 7);
        }
    }

    #[test]
    fn guide_sftp() {
        use straumr_test_support::guide::{TIMEOUTS, tables, time};
        let options = crate::settings::SessionOptions::default();
        macro_rules! field {
            ($field:ident) => {
                (
                    concat!("`", stringify!($field), "`"),
                    time(options.$field.get()),
                )
            };
        }
        tables(
            "sftp",
            &[(
                TIMEOUTS,
                &[
                    field!(connect_timeout),
                    field!(idle_timeout),
                    field!(shutdown_timeout),
                    field!(last_words_timeout),
                ],
            )],
        );
    }
}
