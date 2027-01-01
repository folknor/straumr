//! The numbers of HTTP/2 that somebody has chosen, as `tuning.rs` of the crate has those of
//! the rest.
//!
//! What a caller can set is in [`Config`](super::conn::Config).
//!
//! The proportions of a calculation stay with it: a third of a window in `conn/window.rs`
//! (`credit_is_due`), half the table in `hpack/encoder.rs`, and all the factors of the
//! estimate in `conn/bdp.rs`.

use std::time::Duration;

/// Maximum number of parameters inspected for Debug.
pub(crate) const SETTINGS_PREVIEW: usize = 8;

// The defaults of `h2::conn::Config`. What is not here is an initial value of HTTP/2 or
// follows from `Limits`.

pub(crate) const STREAMS: u32 = 100;
pub(crate) const STREAM_WINDOW: u32 = 256 * 1024;
pub(crate) const CONNECTION_WINDOW: u32 = 1024 * 1024;
/// A field block may take this much, or as much as the field list if that is more.
pub(crate) const LEAST_HEADER_BLOCK: u32 = 64 * 1024;
/// The `CONTINUATION` frames of a block beside those that its size needs.
pub(crate) const SPARE_CONTINUATIONS: u32 = 32;
/// Default high-water mark for queued HTTP/2 output.
pub(crate) const OUTPUT: u32 = 256 * 1024;
/// Decoded bytes in one atomic outgoing HTTP/2 field section.
pub(crate) const OUTGOING_SECTION: usize = 256 * 1024;
/// The three budgets below are for each concurrent stream, as if there were at least so many.
pub(crate) const LEAST_STREAMS: u32 = 100;
pub(crate) const RESETS_PER_STREAM: u32 = 2;
pub(crate) const CONTROLS_PER_STREAM: u32 = 10;
pub(crate) const UNREAD_PER_STREAM: u32 = 10;
/// The resets that a completed response pays for.
pub(crate) const RESETS_PER_RESPONSE: u32 = 4;
/// The control frames that a piece of work pays for.
pub(crate) const CONTROLS_PER_WORK: u32 = 10;

// HTTP/2, without a setting.

/// Streams that this side has reset are remembered, for what the peer had still sent on
/// them: at least so many.
pub(crate) const LEAST_LATE: usize = 256;
/// And at least so many for each stream that may be open, or that is.
pub(crate) const LATE_PER_STREAM: usize = 2;
/// Window updates earned by each KiB of `DATA` sent: one for the stream and one
/// for the connection.
pub(crate) const UPDATES_PER_KIB: u32 = 2;
/// The most of this credit there can be: both windows given back for 16 MiB, a KiB at a time.
/// An update without credit is paid for as a control frame.
pub(crate) const MAX_UPDATES: u32 = UPDATES_PER_KIB * 16 * 1024;
/// The most debug data in a `GOAWAY`, which fits into a frame for any peer.
pub(crate) const MAX_DEBUG: usize = 1024;
/// The adaptive receive window grows no further. Past this, TCP's own flow control is likely
/// the limit.
pub(crate) const WIDEST_WINDOW: u32 = 16 << 20;
/// From the first sample for the adaptive window to the next. This is no minimum: the delay
/// halves whenever a sample widens the window. `h2/conn/bdp.rs` has the rest of the schedule.
pub(crate) const FIRST_SAMPLE_DELAY: Duration = Duration::from_millis(100);
/// The longest delay between two samples, once the window holds still.
pub(crate) const LONGEST_SAMPLE_DELAY: Duration = Duration::from_secs(10);
/// Bytes behind the prefix of an HPACK integer. This bounds the size of integers and the
/// length of overlong encodings, and with that the largest table that can be set.
pub(crate) const MAX_CONTINUATION: u32 = 4;
/// The longest `:method` that is kept although there was no room for it. Those in
/// the registry are shorter.
pub(crate) const METHOD_ROOM: usize = 32;

/// Leave room for one more complete frame while a driver processes the first.
const INPUT_FRAMES: usize = 2;
const _: () = assert!(INPUT_FRAMES >= 1);
pub(crate) const fn input_capacity(payload: u32) -> usize {
    INPUT_FRAMES * (super::frame::HEADER_LEN + payload as usize)
}

/// Unchanged window samples before increasing the interval.
pub(crate) const STABLE_SAMPLES: u32 = 2;

/// HPACK strings use a seven-bit length prefix.
pub(crate) const MAX_STRING: usize = 127 + ((1 << (7 * MAX_CONTINUATION)) - 1);
