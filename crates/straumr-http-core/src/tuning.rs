//! The numbers of this crate that somebody has chosen: default budgets, the bounds of the
//! settings, limits that no setting changes, and sizes of buffers. In the rest of the crate a
//! constant that is a number or a time comes from a wire format or from other values, which
//! `brokkr.toml` checks by its form.
//!
//! What a caller can set is in [`Limits`](crate::Limits) and in
//! `h2::conn::Config`, and
//! [`Setting::bounds`](crate::Setting::bounds) has the ranges.
//!
//! The proportions of a calculation stay with it: a third of a window in `h2/conn/window.rs`
//! (`credit_is_due`), half the table in `h2/hpack/encoder.rs`, and all the factors of the
//! estimate in `h2/conn/bdp.rs`.

// Charges for structured sections and HPACK storage.
pub(crate) const FIELD_COST: usize = 4;
pub(crate) const COOKIE_JOIN: usize = 2;
pub(crate) const CONTROL_ROOM: usize = 256;
#[cfg(any(test, feature = "h2"))]
pub(crate) const STREAM_FIELD_COST: usize = 28;

// The bounds of settings.

/// Upper bound for each separate budget (start line, header section, trailer
/// section, chunk line, ...). The buffer is sized from those separate budgets
/// (see [`Limits::buffer_capacity`](crate::Limits::buffer_capacity)), so this cap is what keeps
/// every buffer offset inside `u32` and every buffer allocation sane. The combined
/// [`max_head_bytes`](crate::Limits::max_head_bytes) budget may go to twice this,
/// the most the start line and header section can add up to, but it only
/// ever lowers that sum.
pub(crate) const HARD_CAP: usize = 16 * 1024 * 1024;
/// The most fields that can be allowed in a head or in trailers.
pub(crate) const MAX_FIELDS: usize = 65_536;
/// The most requests that a client can be allowed to have outstanding at once.
pub(crate) const MAX_PIPELINE_DEPTH: u8 = 32;

// The defaults of `Limits`. What has a budget of its own is held to its default here until it
// is set, or to the budget of the head if that is lower: whoever lowers that wants less
// of all of it, but whoever raises it has not asked for more of the rest.

pub(crate) const START_LINE: usize = 8 * 1024;
pub(crate) const HEADER_BYTES: usize = 16 * 1024;
pub(crate) const HEADERS: usize = 100;
pub(crate) const FIELD_LINE: usize = 8 * 1024;
pub(crate) const TRAILER_BYTES: usize = 16 * 1024;
pub(crate) const TRAILER_FIELDS: usize = 100;
pub(crate) const CHUNK_LINE: usize = 8 * 1024;
pub(crate) const CHUNK_EXTENSION_BYTES: usize = 16 * 1024;
pub(crate) const INTERIM_BYTES: usize = 16 * 1024;
/// Informational responses before the final one.
pub(crate) const INTERIM: u16 = 16;
/// One request at a time, so no pipelining.
pub(crate) const PIPELINE_DEPTH: u8 = 1;
pub(crate) const BODY: u64 = 1024 * 1024;

// HTTP/1.1, without a setting.

/// Bytes of buffer space, beyond the head budget, used to stream body data.
pub(crate) const BODY_WINDOW: usize = 16 * 1024;
/// Smallest allocation of an input buffer, so tiny connections do not reallocate repeatedly.
pub(crate) const MIN_ALLOC: usize = 4096;
/// The most hex digits a chunk size may have, leading zeros included: as many
/// as a `u64` holds, so no size within it overflows. Refusing longer runs of
/// zeros costs nothing legitimate.
pub(crate) const MAX_CHUNK_DIGITS: usize = u64::BITS as usize / 4;
/// Empty elements in the `transfer-encoding` of a response, all its fields together. RFC 9110
/// section 5.6.1.2 has a recipient take a reasonable number of them. A request may have none.
pub(crate) const EMPTY_CODINGS: usize = 16;
/// The fields of an upgrade that are kept without an allocation, which is enough for the
/// opening of a typical browser. More of them are kept too, within the budget of the head.
pub(crate) const INLINE_FIELDS: usize = 16;

#[cfg(feature = "h2")]
pub(crate) use http2::*;
#[cfg(feature = "h2")]
mod http2 {
    use std::time::Duration;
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
        INPUT_FRAMES * (crate::h2::frame::HEADER_LEN + payload as usize)
    }

    /// Unchanged window samples before increasing the interval.
    pub(crate) const STABLE_SAMPLES: u32 = 2;

    /// HPACK strings use a seven-bit length prefix.
    pub(crate) const MAX_STRING: usize = 127 + ((1 << (7 * MAX_CONTINUATION)) - 1);
}

/// Work after writing a refusal, giving the peer time to read it before a reset.
#[derive(Debug, Clone, Copy)]
pub struct RefusalDrain {
    pub timeout: std::time::Duration,
    pub bytes: usize,
}
impl RefusalDrain {
    /// Shared by HTTP and WebSocket servers.
    pub const DEFAULT: Self = Self {
        timeout: std::time::Duration::from_secs(1),
        bytes: 1024 * 1024,
    };
}
