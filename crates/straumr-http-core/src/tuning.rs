//! The numbers of this crate that somebody has chosen: default budgets, the bounds of the
//! settings, limits that no setting changes, and sizes of buffers. In the rest of the crate a
//! constant that is a number or a time comes from a wire format or from other values, which
//! `brokkr.toml` checks by its form.
//!
//! Those of HTTP/2 are in `h2/tuning.rs`.
//!
//! What a caller can set is in [`Limits`](crate::Limits), and
//! [`Setting::bounds`](crate::Setting::bounds) has the ranges.

// The size of a Debug preview, independent of wire limits.
pub(crate) const PREVIEW: usize = 8;
pub(crate) const PREVIEW_NAME_BYTES: usize = 64;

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
