//! HTTP/2 configuration bounds and projection budget.
use super::{frame, hpack};
use crate::{HeaderField, Limits, limits::lower, tuning::PROTOCOL_ROOM};
// Leave room for one additional maximum frame, including its header.
// Representability alone does not guarantee available memory.
const fn buffer_limit(ceiling: u64) -> u64 {
    let available =
        ceiling.saturating_sub(frame::MAX_FRAME_SIZE_LIMIT as u64 + frame::HEADER_LEN as u64);
    if available < u32::MAX as u64 {
        available
    } else {
        u32::MAX as u64
    }
}

#[test]
fn buffer_limits_leave_frame_room() {
    assert_eq!(
        buffer_limit(i32::MAX as u64),
        i32::MAX as u64 - 16_777_215 - 9
    );
    assert_eq!(buffer_limit(i64::MAX as u64), u32::MAX as u64);
}

impl Limits {
    /// How large an HTTP/2 field list has to be allowed to be so that it is
    /// these limits that bind, for a head and for trailers, whatever fields there
    /// are, and with as many separate cookies beside them as there may be fields.
    ///
    /// Three things can still make a list too large whose rendering in HTTP/1.1 is
    /// within the limits: more cookies than that, and two values that the
    /// rendering leaves out. Those are a long `:protocol`, and a `host` beside
    /// `:authority` that is longer than a field line may be.
    pub(crate) const fn field_list_size(&self) -> u32 {
        /// A list counts 32 bytes for a field beside its name and value. A line has
        /// four, for its colon, space and end.
        const PER_LINE: usize = hpack::FIELD_OVERHEAD - crate::wire::FIELD_OVERHEAD;
        /// All cookies are one line in HTTP/1.1, where each has two bytes for
        /// what separates it from the next. In a list each has its name and 32 bytes.
        const JOIN: usize = crate::wire::COOKIE_SEPARATOR.len();
        const PER_COOKIE: usize = hpack::field_size(b"cookie".len(), 0) - JOIN;
        /// The five pseudo-fields cost 198 bytes beside their values. The scheme
        /// takes up to five, `CONNECT` is four longer than the `GET` it is written as,
        /// and a `host` beside the authority costs 28 more than its line. The rest is
        /// for the name of a protocol.
        const PSEUDO: usize = hpack::field_size(b":method".len(), b"CONNECT".len() - b"GET".len())
            + hpack::field_size(b":scheme".len(), b"https".len())
            + hpack::field_size(b":authority".len(), 0)
            + hpack::field_size(b":path".len(), 0)
            + hpack::field_size(b":protocol".len(), PROTOCOL_ROOM)
            + PER_LINE;
        /// An empty value behind a name of one byte.
        const SHORTEST_LINE: usize = crate::wire::FIELD_OVERHEAD + 1;

        let section = lower(self.max_header_bytes(), self.max_head_bytes());
        let line = lower(self.max_field_line(), section);
        // The worst that fits into the bytes. A cookie costs more than another field and
        // takes less of them, so there are as many of those as there can be.
        let cookies = lower(self.max_headers(), line / JOIN);
        let others = lower(
            self.max_headers(),
            (section - JOIN * cookies) / SHORTEST_LINE,
        );
        // A host beside the authority is there twice, and written once.
        let head = self.max_head_bytes() + PER_COOKIE * cookies + PER_LINE * others + line + PSEUDO;
        // Cookies are not joined in trailers.
        let trailers = self.max_trailer_bytes()
            + PER_LINE
                * lower(
                    self.max_trailer_fields(),
                    self.max_trailer_bytes() / SHORTEST_LINE,
                );
        let size = if head > trailers { head } else { trailers };
        // The caps on each keep this far below the most there is.
        if size > u32::MAX as usize {
            u32::MAX
        } else {
            #[allow(clippy::cast_possible_truncation)] // Just checked.
            {
                size as u32
            }
        }
    }
}
pub(crate) const BLOCK: (u64, u64) = (1, buffer_limit(isize::MAX as u64));
pub(crate) const WINDOW: (u64, u64) = (frame::INITIAL_WINDOW_SIZE as u64, frame::MAX_WINDOW as u64);
pub(crate) const FRAME: (u64, u64) = (
    frame::DEFAULT_MAX_FRAME_SIZE as u64,
    frame::MAX_FRAME_SIZE_LIMIT as u64,
);
pub(crate) const TABLE: (u64, u64) = (0, hpack::MAX_TABLE_SIZE as u64);
pub(crate) const LIST: (u64, u64) = (
    HeaderField::new(b":status", b"200").size() as u64,
    Limits::ceilings().field_list_size() as u64,
);
pub(crate) const OUTPUT: (u64, u64) = (
    frame::HEADER_LEN as u64 + 1,
    buffer_limit(isize::MAX as u64),
);
