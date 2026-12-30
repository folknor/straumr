//! HTTP/2 configuration bounds and decoded storage budget.
use super::{frame, hpack};
use crate::{
    HeaderField, Limits,
    limits::lower,
    tuning::{CONTROL_ROOM, COOKIE_JOIN, FIELD_COST},
};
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
    /// Default decoded storage reservation. Count the HPACK surcharge for
    /// ordinary fields and split cookies separately. A second spelling of
    /// the authority gets one field's room. The fixed reserve covers the
    /// pseudo-field names, their indexing costs and protocol metadata.
    pub(crate) const fn field_list_size(&self) -> u32 {
        let per_field = hpack::FIELD_OVERHEAD - FIELD_COST;
        const PER_COOKIE: usize = hpack::field_size(b"cookie".len(), 0) - COOKIE_JOIN;

        let min_field = FIELD_COST + 1;
        let section = lower(self.max_header_bytes(), self.max_head_bytes());
        let line = lower(self.max_field_line(), section);
        // The worst that fits into the bytes. A cookie costs more than another field and
        // takes less of them, so there are as many of those as there can be.
        let cookies = lower(self.max_headers(), line / COOKIE_JOIN);
        let others = lower(
            self.max_headers(),
            (section - COOKIE_JOIN * cookies) / min_field,
        );
        // A host beside the authority is there twice, and written once.
        let head =
            self.max_head_bytes() + PER_COOKIE * cookies + per_field * others + line + CONTROL_ROOM;
        // Cookies are not joined in trailers.
        let trailers = self.max_trailer_bytes()
            + per_field
                * lower(
                    self.max_trailer_fields(),
                    self.max_trailer_bytes() / min_field,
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
