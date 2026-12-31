//! HTTP/2 configuration bounds.
use super::{frame, hpack};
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

pub(crate) const BLOCK: (u64, u64) = (1, buffer_limit(isize::MAX as u64));
pub(crate) const WINDOW: (u64, u64) = (frame::INITIAL_WINDOW_SIZE as u64, frame::MAX_WINDOW as u64);
pub(crate) const FRAME: (u64, u64) = (
    frame::DEFAULT_MAX_FRAME_SIZE as u64,
    frame::MAX_FRAME_SIZE_LIMIT as u64,
);
pub(crate) const TABLE: (u64, u64) = (0, hpack::MAX_TABLE_SIZE as u64);
pub(crate) const OUTPUT: (u64, u64) = (
    frame::HEADER_LEN as u64 + 1,
    buffer_limit(isize::MAX as u64),
);
