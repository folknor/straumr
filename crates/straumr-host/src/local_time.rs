//! Local civil time at a given instant, including seasonal changes.
use straumr_base::time::UnixSecond;
use time::{OffsetDateTime, UtcOffset};

/// Seconds east of UTC, or zero if the timestamp or local offset is unavailable.
#[must_use]
pub fn offset_seconds(at: UnixSecond) -> i32 {
    OffsetDateTime::from_unix_timestamp(at.get())
        .ok()
        .and_then(|instant| UtcOffset::local_offset_at(instant).ok())
        .map_or(0, UtcOffset::whole_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outside_the_calendar_uses_utc() {
        for at in [UnixSecond::MIN, UnixSecond::MAX] {
            assert_eq!(offset_seconds(at), 0);
        }
    }
}
