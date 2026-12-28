//! When the certificates of tests are valid, as seconds since 1970: the types of straumr-tls are
//! out of reach here, since its own tests use this crate.

use std::time::{Duration, SystemTime};

/// The first second of 2024.
pub const VALID_FROM: u64 = 1_704_067_200;

/// The beginning of the last day of 2049, the last year that a certificate writes as UTCTime.
/// A test that goes by the time of the system works until then.
pub const VALID_UNTIL: u64 = 2_524_521_600;

/// The first second at which such a certificate has expired.
pub const EXPIRED: u64 = VALID_UNTIL + 1;

/// From yesterday on, for 90 days. For certificates that the system judges: macOS refuses one
/// for a server that is valid for more than 825 days.
pub fn recent_validity() -> (u64, u64) {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let from = now - DAY;
    (from.as_secs(), (from + DAY * 90).as_secs())
}

#[test]
fn recent_certificates_span_ninety_days() {
    let (from, until) = recent_validity();
    assert_eq!(until - from, 90 * 24 * 60 * 60);
}
