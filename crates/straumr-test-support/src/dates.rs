//! When the certificates of tests are valid, as seconds since 1970: the types of straumr-tls are
//! out of reach here, since its own tests use this crate.

use std::time::{Duration, SystemTime};

/// The first second of 2024.
pub const VALID_FROM: u64 = 1_704_067_200;

/// The beginning of the last day of 2049, the last year that a certificate writes as UTCTime.
/// A test that goes by the time of the system works until then.
pub const VALID_UNTIL: u64 = 2_524_521_600;

/// The first second at which such a certificate has expired.
pub const EXPIRED: u64 = FIXTURE.first_expired();

pub const FIXTURE: UnixValidity = UnixValidity {
    from: VALID_FROM,
    until: VALID_UNTIL,
};

/// Inclusive bounds in whole Unix seconds. Always has a first expired second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixValidity {
    from: u64,
    until: u64,
}

impl UnixValidity {
    pub fn new(from: u64, until: u64) -> Option<Self> {
        (from <= until && until < u64::MAX).then_some(Self { from, until })
    }
    /// Ordinary verification, the first second of 2026.
    pub const CHECK_AT: u64 = 1_767_225_600;

    /// A minute before the single clock reading used for recent certificates.
    pub fn recent_check() -> u64 {
        recent_validity().from() + 86_400 - 60
    }

    pub const fn from(self) -> u64 {
        self.from
    }
    pub const fn until(self) -> u64 {
        self.until
    }
    pub const fn first_expired(self) -> u64 {
        self.until + 1
    }
}

pub fn recent_at(now: SystemTime) -> Option<UnixValidity> {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let from = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .checked_sub(DAY)?;
    UnixValidity::new(from.as_secs(), from.checked_add(DAY * 90)?.as_secs())
}

/// From yesterday on, for 90 days. For certificates that the system judges: macOS refuses one
/// for a server that is valid for more than 825 days.
pub fn recent_validity() -> UnixValidity {
    static DATES: std::sync::OnceLock<UnixValidity> = std::sync::OnceLock::new();
    *DATES.get_or_init(|| {
        recent_at(SystemTime::now()).expect("system time outside test certificate range")
    })
}

#[test]
fn recent_certificates_span_ninety_days() {
    assert!((FIXTURE.from()..=FIXTURE.until()).contains(&UnixValidity::CHECK_AT));
    let recent = recent_validity();
    assert!((recent.from()..=recent.until()).contains(&UnixValidity::recent_check()));
    let day = Duration::from_secs(86_400);
    assert_eq!(recent_at(SystemTime::UNIX_EPOCH), None);
    let dates = recent_at(SystemTime::UNIX_EPOCH + day).unwrap();
    assert_eq!(dates.from(), 0);
    assert_eq!(dates.until(), 90 * 86_400);
    assert_eq!(dates.first_expired(), 90 * 86_400 + 1);
    assert!(UnixValidity::new(1, 0).is_none());
    assert!(UnixValidity::new(0, u64::MAX).is_none());
}
