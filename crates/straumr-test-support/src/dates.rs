//! When the certificates of tests are valid. The types of straumr-pki are out of reach here,
//! since its own tests use this crate.

use std::time::SystemTime;
use straumr_base::time::{UnixSecond, UnixTime};

/// The first second of 2024.
pub const VALID_FROM: UnixSecond = UnixSecond::new(1_704_067_200);

/// The beginning of the last day of 2049, the last year that a certificate writes as UTCTime.
/// A test that goes by the time of the system works until then.
pub const VALID_UNTIL: UnixSecond = UnixSecond::new(2_524_521_600);

/// The first second at which such a certificate has expired.
pub const EXPIRED: UnixSecond = FIXTURE.first_expired();

pub const FIXTURE: UnixValidity = UnixValidity {
    from: VALID_FROM,
    until: VALID_UNTIL,
};

/// Inclusive bounds. Always has a first expired second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixValidity {
    from: UnixSecond,
    until: UnixSecond,
}

impl UnixValidity {
    pub fn new(from: UnixSecond, until: UnixSecond) -> Option<Self> {
        (from <= until && until < UnixSecond::MAX).then_some(Self { from, until })
    }
    /// Ordinary verification, the first second of 2026.
    pub const CHECK_AT: UnixSecond = UnixSecond::new(1_767_225_600);

    /// A minute before the single clock reading used for recent certificates.
    pub fn recent_check() -> UnixSecond {
        let yesterday = recent_validity().from();
        yesterday.checked_add(DAY - 60).expect("a recent date")
    }

    pub const fn from(self) -> UnixSecond {
        self.from
    }
    pub const fn until(self) -> UnixSecond {
        self.until
    }
    pub const fn first_expired(self) -> UnixSecond {
        self.until.checked_add(1).expect("it is not the last one")
    }
}

const DAY: u64 = 24 * 60 * 60;

/// None if that would begin before 1970.
pub fn recent_at(now: UnixSecond) -> Option<UnixValidity> {
    let from = now
        .checked_sub(DAY)
        .filter(|&from| from >= UnixSecond::EPOCH)?;
    UnixValidity::new(from, from.checked_add(DAY * 90)?)
}

/// From yesterday on, for 90 days. For certificates that the system judges: macOS refuses one
/// for a server that is valid for more than 825 days.
pub fn recent_validity() -> UnixValidity {
    static DATES: std::sync::OnceLock<UnixValidity> = std::sync::OnceLock::new();
    *DATES.get_or_init(|| {
        recent_at(UnixTime::from(SystemTime::now()).second())
            .expect("system time outside test certificate range")
    })
}

#[test]
fn recent_certificates_span_ninety_days() {
    assert!((FIXTURE.from()..=FIXTURE.until()).contains(&UnixValidity::CHECK_AT));
    let recent = recent_validity();
    assert!((recent.from()..=recent.until()).contains(&UnixValidity::recent_check()));
    let at = UnixSecond::new;
    assert_eq!(recent_at(at(86_399)), None);
    let dates = recent_at(at(86_400)).unwrap();
    assert_eq!(dates.from(), at(0));
    assert_eq!(dates.until(), at(90 * 86_400));
    assert_eq!(dates.first_expired(), at(90 * 86_400 + 1));
    assert!(UnixValidity::new(at(1), at(0)).is_none());
    assert!(UnixValidity::new(at(0), UnixSecond::MAX).is_none());
}
