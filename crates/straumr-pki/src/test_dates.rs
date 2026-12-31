//! When the certificates of the unit tests are valid.
use crate::x509::{Time, Validity};
use straumr_test_support::{EXPIRED, VALID_FROM, VALID_UNTIL};

/// From 2024 to the end of 2049.
pub(crate) fn validity() -> Validity {
    Validity::new(Time::from_unix(VALID_FROM), Time::from_unix(VALID_UNTIL)).unwrap()
}

/// The first second after [`validity`].
pub(crate) fn expired() -> Time {
    Time::from_unix(EXPIRED)
}

impl Time {
    /// An ordinary verification instant inside the common certificate lifetime.
    pub(crate) fn fixture() -> Self {
        Self::from_unix(straumr_test_support::UnixValidity::CHECK_AT)
    }
}
