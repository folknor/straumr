//! When the certificates of the integration tests are valid.
use straumr_test_support::{VALID_FROM, VALID_UNTIL};
use straumr_tls::x509::{Time, Validity};

/// From 2024 to the end of 2049.
pub fn validity() -> Validity {
    Validity::new(Time::from_unix(VALID_FROM), Time::from_unix(VALID_UNTIL)).unwrap()
}
