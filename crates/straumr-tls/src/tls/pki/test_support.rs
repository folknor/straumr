//! Common certificate fixtures for path, constraint and identity tests.
use crate::signature_registry::SignaturePolicy;
use crate::x509::{Time, Validity};

pub(super) fn validity() -> Validity {
    Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    )
}

/// Within [`validity`].
pub(super) fn now() -> Time {
    Time::utc(2026, 1, 1, 0, 0, 0)
}

/// The shipped default policy.
pub(super) fn policy() -> SignaturePolicy {
    SignaturePolicy::modern()
}
