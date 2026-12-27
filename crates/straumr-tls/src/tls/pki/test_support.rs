//! Common certificate fixtures for path, constraint and identity tests.
use crate::signature_registry::SignaturePolicy;
pub(super) use crate::test_dates::validity;
use crate::x509::Time;

/// Within [`validity`].
pub(super) fn now() -> Time {
    Time::utc(2026, 1, 1, 0, 0, 0)
}

/// The shipped default policy.
pub(super) fn policy() -> SignaturePolicy {
    SignaturePolicy::modern()
}
