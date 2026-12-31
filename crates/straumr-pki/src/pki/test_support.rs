//! Common certificate fixtures for path, constraint and identity tests.
use crate::signature_registry::SignaturePolicy;
pub(super) use crate::test_dates::validity;
use crate::x509::Time;

/// Within [`validity`].
pub(super) fn now() -> Time {
    Time::fixture()
}

/// The shipped default policy.
pub(super) fn policy() -> SignaturePolicy {
    SignaturePolicy::modern()
}
