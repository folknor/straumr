//! Nothing in the environment of this build takes features away.
use super::Features;

#[inline]
pub(super) fn limit(found: Features) -> Features {
    found
}
