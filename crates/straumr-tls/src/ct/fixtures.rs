//! Constant-time result container for the arithmetic test oracles.

use super::{Choice, ConditionallySelectable};

/// An [`Option`]-like container whose presence flag is a [`Choice`], so that
/// fallible results can be threaded through constant-time code without
/// branching on whether a value is present.
///
/// The wrapped value is always materialized (even when "none"); it simply must
/// not be observed unless [`is_some`](CtOption::is_some) is true.
#[derive(Clone, Copy, Debug, Default)]
pub struct CtOption<T> {
    value: T,
    is_some: Choice,
}

impl<T> CtOption<T> {
    /// Creates a new `CtOption` carrying `value`, present iff `is_some` is true.
    #[inline]
    pub fn new(value: T, is_some: Choice) -> Self {
        CtOption { value, is_some }
    }

    /// Returns a [`Choice`] that is true iff a value is present.
    #[inline]
    pub fn is_some(&self) -> Choice {
        self.is_some
    }

    /// Returns a [`Choice`] that is true iff no value is present.
    #[inline]
    pub fn is_none(&self) -> Choice {
        !self.is_some
    }

    /// Returns the contained value, panicking if none is present.
    ///
    /// **Not constant time in the failure case** - deliberately so: a panic
    /// is an observable event anyway. Use it only once the presence flag is
    /// no longer secret (it is the analogue of [`Option::unwrap`]), or where a
    /// "none" is a programming error rather than an attacker-controlled
    /// outcome.
    ///
    /// # Panics
    ///
    /// If [`is_some`](Self::is_some) is false.
    #[inline]
    #[track_caller]
    pub fn unwrap(self) -> T {
        assert!(
            self.is_some.unwrap_u8() == 1,
            "called `CtOption::unwrap` on a `None` value"
        );
        self.value
    }

    /// Returns the contained value, panicking with `msg` if none is present.
    ///
    /// Same caveat as [`unwrap`](Self::unwrap): the failure path is not
    /// constant time.
    ///
    /// # Panics
    ///
    /// If [`is_some`](Self::is_some) is false.
    #[inline]
    #[track_caller]
    pub fn expect(self, msg: &str) -> T {
        assert!(self.is_some.unwrap_u8() == 1, "{msg}");
        self.value
    }

    /// Converts to a plain [`Option`].
    ///
    /// whose only observable is a key-generation retry).
    /// **Variable time**: this branches on the presence flag, so call it only
    /// once that flag is public (typically at the very end of a computation,
    /// to hand the result to non-constant-time code).
    #[inline]
    pub fn into_option(self) -> Option<T> {
        if bool::from(self.is_some) {
            Some(self.value)
        } else {
            None
        }
    }
}

impl<T> CtOption<T> {
    /// [`into_option`](Self::into_option) for a presence flag that is
    /// **public by specification** (e.g. "`e` is invertible mod `φ(n)`",
    /// whose only observable is a key-generation retry).
    /// **Variable time**, like `into_option`: it branches on the flag. Use
    /// it only where whether a value exists is not secret - the value
    /// itself is never inspected.
    #[inline]
    pub fn into_public_option(self) -> Option<T> {
        if self.is_some.declassify() {
            Some(self.value)
        } else {
            None
        }
    }
}

impl<T: ConditionallySelectable> CtOption<T> {
    /// Returns the contained value if present, otherwise `default`, selecting
    /// between them in constant time.
    #[inline]
    pub fn unwrap_or(self, default: T) -> T {
        // Pick the contained value when present, the default otherwise.
        T::conditional_select(&self.value, &default, self.is_some)
    }

    /// Returns the contained value if present, otherwise the result of `f`.
    ///
    /// `f` is called unconditionally, so the running time does not depend on
    /// whether a value is present; the two candidates are then selected
    /// between in constant time.
    #[inline]
    pub fn unwrap_or_else<F: FnOnce() -> T>(self, f: F) -> T {
        let fallback = f();
        T::conditional_select(&self.value, &fallback, self.is_some)
    }
}
