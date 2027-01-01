//! What holds in a thread for the length of a call.
use std::{
    cell::RefCell,
    ops::{Deref, DerefMut},
};
use straumr_base::ambient::{Within, within};

/// The entries of the calls that are under way, the outermost first. Each counts only for the
/// work that it was made in. What runs [apart](super::apart) from that sees none of them, and
/// nobody gets at the others, so that no look can forget to ask.
pub(super) struct Scopes<T>(RefCell<Vec<Scoped<T>>>);

pub(super) struct Scoped<T> {
    within: Within,
    entry: T,
}

impl<T> Deref for Scoped<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.entry
    }
}
impl<T> DerefMut for Scoped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.entry
    }
}

impl<T> Scopes<T> {
    pub(super) const fn new() -> Self {
        Self(RefCell::new(Vec::new()))
    }

    pub(super) fn push(&self, entry: T) {
        self.0.borrow_mut().push(Scoped {
            within: within(),
            entry,
        });
    }

    /// The entry of the call that ends. Drop it outside of any look.
    pub(super) fn pop(&self) -> Option<T> {
        Some(self.0.borrow_mut().pop()?.entry)
    }

    /// The entries of the work that runs now, the outermost first. Calls end in the order
    /// opposite to that in which they begin, so these are the last ones. `look` runs nothing
    /// of anybody else's, and drops nothing.
    pub(super) fn here<R>(&self, look: impl FnOnce(&mut [Scoped<T>]) -> R) -> R {
        let now = within();
        let mut all = self.0.borrow_mut();
        let first = all
            .iter()
            .rposition(|one| one.within != now)
            .map_or(0, |last| last + 1);
        look(&mut all[first..])
    }
}
