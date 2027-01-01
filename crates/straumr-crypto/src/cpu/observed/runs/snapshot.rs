//! What a piece of work added to the record of its thread.
use super::{Cell, Kernel, Runs, SLOTS, TABLE, Table};
use alloc::collections::BTreeMap;

impl Runs {
    pub(super) const fn since(self, before: Self) -> Self {
        Self {
            runs: self.runs.wrapping_sub(before.runs),
            work: self.work.wrapping_sub(before.work),
        }
    }
}

impl Table {
    pub(super) fn totals(&self) -> BTreeMap<Kernel, Runs> {
        assert!(
            !self.full.get(),
            "more than {SLOTS} kernels ran, and not all were counted"
        );
        self.slots.iter().map_while(Cell::get).collect()
    }
}

/// Runs `f` and tells which kernels ran in it on this thread.
///
/// # Panics
/// If a kernel could not be counted.
pub(crate) fn during<R>(f: impl FnOnce() -> R) -> (R, BTreeMap<Kernel, Runs>) {
    let before = TABLE.with(Table::totals);
    let result = f();
    let mut ran = TABLE.with(Table::totals);
    ran.retain(|kernel, runs| {
        *runs = runs.since(before.get(kernel).copied().unwrap_or_default());
        runs.runs != 0
    });
    (result, ran)
}
