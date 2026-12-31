//! Which kernels ran, for how often and on how much: the one record of it, kept
//! by [`entry!`](crate::cpu::entry) so that no kernel counts for itself.
//!
//! Each thread adds up for as long as it lives, and [`during`] tells the
//! difference that a piece of work made. So an observation holds nothing that a
//! panic could leave behind, and one can surround another. What a thread that
//! the work started has run is not in it.
#[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
use alloc::collections::BTreeMap;
use core::cell::Cell;

/// Exact wrapper path. Entry declarations define the constants used by suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Kernel(pub(crate) &'static str);

/// Calls of a kernel's entry that returned. A run of no work is still a run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Runs {
    pub(crate) runs: u64,
    /// The sum of what the declaration of the entry says it was given, in units
    /// of its own. Zero if it says nothing.
    pub(crate) work: u64,
}

impl Runs {
    pub(crate) const fn once() -> Self {
        Self { runs: 1, work: 0 }
    }

    pub(crate) const fn of(self, work: usize) -> Self {
        Self {
            work: work as u64,
            ..self
        }
    }

    // Both wrap, so a difference is right for anything shorter than 2^64.
    const fn plus(self, more: Self) -> Self {
        Self {
            runs: self.runs.wrapping_add(more.runs),
            work: self.work.wrapping_add(more.work),
        }
    }

    #[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
    const fn since(self, before: Self) -> Self {
        Self {
            runs: self.runs.wrapping_sub(before.runs),
            work: self.work.wrapping_sub(before.work),
        }
    }
}

/// More than there are entries for any architecture.
const SLOTS: usize = 64;

/// Totals by kernel, in the order in which they first ran.
struct Table {
    slots: [Cell<Option<(Kernel, Runs)>>; SLOTS],
    /// Set for good when a kernel found no slot.
    full: Cell<bool>,
}

impl Table {
    const fn new() -> Self {
        Self {
            slots: [const { Cell::new(None) }; SLOTS],
            full: Cell::new(false),
        }
    }

    fn add(&self, kernel: Kernel, runs: Runs) {
        for slot in &self.slots {
            match slot.get() {
                Some((known, total)) if same(known, kernel) => {
                    slot.set(Some((known, total.plus(runs))));
                    return;
                }
                Some(_) => {}
                None => {
                    slot.set(Some((kernel, runs)));
                    return;
                }
            }
        }
        self.full.set(true);
    }

    #[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
    fn totals(&self) -> BTreeMap<Kernel, Runs> {
        assert!(
            !self.full.get(),
            "more than {SLOTS} kernels ran, and not all were counted"
        );
        self.slots.iter().map_while(Cell::get).collect()
    }
}

/// Equality of the names. One entry always passes the same string.
fn same(a: Kernel, b: Kernel) -> bool {
    core::ptr::eq(a.0, b.0) || a == b
}

std::thread_local! {
    static TABLE: Table = const { Table::new() };
}

/// Counts an entry that has returned.
///
/// **It must not unwind.** An open has not armed its rollback yet when this runs
/// for its kernel, and the rollback itself runs kernels while a panic unwinds. So
/// it neither borrows nor asserts, a full table is reported by [`during`], and
/// so late in a thread that the table is gone nothing is counted. Where the
/// target has no thread-locals of its own the first call allocates, and a
/// failure of that ends the process.
pub(crate) fn returned(kernel: Kernel, runs: Runs) {
    // Nobody can observe a thread whose table is gone.
    TABLE
        .try_with(|table| table.add(kernel, runs))
        .unwrap_or_default();
}

/// Runs `f` and tells which kernels ran in it on this thread.
///
/// # Panics
/// If a kernel could not be counted.
#[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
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

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=";

    #[test]
    fn a_difference_is_right_across_the_wrap() {
        let near = Runs {
            runs: u64::MAX,
            work: u64::MAX - 2,
        };
        assert_eq!(
            near.plus(Runs::once().of(5)).since(near),
            Runs::once().of(5)
        );
    }

    /// The kernel for which there is no slot is not lost in silence, and those
    /// that have one are still counted.
    #[test]
    fn a_full_table_is_reported() {
        let table = Table::new();
        for i in 0..SLOTS {
            table.add(Kernel(&NAMES[i..=i]), Runs::once());
        }
        table.add(Kernel("a"), Runs::once().of(7));
        assert_eq!(table.totals()[&Kernel("a")], Runs { runs: 2, work: 7 });
        table.add(Kernel(&NAMES[SLOTS..]), Runs::once());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| table.totals())).is_err());
    }

    /// A run of no work is seen, an outer observation has what an inner one has,
    /// and one that ended in a panic leaves nothing behind.
    #[test]
    fn observations_nest_and_end_with_a_panic() {
        let kernel = Kernel("runs::synthetic");
        let ((((), inner), ()), outer) = during(|| {
            let seen = during(|| returned(kernel, Runs::once()));
            (seen, returned(kernel, Runs::once().of(3)))
        });
        assert_eq!(inner, [(kernel, Runs::once())].into());
        assert_eq!(outer, [(kernel, Runs { runs: 2, work: 3 })].into());
        let panicked = std::panic::catch_unwind(|| {
            during(|| {
                returned(kernel, Runs::once());
                panic!("expected");
            })
        });
        assert!(panicked.is_err());
        assert!(during(|| ()).1.is_empty());
    }
}
