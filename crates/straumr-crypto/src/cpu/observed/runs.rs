//! Which kernels ran, for how often and on how much: the one record of it, kept
//! by [`entry!`](crate::cpu::entry) so that no kernel counts for itself.
//!
//! Each thread adds up for as long as it lives, and [`during`](snapshot::during) tells the
//! difference that a piece of work made. So an observation holds nothing that a
//! panic could leave behind, and one can surround another. What a thread that
//! the work started has run is not in it.
use core::cell::Cell;

/// One entry, by its exact path, and the instruction set that it crosses into. The
/// declarations of the entries define the constants that suites use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Kernel {
    pub(crate) path: &'static str,
    pub(crate) isa: crate::cpu::Isa,
}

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
}

/// Equality of the names. One entry always passes the same string.
fn same(a: Kernel, b: Kernel) -> bool {
    core::ptr::eq(a.path, b.path) || a == b
}

std::thread_local! {
    static TABLE: Table = const { Table::new() };
}

/// Counts an entry that has returned.
///
/// **It must not unwind.** An open has not armed its rollback yet when this runs
/// for its kernel, and the rollback itself runs kernels while a panic unwinds. So
/// it neither borrows nor asserts, a full table is reported by [`during`](snapshot::during), and
/// so late in a thread that the table is gone nothing is counted. Where the
/// target has no thread-locals of its own the first call allocates, and a
/// failure of that ends the process.
pub(crate) fn returned(kernel: Kernel, runs: Runs) {
    // Nobody can observe a thread whose table is gone.
    TABLE
        .try_with(|table| table.add(kernel, runs))
        .unwrap_or_default();
}

// Of the builds that the probe looks into only those for x86-64 have a use for it.
#[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
pub(crate) mod snapshot;

#[cfg(test)]
mod tests {
    use super::snapshot::during;
    use super::*;

    /// A kernel that there is not.
    const fn synthetic(path: &'static str) -> Kernel {
        Kernel {
            path,
            isa: crate::cpu::Isa::SYNTHETIC,
        }
    }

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
            table.add(synthetic(&NAMES[i..=i]), Runs::once());
        }
        table.add(synthetic("a"), Runs::once().of(7));
        assert_eq!(table.totals()[&synthetic("a")], Runs { runs: 2, work: 7 });
        table.add(synthetic(&NAMES[SLOTS..]), Runs::once());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| table.totals())).is_err());
    }

    /// A run of no work is seen, an outer observation has what an inner one has,
    /// and one that ended in a panic leaves nothing behind.
    #[test]
    fn observations_nest_and_end_with_a_panic() {
        let kernel = synthetic("runs::synthetic");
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
