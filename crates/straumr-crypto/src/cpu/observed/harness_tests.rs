use super::runs::snapshot::during;
use super::{Features, Kernel, Level, Runs, TOKENS, cap, with_only};
use crate::cpu::levels::LEVELS;
use crate::cpu::{self, host};
use core::cell::RefCell;
use std::collections::BTreeMap;
use std::vec::Vec;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Level {
    #[cfg(target_arch = "x86_64")]
    pub(crate) const SHA: Self = Self::ALDERLAKE;
    #[cfg(target_arch = "aarch64")]
    pub(crate) const SHA: Self = Self::ARMV8_CRYPTO;
}

/// What a suite asked and which kernels it entered under one level.
#[derive(Default)]
struct Trace {
    /// Every distinct question put to the detector, with its answer.
    answers: Vec<(Features, bool)>,
    entered: BTreeMap<Kernel, Runs>,
}

std::thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

/// Notes the detector's answer for the suite that is running.
pub(super) fn answered(needed: Features, yes: bool) {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t
            && !t.answers.contains(&(needed, yes))
        {
            t.answers.push((needed, yes));
        }
    });
}

/// The kernels a suite entered through the dispatchers at each level.
pub(crate) struct Coverage {
    what: &'static str,
    /// Each level, and which of `runs` stands for it.
    levels: Vec<(Level, usize)>,
    runs: Vec<Trace>,
}

fn evidence(required: bool, reached: bool) -> &'static str {
    match (required, reached) {
        (true, true) => "entered (required)",
        (true, false) => "missing (required)",
        (false, true) => "entered (partial level)",
        (false, false) => "not entered (partial level)",
    }
}

#[test]
fn kernel_evidence_distinguishes_eligibility_from_entry() {
    assert_eq!(evidence(true, true), "entered (required)");
    assert_eq!(evidence(true, false), "missing (required)");
    assert_eq!(evidence(false, true), "entered (partial level)");
    assert_eq!(evidence(false, false), "not entered (partial level)");
}

// A primary suite defines one marker per entry, on the same architecture
// as its expectation. declare! references that marker. A forgotten entry
// or a second primary suite for it is a compile error in the test build.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) struct Expected;

macro_rules! kernel_suite {
    (fn $test:ident => $suite:ident; $(table $table:ident;)? $($arch:literal { $($id:ident: $($level:ident),+;)+ })+) => {
        $(
            #[cfg(target_arch = $arch)]
            impl $crate::cpu::observed::Expected {
                $(pub(crate) const $id: () = ();)+
            }
        )+
        $crate::cpu::observed::kernel_suite!(@table $test $suite [$($table)?] [
                $($($(
                    #[cfg(target_arch = $arch)]
                    ($crate::cpu::levels::Level::$level, $crate::cpu::observed::Kernel::$id),
                )+)+)+
        ]);
    };
    (@table $test:ident $suite:ident [] $rows:expr) => {
        #[test]
        fn $test() {
            $suite().expect_all(&$rows);
        }
    };
    (@table $test:ident $suite:ident [$table:ident] $rows:expr) => {
        const $table: &[($crate::cpu::levels::Level, $crate::cpu::observed::Kernel)] = &$rows;
        #[test]
        fn $test() {
            $suite().expect_all($table);
        }
    };
}
pub(crate) use kernel_suite;

impl Coverage {
    #[track_caller]
    pub(crate) fn expect_all(&self, rows: &[(Level, Kernel)]) {
        for &(level, kernel) in rows {
            self.expect(level, kernel);
        }
    }

    /// Fails unless the suite entered this exact wrapper if the host has
    /// all of that level, and it returned. A suite that passes without
    /// reaching a kernel is no evidence about it. A call with nothing to do
    /// counts too, so the suite must give it enough input.
    #[track_caller]
    #[expect(
        clippy::print_stderr,
        reason = "report which kernel the CPU test reached"
    )]
    pub(crate) fn expect(&self, required: Level, entry: Kernel) -> &Self {
        let level = required.name;
        let kernel = entry.path;
        let (Level { features, .. }, run) = self
            .levels
            .iter()
            .find(|(l, _)| *l == required)
            .unwrap_or_else(|| panic!("no capability level {level:?}"));
        let can_run = features.is_none_or(|mask| host().contains(mask));
        let entered = &self.runs[*run].entered;
        let reached = entered.contains_key(&entry);
        std::eprintln!(
            "{}: {kernel} at {level} with {:?}: {}",
            self.what,
            required.limit(host()),
            evidence(can_run, reached),
        );
        assert!(
            !can_run || reached,
            "{}: {level} did not reach {kernel}, only {:?}",
            self.what,
            entered.keys().map(|k| k.path).collect::<Vec<_>>(),
        );
        self
    }
}

/// Runs `suite` under every capability level the host can stand in for,
/// once per distinct dispatch.
///
/// A level is skipped when an earlier run already got the answers this
/// level would give to every question that run asked: the suite would
/// take the same path again. That holds only if the suite's sole view of
/// the CPU is the detector and it starts from the same state each time,
/// so it must build its keys, moduli, digests and random generators itself.
/// A state keeps the kernel it was made with, and one made outside would
/// carry it into every level. A suite must not spawn threads (the level is this
/// thread's) or nest.
#[expect(
    clippy::print_stderr,
    reason = "record the CPU levels exercised or skipped"
)]
pub(crate) fn at_every_level(what: &'static str, suite: impl Fn()) -> Coverage {
    struct StopTracing;
    impl Drop for StopTracing {
        fn drop(&mut self) {
            TRACE.set(None);
        }
    }
    assert!(
        TRACE.with_borrow(Option::is_none),
        "{what}: a suite is already running on this thread"
    );
    assert!(cap().is_none(), "{what}: started under a level");
    let mut levels: Vec<(Level, usize)> = Vec::new();
    let mut runs: Vec<Trace> = Vec::new();
    for level in LEVELS {
        let has = level.limit(host());
        let same = runs
            .iter()
            .position(|t| t.answers.iter().all(|&(q, yes)| has.contains(q) == yes));
        if let Some(run) = same {
            let (earlier, _) = levels.iter().find(|(_, r)| *r == run).expect("it ran");
            std::eprintln!(
                "{what}: level {} dispatches as {}",
                level.name,
                earlier.name
            );
            levels.push((*level, run));
            continue;
        }
        std::eprintln!("{what}: level {} with {has:?}", level.name);
        TRACE.set(Some(Trace::default()));
        let stop = StopTracing;
        let ((), entered) = during(|| with_only(level.features, &suite));
        let mut trace = TRACE.take().expect("set above");
        trace.entered = entered;
        drop(stop);
        levels.push((*level, runs.len()));
        runs.push(trace);
    }
    Coverage { what, levels, runs }
}

/// The workspace invokes both CPU sweeps on every architecture.
#[test]
fn workspace_cpu_masks_resolve() {
    let portable = Level::PORTABLE.features.unwrap();
    assert_eq!(portable, Features(0));
    let sandy = Level::SANDYBRIDGE.features.unwrap();

    #[cfg(target_arch = "x86_64")]
    assert!(sandy.contains(cpu::WideXmm::REQUIRED));
    #[cfg(not(target_arch = "x86_64"))]
    assert_eq!(sandy, portable);
}

/// The process cap reaches the detector.
#[test]
fn cpu_profile_tier() {
    let cap = cpu::process::settings().cap();
    for token in TOKENS {
        assert_eq!(
            (token.granted)(),
            cap.limit(cpu::detect()).contains(token.required),
            "{} under {}",
            token.name,
            cap.name
        );
    }
    // The CPU the crate is built for gets the 128-bit AES-GCM kernels and
    // nothing wider.
    #[cfg(target_arch = "x86_64")]
    if cap == Level::SANDYBRIDGE {
        assert!(cpu::Avx2::get().is_none());
        assert!(cpu::WideYmm::get().is_none());
    }
}

/// Runs differ when, and only when, a question the suite asks is answered
/// differently.
#[test]
fn a_level_is_skipped_only_for_the_same_answers() {
    let runs = core::cell::Cell::new(0);
    at_every_level("harness: asks nothing", || runs.set(runs.get() + 1));
    assert_eq!(runs.get(), 1);

    runs.set(0);
    at_every_level("harness: asks everything", || {
        runs.set(runs.get() + 1);
        for token in TOKENS {
            (token.granted)();
        }
    });
    let mut distinct: Vec<Vec<bool>> = LEVELS
        .iter()
        .map(|l| {
            let has = l.limit(host());
            TOKENS.iter().map(|t| has.contains(t.required)).collect()
        })
        .collect();
    distinct.sort();
    distinct.dedup();
    assert_eq!(runs.get(), distinct.len());
    // The cap and the trace are gone, also after a panic.
    let panicked = std::panic::catch_unwind(|| {
        at_every_level("harness: panics", || panic!("expected"));
    });
    assert!(panicked.is_err());
    assert_eq!(cap(), None);
    at_every_level("harness: after a panic", || ());
}

fn synthetic(path: &'static str) -> Kernel {
    Kernel {
        path,
        isa: cpu::Isa::SYNTHETIC,
    }
}

#[test]
#[should_panic(expected = "host did not reach simd::blocks")]
fn a_partial_module_name_does_not_prove_coverage() {
    let ran = at_every_level("harness: path", || {
        super::returned(synthetic("cipher::other_simd::blocks"), Runs::once());
    });
    ran.expect(Level::HOST, synthetic("cipher::other_simd::blocks"))
        .expect(Level::HOST, synthetic("simd::blocks"));
}

#[test]
#[should_panic(expected = "host did not reach sha256::nothing")]
fn an_unreached_kernel_fails() {
    // Every host has everything it has, so this cannot be skipped.
    at_every_level("harness: coverage", || ()).expect(Level::HOST, synthetic("sha256::nothing"));
}
