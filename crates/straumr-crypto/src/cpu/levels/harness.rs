use super::super::{Features, host};
use super::{LEVELS, Level, cap, with_only};
use core::cell::RefCell;
use std::collections::BTreeSet;
use std::vec::Vec;

/// Exact wrapper path. Entry declarations define the constants used by suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Kernel(pub(crate) &'static str);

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
    entered: BTreeSet<Kernel>,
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

/// Notes that a kernel is about to run. `entry!` calls this before the
/// kernel's first store: an AEAD open must not unwind between that and
/// arming its rollback.
pub(crate) fn entered(kernel: Kernel) {
    TRACE.with_borrow_mut(|t| {
        if let Some(t) = t {
            t.entered.insert(kernel);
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

impl Coverage {
    /// Fails unless the suite entered this exact wrapper if the host has
    /// all of that level. A suite that passes without reaching a kernel
    /// is no evidence about it. The kernel is noted before it runs, so
    /// the suite must give it enough input to do its work.
    #[track_caller]
    pub(crate) fn expect(&self, required: Level, entry: Kernel) -> &Self {
        let level = required.name;
        let kernel = entry.0;
        let (Level { features, .. }, run) = self
            .levels
            .iter()
            .find(|(l, _)| *l == required)
            .unwrap_or_else(|| panic!("no capability level {level:?}"));
        // HOST is an unrestricted mask, including bits with no feature
        // assigned. It always stands for this process's actual CPU.
        let can_run = level == super::HOST.name || host().contains(*features);
        let entered = &self.runs[*run].entered;
        let reached = entered.contains(&entry);
        std::eprintln!(
            "{}: {kernel} at {level} with {:?}: {}",
            self.what,
            host().intersection(*features),
            evidence(can_run, reached),
        );
        assert!(
            !can_run || reached,
            "{}: {level} did not reach {kernel}, only {entered:?}",
            self.what,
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
/// so it must build its keys, moduli and random generators itself. A key
/// keeps the kernel it was expanded for, and one made outside would carry
/// it into every level. A suite must not spawn threads (the level is this
/// thread's) or nest.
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
    assert!(cap() == Features(u32::MAX), "{what}: started under a level");
    let mut levels: Vec<(Level, usize)> = Vec::new();
    let mut runs: Vec<Trace> = Vec::new();
    for level in LEVELS {
        let has = host().intersection(level.features);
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
        super::report_level(what, *level, has);
        TRACE.set(Some(Trace::default()));
        let stop = StopTracing;
        with_only(level.features, &suite);
        let trace = TRACE.take().expect("set above");
        drop(stop);
        levels.push((*level, runs.len()));
        runs.push(trace);
    }
    Coverage { what, levels, runs }
}

/// The workspace invokes both CPU sweeps on every architecture.
#[test]
fn workspace_cpu_masks_resolve() {
    let portable = super::named("portable").features;
    assert_eq!(portable, Features(0));
    let sandy = super::named("sandybridge").features;

    // The workspace checker verifies the configured subset against both tables.
    #[cfg(not(target_arch = "x86_64"))]
    for name in ["westmere", "sandybridge", "haswell", "alderlake"] {
        assert_eq!(super::named(name).features, portable);
    }
    #[cfg(target_arch = "x86_64")]
    assert!(sandy.contains(super::super::WideXmm::REQUIRED));
    #[cfg(not(target_arch = "x86_64"))]
    assert_eq!(sandy, portable);
}

/// The process cap reaches the detector.
#[test]
fn cpu_profile_tier() {
    let cap = super::super::process::settings().cap();
    for token in super::super::TOKENS {
        assert_eq!(
            (token.granted)(),
            super::super::detect()
                .intersection(cap.features)
                .contains(token.required),
            "{} under {}",
            token.name,
            cap.name
        );
    }
    // The CPU the crate is built for gets the 128-bit AES-GCM kernels and
    // nothing wider.
    #[cfg(target_arch = "x86_64")]
    if cap.name == "sandybridge" {
        assert!(super::super::Avx2::get().is_none());
        assert!(super::super::WideYmm::get().is_none());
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
        for token in super::super::TOKENS {
            (token.granted)();
        }
    });
    let mut distinct: Vec<Vec<bool>> = LEVELS
        .iter()
        .map(|l| {
            let has = host().intersection(l.features);
            super::super::TOKENS
                .iter()
                .map(|t| has.contains(t.required))
                .collect()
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
    assert_eq!(cap(), Features(u32::MAX));
    at_every_level("harness: after a panic", || ());
}

#[test]
#[should_panic(expected = "host did not reach simd::blocks")]
fn a_partial_module_name_does_not_prove_coverage() {
    let ran = at_every_level("harness: path", || {
        entered(Kernel("cipher::other_simd::blocks"));
    });
    ran.expect(super::HOST, Kernel("cipher::other_simd::blocks"))
        .expect(super::HOST, Kernel("simd::blocks"));
}

#[test]
#[should_panic(expected = "host did not reach sha256::nothing")]
fn an_unreached_kernel_fails() {
    // Every host has everything it has, so this cannot be skipped.
    at_every_level("harness: coverage", || ()).expect(super::HOST, Kernel("sha256::nothing"));
}
