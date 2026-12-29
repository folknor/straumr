//! Capability levels: the CPUs a test or bench run can pretend to have.
//!
//! A level only takes features away. `STRAUMR_TEST_CPU` caps the whole
//! process, and `with_only` what one thread sees. Two walkers run a suite on
//! the calling thread under every level the host can stand in for: the tests
//! of this crate have `at_every_level`, which knows the kernels that ran, and
//! the probe `probe_every_level`, for tests that see the crate from outside.
use super::{Features, required};

/// A named CPU and all it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Level {
    pub(crate) name: &'static str,
    pub(super) features: Features,
}

const fn level(name: &'static str, features: &[&str]) -> Level {
    Level {
        name,
        features: required(features),
    }
}

pub(super) const HOST: Level = Level {
    name: "host",
    features: Features(u32::MAX),
};

// The typed constants and the list used by the environment parser share rows.
macro_rules! profiles {
    ($($(#[$attr:meta])* $id:ident = $row:expr,)+) => {
        impl Level {
            $($(#[$attr])* pub(crate) const $id: Self = $row;)+
        }
        pub(super) const LEVELS: &[Level] = &[$($(#[$attr])* Level::$id,)+ HOST];
    };
}

// From nothing to everything. The rows that name no real CPU separate
// features that usually come together, so that no kernel leans on a
// neighbour's.
#[cfg(target_arch = "x86_64")]
profiles! {
    PORTABLE = level("portable", &[]),
    AES_ONLY = level("aes-only", &["aes"]),
    CLMUL_ONLY = level("clmul-only", &["pclmulqdq", "ssse3"]),
    WESTMERE = level("westmere", &["sse4.2", "aes", "pclmulqdq"]),
    SANDYBRIDGE = level("sandybridge", &["avx", "aes", "pclmulqdq"]),
    AVX2_NO_AES = level("avx2-no-aes", &["avx2"]),
    AVX2_ONLY = level("avx2-only", &["avx2", "aes", "pclmulqdq"]),
    HASWELL = level(
        "haswell",
        &["avx2", "fma", "f16c", "bmi1", "bmi2", "aes", "pclmulqdq"],
    ),
    ALDERLAKE = level(
        "alderlake",
        &[
            "avx2",
            "fma",
            "f16c",
            "bmi1",
            "bmi2",
            "sha",
            "vaes",
            "vpclmulqdq",
        ],
    ),
    AVX512F_ONLY = level("avx512f-only", &["avx512f", "aes", "pclmulqdq"]),
    SKYLAKE_X = level(
        "skylake-x",
        &[
            "avx512f",
            "avx512bw",
            "avx512vl",
            "bmi1",
            "bmi2",
            "aes",
            "pclmulqdq",
        ],
    ),
    IFMA_WITHOUT_VL = level(
        "ifma-without-vl",
        &["avx512ifma", "bmi1", "bmi2", "aes", "pclmulqdq"],
    ),
    ICELAKE = level(
        "icelake",
        &[
            "avx512ifma",
            "avx512bw",
            "avx512vl",
            "bmi1",
            "bmi2",
            "sha",
            "vaes",
            "vpclmulqdq",
        ],
    ),
}

// The workspace sweeps and benches use x86 profile names on every
// target. Elsewhere those profiles select the portable paths.
#[cfg(not(target_arch = "x86_64"))]
profiles! {
    PORTABLE = level("portable", &[]),
    WESTMERE = level("westmere", &[]),
    SANDYBRIDGE = level("sandybridge", &[]),
    HASWELL = level("haswell", &[]),
    ALDERLAKE = level("alderlake", &[]),
    #[cfg(target_arch = "aarch64")]
    NEON_ONLY = level("neon-only", &["neon"]),
    #[cfg(target_arch = "aarch64")]
    ARMV8_CRYPTO = level("armv8-crypto", &["aes", "sha2"]),
    #[cfg(target_arch = "aarch64")]
    SHA512_ONLY = level("sha512-only", &["sha3"]),
    #[cfg(target_arch = "aarch64")]
    ARMV8_SHA512 = level("armv8-sha512", &["aes", "sha3"]),
}

/// The level called `name`.
pub(super) fn find(name: &str) -> Result<Level, std::string::String> {
    let level = LEVELS.iter().find(|l| l.name == name);
    level.copied().ok_or_else(|| {
        std::format!(
            "no capability level {name:?}, only {:?}",
            LEVELS.iter().map(|l| l.name).collect::<std::vec::Vec<_>>()
        )
    })
}

/// The level called `name`, which the code spells.
#[cfg(any(test, straumr_probe))]
pub(crate) fn named(name: &str) -> Level {
    find(name).unwrap_or_else(|e| panic!("{e}"))
}

/// What a thread sees of the CPU.
#[cfg(any(test, straumr_probe))]
mod cap {
    use super::Features;
    use core::cell::Cell;

    std::thread_local! {
        static CAP: Cell<Features> = const { Cell::new(Features(u32::MAX)) };
        static QUESTIONS: Cell<usize> = const { Cell::new(0) };
    }

    /// Whether the thread's cap leaves `needed` of `host`, counted as a
    /// question.
    pub(super) fn capped(host: Features, needed: Features) -> bool {
        QUESTIONS.set(QUESTIONS.get().wrapping_add(1));
        host.intersection(CAP.get()).contains(needed)
    }

    /// The cap of this thread, `u32::MAX` where there is none.
    pub(super) fn cap() -> Features {
        CAP.get()
    }

    /// How often this thread has asked the detector, but for `uncounted`.
    pub(super) fn questions() -> usize {
        QUESTIONS.get()
    }

    /// Keep observer and nested level queries out of the enclosing count.
    pub(crate) fn uncounted<R>(f: impl FnOnce() -> R) -> R {
        struct Restore(usize);
        impl Drop for Restore {
            fn drop(&mut self) {
                QUESTIONS.set(self.0);
            }
        }
        let _restore = Restore(questions());
        f()
    }

    /// Runs `f` on this thread as if the CPU had nothing outside `features`,
    /// nor outside the cap there is already. What `f` spawns is not capped.
    pub(in crate::cpu) fn with_only<R>(features: Features, f: impl FnOnce() -> R) -> R {
        struct Restore(Features);
        impl Drop for Restore {
            fn drop(&mut self) {
                CAP.set(self.0);
            }
        }
        let _restore = Restore(CAP.replace(CAP.get().intersection(features)));
        uncounted(f)
    }
}
#[cfg(any(test, straumr_probe))]
use cap::cap;
#[cfg(all(any(test, straumr_probe), target_arch = "x86_64"))]
pub(crate) use cap::uncounted;
#[cfg(any(test, straumr_probe))]
pub(in crate::cpu) use cap::with_only;

/// The detector's answer under this thread's level.
#[cfg(any(test, straumr_probe))]
pub(super) fn answer(host: Features, needed: Features) -> bool {
    let yes = cap::capped(host, needed);
    #[cfg(test)]
    harness::answered(needed, yes);
    yes
}

/// Runs `f` on this thread as if the CPU were the level called `name`.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn with_level<R>(name: &str, f: impl FnOnce() -> R) -> R {
    with_only(named(name).features, f)
}

#[cfg(straumr_probe)]
pub use probe::at_level;
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub(crate) use probe::probe_every_level;

#[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
fn report_level(what: &str, level: Level, effective: Features) {
    std::eprintln!("{what}: level {} with {effective:?}", level.name);
}

/// Levels for tests that link the crate as any program does. They cannot see
/// which kernel ran, so nothing here rests on what a suite asked: each level
/// is checked against the CPU as it is entered, and has to be asked about.
#[cfg(any(test, straumr_probe))]
mod probe {
    use super::{Features, Level, cap, cap::questions, named, with_only};

    /// What `level` leaves of this CPU within the caps of the process and the
    /// thread. It does not ask `host`, whose answer is what is to be checked.
    fn left(level: Level) -> Features {
        super::super::detect()
            .intersection(super::super::process::settings().cap().features)
            .intersection(cap())
            .intersection(level.features)
    }

    fn enter<R>(what: &str, level: Level, f: impl FnOnce() -> R) -> R {
        let left = left(level);
        with_only(level.features, || {
            for token in super::super::TOKENS {
                assert_eq!(
                    (token.granted)(),
                    left.contains(token.required),
                    "{what}: {} at {}",
                    token.name,
                    level.name
                );
            }
            let before = questions();
            let result = f();
            assert!(
                questions() != before,
                "{what}: nothing was chosen by the CPU at {}, so the level shows nothing",
                level.name
            );
            result
        })
    }

    /// Runs `f` on this thread as if the CPU were the level called `name`, as
    /// far as the process has it. The level ends with `f`, also by a panic, and
    /// does not reach the threads `f` starts. What was made before keeps the
    /// kernels it was made for.
    ///
    /// # Panics
    /// If there is no such level, if the detector answers for another one, or
    /// if `f` never asked it at this level. Nested levels count separately.
    pub fn at_level<R>(name: &str, f: impl FnOnce() -> R) -> R {
        enter("at_level", named(name), f)
    }

    #[test]
    #[should_panic(expected = "nothing was chosen by the CPU at host")]
    fn nested_queries_do_not_count_for_the_outer_level() {
        at_level("host", || {
            at_level("portable", || super::super::available(Features(0)));
        });
    }

    #[test]
    #[should_panic(expected = "nothing was chosen by the CPU at host")]
    fn unwinding_a_nested_level_restores_the_query_count() {
        at_level("host", || {
            let result = std::panic::catch_unwind(|| {
                at_level("portable", || {
                    super::super::available(Features(0));
                    panic!("inner panic");
                });
            });
            assert!(result.is_err());
        });
    }

    /// Runs `suite` at every level, but once for those that leave the same of
    /// this CPU. It has to make its keys and connections itself.
    #[cfg(all(straumr_probe, target_arch = "x86_64"))]
    pub(crate) fn probe_every_level(what: &str, suite: impl Fn()) {
        assert!(cap() == Features(u32::MAX), "{what}: started under a level");
        let mut seen = std::vec::Vec::new();
        for level in super::LEVELS {
            let left = left(*level);
            if !seen.contains(&left) {
                super::report_level(what, *level, left);
                seen.push(left);
                enter(what, *level, &suite);
            }
        }
    }
}

#[cfg(test)]
pub(crate) use harness::*;

#[cfg(test)]
mod harness {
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
            entered(Kernel("cipher::other_simd::blocks"))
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
}
