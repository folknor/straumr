//! Capability levels: the CPUs a test or bench run can pretend to have.
//!
//! A level only takes features away. `STRAUMR_TEST_CPU` caps the whole
//! process; [`at_every_level`] runs one suite on the calling thread under
//! every level the host can stand in for.
use super::{Features, required};

/// A named CPU and all it has.
#[derive(Clone, Copy)]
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

/// From nothing to everything. The rows that name no real CPU separate
/// features that usually come together, so that no kernel leans on a
/// neighbour's.
#[cfg(target_arch = "x86_64")]
const LEVELS: &[Level] = &[
    level("portable", &[]),
    level("aes-only", &["aes"]),
    level("clmul-only", &["pclmulqdq", "ssse3"]),
    level("westmere", &["sse4.2", "aes", "pclmulqdq"]),
    level("sandybridge", &["avx", "aes", "pclmulqdq"]),
    level("avx2-no-aes", &["avx2"]),
    level("avx2-only", &["avx2", "aes", "pclmulqdq"]),
    level(
        "haswell",
        &["avx2", "fma", "f16c", "bmi1", "bmi2", "aes", "pclmulqdq"],
    ),
    level(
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
    level("avx512f-only", &["avx512f", "aes", "pclmulqdq"]),
    level(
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
    level(
        "ifma-without-vl",
        &["avx512ifma", "bmi1", "bmi2", "aes", "pclmulqdq"],
    ),
    level(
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
    HOST,
];

/// The workspace sweeps and benches use x86 profile names on every
/// target. Elsewhere those profiles select the portable paths.
#[cfg(not(target_arch = "x86_64"))]
const LEVELS: &[Level] = &[
    level("portable", &[]),
    level("westmere", &[]),
    level("sandybridge", &[]),
    level("haswell", &[]),
    level("alderlake", &[]),
    #[cfg(target_arch = "aarch64")]
    level("neon-only", &["neon"]),
    #[cfg(target_arch = "aarch64")]
    level("armv8-crypto", &["aes", "sha2"]),
    #[cfg(target_arch = "aarch64")]
    level("sha512-only", &["sha3"]),
    #[cfg(target_arch = "aarch64")]
    level("armv8-sha512", &["aes", "sha3"]),
    HOST,
];

pub(super) fn named(name: &str) -> Level {
    match LEVELS.iter().find(|l| l.name == name) {
        Some(level) => *level,
        None => panic!(
            "no capability level {name:?}, only {:?}",
            LEVELS.iter().map(|l| l.name).collect::<std::vec::Vec<_>>()
        ),
    }
}

#[cfg(test)]
pub(crate) use harness::*;

#[cfg(test)]
mod harness {
    use super::super::{Features, host, report_kernel};
    #[cfg(target_arch = "x86_64")]
    use super::named;
    use super::{LEVELS, Level};
    use core::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::vec::Vec;

    /// What a suite asked and which kernels it entered under one level.
    #[derive(Default)]
    struct Trace {
        /// Every distinct question put to the detector, with its answer.
        answers: Vec<(Features, bool)>,
        entered: BTreeSet<&'static str>,
    }

    std::thread_local! {
        static CAP: Cell<Features> = const { Cell::new(Features(u32::MAX)) };
        static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
    }

    /// The detector's answer under this thread's level, noted for the suite
    /// that is running.
    pub(crate) fn answer(host: Features, needed: Features) -> bool {
        let yes = host.intersection(CAP.get()).contains(needed);
        TRACE.with_borrow_mut(|t| {
            if let Some(t) = t
                && !t.answers.contains(&(needed, yes))
            {
                t.answers.push((needed, yes));
            }
        });
        yes
    }

    /// Notes that a kernel is about to run. `entry!` calls this before the
    /// kernel's first store: an AEAD open must not unwind between that and
    /// arming its rollback.
    pub(crate) fn entered(kernel: &'static str) {
        TRACE.with_borrow_mut(|t| {
            if let Some(t) = t {
                t.entered.insert(kernel);
            }
        });
    }

    /// Runs `f` on this thread as if the CPU had nothing outside `features`.
    /// What `f` spawns is not capped.
    pub(in crate::cpu) fn with_only<R>(features: Features, f: impl FnOnce() -> R) -> R {
        struct Restore(Features);
        impl Drop for Restore {
            fn drop(&mut self) {
                CAP.set(self.0);
            }
        }
        let _restore = Restore(CAP.replace(features));
        f()
    }

    /// Runs `f` on this thread as if the CPU were the level called `name`.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn with_level<R>(name: &str, f: impl FnOnce() -> R) -> R {
        with_only(named(name).features, f)
    }

    /// The kernels a suite entered through the dispatchers at each level.
    pub(crate) struct Coverage {
        what: &'static str,
        /// Each level, and which of `runs` stands for it.
        levels: Vec<(Level, usize)>,
        runs: Vec<Trace>,
    }

    impl Coverage {
        /// Fails unless the suite entered `kernel` (the end of its path, such
        /// as `xmm::apply_avx`) at the level called `level`, if the host has
        /// all of that level. A suite that passes without reaching a kernel
        /// is no evidence about it. The kernel is noted before it runs, so
        /// the suite must give it enough input to do its work.
        #[track_caller]
        pub(crate) fn expect(&self, level: &str, kernel: &str) -> &Self {
            let (Level { features, .. }, run) = self
                .levels
                .iter()
                .find(|(l, _)| l.name == level)
                .unwrap_or_else(|| panic!("no capability level {level:?}"));
            // HOST is an unrestricted mask, including bits with no feature
            // assigned. It always stands for this process's actual CPU.
            let can_run = level == super::HOST.name || host().contains(*features);
            report_kernel(self.what, &format_args!("{kernel} at {level}"), can_run);
            let entered = &self.runs[*run].entered;
            assert!(
                !can_run || entered.iter().any(|e| e.ends_with(kernel)),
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
        assert!(
            CAP.get() == Features(u32::MAX),
            "{what}: started under a level"
        );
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
            std::eprintln!("{what}: level {}", level.name);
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

        // Read the workspace at test time so packaged crates can run without it.
        let benches = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../brokkr.d/benches-crypto.toml");
        if benches.try_exists().unwrap() {
            let config = std::fs::read_to_string(benches).unwrap();
            let (_, section) = config.split_once("[bench_params.crypto_mask]").unwrap();
            let choices = section
                .trim_start()
                .strip_prefix("mask = { choices = [")
                .unwrap()
                .split_once(']')
                .unwrap()
                .0;
            for choice in choices.split(',') {
                let name = choice.trim().trim_matches('"');
                if name != "none" {
                    let level = super::named(name);
                    #[cfg(not(target_arch = "x86_64"))]
                    assert_eq!(level.features, portable);
                    #[cfg(target_arch = "x86_64")]
                    assert_eq!(level.name, name);
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        assert!(sandy.contains(super::super::WideXmm::REQUIRED));
        #[cfg(not(target_arch = "x86_64"))]
        assert_eq!(sandy, portable);
    }

    /// The process cap reaches the detector.
    #[test]
    fn cpu_profile_tier() {
        let cap = super::super::process_level();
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
        let runs = Cell::new(0);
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
        assert_eq!(CAP.get(), Features(u32::MAX));
        at_every_level("harness: after a panic", || ());
    }

    #[test]
    #[should_panic(expected = "host did not reach sha256::nothing")]
    fn an_unreached_kernel_fails() {
        // Every host has everything it has, so this cannot be skipped.
        at_every_level("harness: coverage", || ()).expect("host", "sha256::nothing");
    }
}
