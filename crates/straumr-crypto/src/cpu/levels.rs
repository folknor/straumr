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
pub struct Level {
    pub(crate) name: &'static str,
    pub(super) features: Option<Features>,
}

const fn level(name: &'static str, features: &[&str]) -> Level {
    Level {
        name,
        features: Some(required(features)),
    }
}

pub(super) const HOST: Level = Level {
    name: "host",
    features: None,
};

// The typed constants and the list used by the environment parser share rows.
macro_rules! profiles {
    ($($(#[$attr:meta])* $id:ident = $row:expr,)+) => {
        impl Level {
            #[cfg(any(test, straumr_probe))]
            pub const HOST: Self = HOST;
            $($(#[$attr])* pub const $id: Self = $row;)+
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

impl Level {
    pub(super) fn limit(self, host: Features) -> Features {
        self.features.map_or(host, |mask| host.intersection(mask))
    }
}

/// What a thread sees of the CPU.
#[cfg(any(test, straumr_probe))]
mod cap {
    use super::Features;
    use core::cell::Cell;

    std::thread_local! {
        static CAP: Cell<Option<Features>> = const { Cell::new(None) };
        static QUESTIONS: Cell<usize> = const { Cell::new(0) };
    }

    /// Whether the thread's cap leaves `needed` of `host`, counted as a
    /// question.
    pub(super) fn capped(host: Features, needed: Features) -> bool {
        QUESTIONS.set(QUESTIONS.get().wrapping_add(1));
        CAP.get()
            .map_or(host, |mask| host.intersection(mask))
            .contains(needed)
    }

    /// The cap of this thread, None where there is none.
    pub(super) fn cap() -> Option<Features> {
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
    pub(in crate::cpu) fn with_only<R>(features: Option<Features>, f: impl FnOnce() -> R) -> R {
        struct Restore(Option<Features>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CAP.set(self.0);
            }
        }
        let _restore = Restore(CAP.replace(match (CAP.get(), features) {
            (Some(a), Some(b)) => Some(a.intersection(b)),
            (a, b) => a.or(b),
        }));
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

/// Runs `f` on this thread as if the CPU were the given level.
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn with_level<R>(level: Level, f: impl FnOnce() -> R) -> R {
    with_only(level.features, f)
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
mod probe;

#[cfg(any(test, straumr_probe))]
mod runs;
#[cfg(any(test, all(straumr_probe, target_arch = "x86_64")))]
pub(crate) use runs::during;
#[cfg(any(test, straumr_probe))]
pub(crate) use runs::{Kernel, Runs, returned};

#[cfg(test)]
pub(crate) use harness::*;

#[cfg(test)]
mod harness;
