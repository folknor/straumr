//! Capability levels: the CPUs a test or bench run can pretend to have.
//!
//! A level only takes features away. `STRAUMR_TEST_CPU` caps the whole
//! process (`process`), and a build that is looked into can take more away from
//! one thread and walk a suite through the levels (`observed`).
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

// The typed constants and the list used by the environment parser share rows.
macro_rules! profiles {
    ($($(#[$attr:meta])* $id:ident = $row:expr,)+) => {
        impl Level {
            /// Takes nothing away.
            pub const HOST: Self = Level { name: "host", features: None };
            $($(#[$attr])* pub const $id: Self = $row;)+
        }
        pub(crate) const LEVELS: &[Level] = &[$($(#[$attr])* Level::$id,)+ Level::HOST];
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

impl Features {
    pub(super) const fn intersection(self, other: Self) -> Self {
        Features(self.0 & other.0)
    }
}

impl Level {
    /// What is left of `host`.
    pub(super) fn limit(self, host: Features) -> Features {
        self.features.map_or(host, |mask| host.intersection(mask))
    }
}
