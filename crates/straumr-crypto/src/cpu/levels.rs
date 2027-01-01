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

// The shared masks are x86 profiles on the bench host and portable
// everywhere else. Never ask another target to resolve an x86 feature.
macro_rules! profiles {
    ($($kind:ident $id:ident $name:literal $features:tt,)+) => {
        profiles!(@collect [] $($kind $id $name $features,)+);
    };
    (@collect [$($rows:tt)*] shared $id:ident $name:literal $features:tt, $($tail:tt)*) => {
        profiles!(@collect [$($rows)* $id = level($name, if cfg!(target_arch="x86_64") { &$features } else { &[] }),] $($tail)*);
    };
    (@collect [$($rows:tt)*] x86 $id:ident $name:literal $features:tt, $($tail:tt)*) => {
        profiles!(@collect [$($rows)* #[cfg(target_arch="x86_64")] $id = level($name, &$features),] $($tail)*);
    };
    (@collect [$($rows:tt)*] arm $id:ident $name:literal $features:tt, $($tail:tt)*) => {
        profiles!(@collect [$($rows)* #[cfg(target_arch="aarch64")] $id = level($name, &$features),] $($tail)*);
    };
    (@collect [$($rows:tt)*] unmasked HOST $name:literal [], $($tail:tt)*) => {
        profiles!(@collect [$($rows)* HOST = Level { name: $name, features: None },] $($tail)*);
    };
    (@collect [$($(#[$attr:meta])* $id:ident = $row:expr,)+]) => {
        use super::{Level, level};
        impl Level {
            $($(#[$attr])* pub const $id: Self = $row;)+
        }
        pub(crate) const LEVELS: &[Level] = &[
            $($(#[$attr])* Level::$id,)+
        ];
    };
}

mod profiles;
pub(crate) use profiles::LEVELS;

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
