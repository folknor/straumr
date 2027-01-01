//! What tests see of the dispatch: the kernels that ran, and a CPU that one thread
//! takes for a lesser one. The unit tests have it, and so have those outside of the
//! crate that link a build made for them (`probe`). Any other build has
//! `unobserved.rs` in its place, of which nothing is left once it is compiled.
//!
//! Two walkers run a suite on the calling thread under every level the host can stand
//! in for: the tests of this crate have `at_every_level`, which knows the kernels
//! that ran, and the probe has `probe_every_level`.
#[cfg(test)]
use super::Isa;
use super::levels::Level;
use super::{COMPILED_IN, FEATURES, Features, TOKENS, bit, required};

/// A token as the tests of the table and the probe see it.
pub(super) struct Token {
    pub(super) name: &'static str,
    #[cfg(test)]
    pub(super) isa: Isa,
    pub(super) required: Features,
    pub(super) granted: fn() -> bool,
}

/// Declares every token and what it needs.
macro_rules! token_table {
    ($($Token:ident)*) => {
        const TOKENS: &[observed::Token] = &[$(observed::Token {
            name: stringify!($Token),
            #[cfg(test)]
            isa: <$Token as Capability>::ISA,
            required: $Token::REQUIRED,
            granted: || $Token::get().is_some(),
        }),*];
    };
}
pub(super) use token_table;

/// Declares which of the probed features this build uses without asking.
macro_rules! compiled_in {
    ($($name:tt)*) => {
        const COMPILED_IN: &[(&str, bool)] = &[$(($name, cfg!(target_feature = $name))),*];
    };
}
pub(super) use compiled_in;

/// Declares the identity of the entry `$name`.
macro_rules! declare {
    ($Token:ident $id:ident $name:ident) => {
        #[cfg(test)]
        const _: () = $crate::cpu::observed::Expected::$id;
        impl $crate::cpu::observed::Kernel {
            pub(crate) const $id: Self = Self {
                path: concat!(module_path!(), "::", stringify!($name)),
                isa: <$crate::cpu::$Token as $crate::cpu::Capability>::ISA,
            };
        }
    };
}
pub(crate) use declare;

/// Does `$call`, the crossing into the kernel `$id`, and counts it once it is back.
macro_rules! record {
    ($id:ident $({$work:expr})? => $call:block) => {{
        let given = $crate::cpu::observed::Runs::once()$(.of($work))?;
        let result = $call;
        $crate::cpu::observed::returned($crate::cpu::observed::Kernel::$id, given);
        result
    }};
}
pub(crate) use record;

impl Features {
    pub(super) const fn without(self, other: Self) -> Self {
        Features(self.0 & !other.0)
    }

    /// The names of the features in the set.
    pub(super) fn names(self) -> std::vec::Vec<&'static str> {
        let all = FEATURES.iter().map(|(name, _)| *name);
        all.filter(|name| self.contains(bit(name))).collect()
    }
}

/// What every CPU of the architecture has, and every build for it uses.
const BASELINE: Features = required(if cfg!(target_arch = "x86_64") {
    &["sse2"]
} else if cfg!(target_arch = "aarch64") {
    &["neon"]
} else {
    &[]
});

/// The features beyond `allowed` that this build was compiled to use without asking.
///
/// Covers the feature table and, on x86-64, the later features listed here. rustc
/// gives a program no way to ask for all it was compiled with.
fn compiled_beyond(allowed: Features) -> std::vec::Vec<&'static str> {
    #[cfg(target_arch = "x86_64")]
    macro_rules! unprobed {
        ($($name:tt)+) => { &[$(($name, cfg!(target_feature = $name))),+] };
    }
    #[cfg(target_arch = "x86_64")]
    let unprobed: &[(&str, bool)] = unprobed![
        "adx" "avx512bitalg" "avx512cd" "avx512dq" "avx512vbmi" "avx512vbmi2" "avx512vnni"
        "avx512vpopcntdq" "gfni" "lzcnt" "movbe" "rdrand" "rdseed" "xsavec" "xsaves"
    ];
    #[cfg(not(target_arch = "x86_64"))]
    let unprobed: &[(&str, bool)] = &[];
    COMPILED_IN
        .iter()
        .filter(|(name, _)| !allowed.contains(bit(name)))
        .chain(unprobed)
        .filter(|(_, on)| *on)
        .map(|(name, _)| *name)
        .collect()
}

/// What this build uses without asking beyond what every CPU of the architecture has.
pub(super) fn compiled_beyond_baseline() -> std::vec::Vec<&'static str> {
    compiled_beyond(BASELINE)
}

/// What this build was compiled to use that a Sandy Bridge lacks.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn compiled_beyond_sandy_bridge() -> std::vec::Vec<&'static str> {
    compiled_beyond(Level::SANDYBRIDGE.features.unwrap())
}

/// What a thread sees of the CPU.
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
    pub(crate) fn questions() -> usize {
        QUESTIONS.get()
    }

    /// Keeps what an observer or a nested level asks out of the enclosing count. What
    /// it was answered still tells one level from another for `at_every_level`.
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
use cap::cap;
#[cfg(test)]
pub(crate) use cap::questions;
pub(crate) use cap::uncounted;
pub(in crate::cpu) use cap::with_only;

/// The detector's answer under this thread's level.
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

/// Levels for tests that link the crate as any program does. They cannot see
/// which kernel ran, so nothing here rests on what a suite asked: each level
/// is checked against the CPU as it is entered, and has to be asked about.
pub(crate) mod probe;

pub(crate) mod runs;
pub(crate) use runs::{Kernel, Runs, returned};

#[cfg(test)]
pub(crate) use harness::*;

#[cfg(test)]
#[path = "observed/harness_tests.rs"]
mod harness;
