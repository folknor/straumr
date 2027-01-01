//! What the CPU can run, and the proof a kernel needs before it runs.
//!
//! An accelerated kernel states its instruction set three times: in the
//! run-time check that selects it, in the features it is compiled with, and in
//! the instructions its body uses. If the three disagree the result is an
//! illegal instruction, on a CPU nobody tests on. Here they come from one
//! table and the compiler compares them:
//!
//! - [`FEATURES`] lists every probed feature with what rustc implies by it.
//! - The token table names the feature sets kernels need. A token such as
//!   [`Avx512f`] is a zero-sized proof: [`Avx512f::get`] is the only way to
//!   obtain one, and it checks the whole set, implied features included. The
//!   proof holds for the life of the process, as the standard library's own
//!   detection cache assumes.
//! - [`entry!`] writes the function that crosses into a kernel. It takes the
//!   token, and the `#[target_feature]` attribute it carries comes from the
//!   token's row.
//!
//! A kernel's body is tied to the token in one of two ways:
//!
//! - **An attributed kernel** is an ordinary safe function with its own
//!   `#[target_feature]`. The entry calls it from safe code, so it does not
//!   compile if it enables something the token does not prove. Its arithmetic
//!   intrinsics are called outside `unsafe`, so they do not compile if the
//!   attribute does not cover them.
//! - **A token-passing kernel** is `#[inline(always)]`, which rustc does not
//!   allow together with `#[target_feature]`. It has no attribute and does not
//!   import `core::arch` intrinsics; it calls them as methods of its token
//!   (`isa._mm512_add_epi32(a, b)`), and [`isa_ops!`] checks each method
//!   against the token's row.
//!
//! No `unsafe` block in a kernel may contain an intrinsic: it would hide a
//! missing feature. Vectors are read and written with [`from_array`] and
//! [`to_array`], which are plain memory accesses and need no token.
//!
//! Two things are not in a build that ships, and the modules below decide
//! which builds have them, each with an empty one for the others. `process`
//! takes features away as `STRAUMR_TEST_CPU` says: in a test binary, in a build
//! that tests look into from outside (`straumr_probe`) and in a benchmark build
//! (`straumr_bench`). `observed` records which kernels ran, and can take
//! features away from one thread: in the first two alone.
#![allow(unsafe_code)]
#![cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    expect(
        dead_code,
        unused_imports,
        unused_macros,
        reason = "no other target has accelerated kernels; the tests still ask for levels"
    )
)]

use std::sync::OnceLock;

#[cfg(any(test, straumr_bench, straumr_probe))]
pub(crate) mod levels;
#[cfg(any(test, straumr_probe))]
pub(crate) mod observed;
#[cfg(not(any(test, straumr_probe)))]
// path: Select the whole observer module here so production kernels compile without recording.
#[path = "cpu/unobserved.rs"]
pub(crate) mod observed;
#[cfg(target_arch = "aarch64")]
mod ops_arm;
#[cfg(target_arch = "x86_64")]
mod ops_x86;
#[cfg(any(test, straumr_bench, straumr_probe))]
pub(crate) mod process;
#[cfg(not(any(test, straumr_bench, straumr_probe)))]
// path: Select the whole process module here so shipped builds never read a CPU mask.
#[path = "cpu/unmasked.rs"]
mod process;

/// A set of CPU features, one bit per row of [`FEATURES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Features(u32);

impl Features {
    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    const fn with(self, other: Self) -> Self {
        Features(self.0 | other.0)
    }
}

const fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The bit of the feature called `name`. A name missing from the table does
/// not compile where the result is a constant.
const fn bit(name: &str) -> Features {
    let mut i = 0;
    while i < FEATURES.len() {
        if same_name(FEATURES[i].0, name) {
            return Features(1 << i);
        }
        i += 1;
    }
    panic!("not in the feature table")
}

/// `names` and everything they imply, transitively. rustc may use an implied
/// feature inside a function that enables its successor, and a hypervisor can
/// hide one CPUID bit without the other, so the whole set is required.
pub(crate) const fn required(names: &[&str]) -> Features {
    let mut set = Features(0);
    let mut i = 0;
    while i < names.len() {
        set = set.with(bit(names[i]));
        i += 1;
    }
    loop {
        let before = set;
        let mut i = 0;
        while i < FEATURES.len() {
            if set.0 & (1 << i) != 0 {
                let mut j = 0;
                while j < FEATURES[i].1.len() {
                    set = set.with(bit(FEATURES[i].1[j]));
                    j += 1;
                }
            }
            i += 1;
        }
        if set.0 == before.0 {
            return set;
        }
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! probe {
    ($name:tt) => {
        std::is_x86_feature_detected!($name)
    };
}
// Every backend of the standard library's detector should report `aes` only
// with FEAT_PMULL beside it, as rustc's feature of that name means both.
// Asking for the two by name does not depend on that.
#[cfg(target_arch = "aarch64")]
macro_rules! probe {
    ("aes") => {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    };
    ($name:tt) => {
        std::arch::is_aarch64_feature_detected!($name)
    };
}

macro_rules! features {
    ($($name:tt => [$($implied:tt),*];)*) => {
        /// Every feature a token needs, and the features rustc turns on with
        /// it. The second column is rustc's own table, not a statement about
        /// CPUs: what a kernel needs beyond it goes in the token's row. A
        /// test compares it with the compiler.
        const FEATURES: &[(&str, &[&str])] = &[$(($name, &[$($implied),*])),*];

        /// What the CPU has and the operating system has enabled.
        ///
        /// Nothing on big-endian AArch64: the kernels there read and write
        /// their vectors as a little-endian CPU does.
        fn detect() -> Features {
            let found = Features(0);
            if cfg!(all(target_arch = "aarch64", target_endian = "big")) {
                return found;
            }
            $(let found = if probe!($name) { found.with(const { bit($name) }) } else { found };)*
            found
        }

        observed::compiled_in! { $($name)* }
    };
}

#[cfg(target_arch = "x86_64")]
features! {
    "sse2" => [];
    "sse3" => ["sse2"];
    "ssse3" => ["sse3"];
    "sse4.1" => ["ssse3"];
    "sse4.2" => ["sse4.1"];
    "aes" => ["sse2"];
    "pclmulqdq" => ["sse2"];
    "sha" => ["sse2"];
    "avx" => ["sse4.2"];
    "avx2" => ["avx"];
    "fma" => ["avx"];
    "f16c" => ["avx"];
    "bmi1" => [];
    "bmi2" => [];
    "avx512f" => ["avx2", "fma", "f16c"];
    "avx512bw" => ["avx512f"];
    "avx512vl" => ["avx512f"];
    "avx512ifma" => ["avx512f"];
    "vaes" => ["avx2", "aes"];
    "vpclmulqdq" => ["avx", "pclmulqdq"];
}

// `aes` brings FEAT_PMULL, `sha2` FEAT_SHA1 with FEAT_SHA256, and `sha3`
// FEAT_SHA512 with FEAT_SHA3.
#[cfg(target_arch = "aarch64")]
features! {
    "neon" => [];
    "aes" => ["neon"];
    "sha2" => ["neon"];
    "sha3" => ["sha2"];
}

// Targets without accelerated kernels.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
features! {}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
observed::token_table! {}

/// The detected features, minus what a test or bench run masks.
#[inline]
fn host() -> Features {
    static HOST: OnceLock<Features> = OnceLock::new();
    *HOST.get_or_init(|| process::limit(detect()))
}

/// Whether every feature of `needed` may be used now.
/// Keep this private. A dispatcher must obtain a token so the kernel's
/// entry point can require proof of the very features that were checked.
#[inline]
fn available(needed: Features) -> bool {
    observed::answer(host(), needed)
}

/// An instruction set that kernels are written for, as [`kernels`](crate::kernels)
/// tells of it: the CPU features of one row of the token table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Isa(&'static str);

impl Isa {
    /// The features that the row names, joined by `+`, as rustc spells them. What they
    /// imply beyond that is not added.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }

    pub(crate) fn of<T: Capability>(_: T) -> Self {
        T::ISA
    }

    /// Of no token, for the tests of the record itself.
    #[cfg(test)]
    pub(crate) const SYNTHETIC: Self = Self("synthetic");
}

/// What the tokens have in common.
pub(crate) trait Capability: Copy {
    const ISA: Isa;
}

macro_rules! joined {
    ($first:literal $($more:literal)*) => { concat!($first $(, "+", $more)*) };
}

/// Declares the tokens and, for each, its arm of `entry!` and `isa_ops!`.
/// Keep the expansion local to these declarative macros. The compiler
/// checks the few operations each kernel uses against its row, so we need
/// neither a procedural macro to interpret intrinsics nor a general SIMD API.
///
/// `Strong = "features" => Weak;` also lets a `Strong` stand for a `Weak`
/// (through `Deref`, so it has the weaker token's operations and `*strong`
/// is the weaker token). The edge does not compile unless `Strong` needs all
/// that `Weak` needs.
macro_rules! tokens {
    ($d:tt $($(#[$doc:meta])* $Token:ident = $($feature:literal)+ $(=> $Weaker:ident)?;)+) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub(crate) struct $Token(());

            impl $Token {
                pub(crate) const REQUIRED: Features = required(&[$($feature),+]);

                /// The proof, if this CPU has the features.
                #[inline]
                pub(crate) fn get() -> Option<Self> {
                    available(Self::REQUIRED).then_some($Token(()))
                }
            }

            impl Capability for $Token {
                const ISA: Isa = Isa(joined!($($feature)+));
            }

            $(
                const _: () = assert!(
                    $Token::REQUIRED.contains($Weaker::REQUIRED),
                    "a token can only stand for one that needs no more than it does"
                );

                impl core::ops::Deref for $Token {
                    type Target = $Weaker;
                    #[inline(always)]
                    fn deref(&self) -> &$Weaker {
                        &$Weaker(())
                    }
                }
            )?
        )+

        observed::token_table! { $($Token)+ }

        /// Writes the entry point of a kernel: a safe function whose first
        /// argument is the token that proves the CPU can run it.
        ///
        /// `entry!(Token => @ID fn name(args) -> R = kernel;)` calls an
        /// attributed kernel, `... => body;` a token-passing one, with the token
        /// as its first argument. A generic entry lists its parameters twice, as
        /// declared and as passed on: `fn name{S: Schedule}[S](args)`.
        ///
        /// `@ID` names the kernel for tests, and every entry has one. `@ID{work}`
        /// also says how much this call is given, in terms of its arguments.
        /// Builds that are looked into count the calls that returned
        /// (`observed::record`), so a kernel need not count for itself. In the
        /// others `work` is not even evaluated.
        macro_rules! entry {
            $(($Token => $d($d body:tt)*) => {
                $crate::cpu::emit_entry! { $Token [$($feature)+] $d($d body)* }
            };)+
        }
        pub(crate) use entry;

        macro_rules! isa_ops {
            $(($Token: $d($d op:tt)*) => {
                $crate::cpu::emit_ops! { $Token [$($feature)+] $d($d op)* }
            };)+
        }
        use isa_ops;
    };
}

/// The expansion of [`entry!`]. It does not compile if the features it is given
/// are more than the token proves, whoever gives them.
macro_rules! emit_entry {
    (
        $Token:ident [$($feature:tt)+]
        @$id:ident $({$work:expr})?
        $(#[$meta:meta])*
        $vis:vis fn $name:ident $({$($generics:tt)*} [$($passed:tt)*])?
        ($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? = $kernel:path;
    ) => {
        $crate::cpu::observed::declare! { $Token $id $name }
        $(#[$meta])*
        #[inline]
        #[allow(clippy::too_many_arguments)]
        $vis fn $name $(<$($generics)*>)? (
            _: $crate::cpu::$Token, $($arg: $ty),*
        ) $(-> $ret)? {
            const _: () = assert!(
                $crate::cpu::$Token::REQUIRED
                    .contains($crate::cpu::required(&[$($feature),+])),
                "the token does not prove these features"
            );
            $(#[target_feature(enable = $feature)])+
            fn enter $(<$($generics)*>)? ($($arg: $ty),*) $(-> $ret)? {
                $kernel($($arg),*)
            }
            $crate::cpu::observed::record!($id $({$work})? => {
                // SAFETY: the token exists only where the CPU has every feature
                // of its row, which are the features of `enter`.
                #[allow(unsafe_code)]
                let result = unsafe { enter $(::<$($passed)*>)? ($($arg),*) };
                result
            })
        }
    };
    (
        $Token:ident [$($feature:tt)+]
        @$id:ident $({$work:expr})?
        $(#[$meta:meta])*
        $vis:vis fn $name:ident $({$($generics:tt)*} [$($passed:tt)*])?
        ($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? => $body:path;
    ) => {
        $crate::cpu::observed::declare! { $Token $id $name }
        $(#[$meta])*
        #[inline]
        #[allow(clippy::too_many_arguments)]
        $vis fn $name $(<$($generics)*>)? (
            isa: $crate::cpu::$Token, $($arg: $ty),*
        ) $(-> $ret)? {
            const _: () = assert!(
                $crate::cpu::$Token::REQUIRED
                    .contains($crate::cpu::required(&[$($feature),+])),
                "the token does not prove these features"
            );
            $(#[target_feature(enable = $feature)])+
            fn enter $(<$($generics)*>)? (
                isa: $crate::cpu::$Token, $($arg: $ty),*
            ) $(-> $ret)? {
                $body(isa, $($arg),*)
            }
            $crate::cpu::observed::record!($id $({$work})? => {
                // SAFETY: as above.
                #[allow(unsafe_code)]
                let result = unsafe { enter $(::<$($passed)*>)? (isa, $($arg),*) };
                result
            })
        }
    };
}
pub(crate) use emit_entry;

/// The expansion of `isa_ops!`: each intrinsic becomes a safe method of the
/// token. The method calls the intrinsic directly. Beside it, `check` makes
/// the same call from safe code compiled with the token's features. It is
/// never run; it is there because it does not compile when the features do
/// not cover the intrinsic.
macro_rules! emit_ops {
    ($Token:ident [$($feature:tt)+]) => {};
    (
        $Token:ident [$($feature:tt)+]
        fn $op:ident $(<const $N:ident: $n:ty>)? ($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;
        $($rest:tt)*
    ) => {
        impl $crate::cpu::$Token {
            #[inline(always)]
            pub(crate) fn $op $(<const $N: $n>)? (self, $($arg: $ty),*) $(-> $ret)? {
                const _: () = assert!(
                    $crate::cpu::$Token::REQUIRED
                        .contains($crate::cpu::required(&[$($feature),+])),
                    "the token does not prove these features"
                );
                #[expect(dead_code, reason = "compiled for its feature check, never run")]
                $(#[target_feature(enable = $feature)])+
                fn check $(<const $N: $n>)? ($($arg: $ty),*) $(-> $ret)? {
                    arch::$op $(::<$N>)? ($($arg),*)
                }
                // SAFETY: the token proves the features `check` was compiled
                // with, and `check` shows that they are all this call needs.
                unsafe { arch::$op $(::<$N>)? ($($arg),*) }
            }
        }
        $crate::cpu::emit_ops! { $Token [$($feature)+] $($rest)* }
    };
}
use emit_ops;

#[cfg(target_arch = "x86_64")]
tokens! { $
    /// 128-bit byte shuffles, in the two-operand encoding.
    Ssse3 = "ssse3";
    /// 128-bit integer vectors in the three-operand encoding.
    Avx = "avx" => Ssse3;
    /// 256-bit integer vectors.
    Avx2 = "avx2" => Avx;
    /// 256-bit vectors beside `rorx` and `andn`.
    Avx2Bmi = "avx2" "bmi1" "bmi2" => Avx2;
    /// 512-bit integer vectors.
    Avx512f = "avx512f" => Avx2;
    /// AVX-512 instructions on 256-bit vectors, beside `rorx` and `andn`.
    Avx512VlBmi = "avx512vl" "bmi1" "bmi2" => Avx2Bmi;
    /// 52-bit multiply-add on 512-bit vectors.
    Avx512Ifma = "avx512ifma" => Avx512f;
    /// 52-bit multiply-add on 256-bit vectors.
    Avx512IfmaVl = "avx512ifma" "avx512vl" => Avx512Ifma;
    /// SHA-1 and SHA-256 rounds. The kernels also blend and shuffle bytes,
    /// which rustc does not turn on with SHA-NI.
    ShaNi = "sha" "sse4.1";
    /// AES rounds on single blocks.
    AesNi = "aes";
    /// AES and carry-less multiplies, one block per vector.
    WideXmm = "aes" "pclmulqdq" "ssse3" => Ssse3;
    /// AES and carry-less multiplies, two blocks per vector.
    WideYmm = "vaes" "vpclmulqdq" => WideXmm;
    /// AES and carry-less multiplies, four blocks per vector.
    WideZmm = "vaes" "vpclmulqdq" "avx512f" "avx512bw" => WideYmm;
}

#[cfg(target_arch = "aarch64")]
tokens! { $
    /// Advanced SIMD.
    Neon = "neon";
    /// AES rounds and 64-bit polynomial multiplies.
    ArmAes = "aes" => Neon;
    /// SHA-1 and SHA-256 rounds.
    ArmSha2 = "sha2" => Neon;
    /// SHA-512 rounds.
    ArmSha512 = "sha3" => ArmSha2;
}

mod memory;
pub(crate) use memory::*;

/// The one report of which accelerated kernels a test drove on this host, so that
/// its log shows the coverage that the CPU (and any `STRAUMR_TEST_CPU` mask)
/// allowed: `what: RUNNING isa` or `SKIPPED: what: isa (not supported here)`.
/// `what` is what the kernels are held to.
#[cfg(test)]
#[expect(clippy::print_stderr, reason = "record accelerated test coverage")]
pub(crate) fn report(what: &str, isa: Isa, runs: bool) {
    let isa = isa.name();
    if runs {
        std::eprintln!("{what}: RUNNING {isa}");
    } else {
        straumr_test_base::skipped(format_args!("{what}: {isa} (not supported here)"));
    }
}

/// [Reports](report) whether the CPU gave `token`, and returns it.
#[cfg(test)]
pub(crate) fn granted<T: Capability>(what: &str, token: Option<T>) -> Option<T> {
    report(what, T::ISA, token.is_some());
    token
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Distributable builds target the baseline CPU (`CPU.md`): the runtime
    /// dispatch picks AVX2 and newer paths itself, but a build compiled with
    /// them enabled runs them unconditionally and faults on a Sandy Bridge.
    /// Fails such a build unless the run declares itself native
    /// (`STRAUMR_NATIVE_BUILD`), which lets the compiler use the features of
    /// its own CPU everywhere, portable fallbacks included.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn build_stays_within_sandy_bridge() {
        let native = process::settings().machine.native;
        if !native {
            straumr_test_compiler::check_sandy_bridge();
        }
        let beyond = observed::compiled_beyond_sandy_bridge();
        assert!(
            beyond.is_empty() || native,
            "compiled with {beyond:?}, beyond the Sandy Bridge baseline; build for the baseline \
             CPU, or set STRAUMR_NATIVE_BUILD for a build that never leaves this machine"
        );
    }

    /// The CPU that this crate is built for, by name and without what rustc implies. The
    /// check of the build above, a run on the real CPU (`STRAUMR_EXPECT_CPU`) and one
    /// on a simulated one all go by this row, and would move with it.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sandy_bridge_has_what_it_has() {
        assert_eq!(
            levels::Level::SANDYBRIDGE.features.unwrap().names(),
            [
                "sse2",
                "sse3",
                "ssse3",
                "sse4.1",
                "sse4.2",
                "aes",
                "pclmulqdq",
                "avx"
            ]
        );
    }

    /// A token is refused as soon as any one feature of its row, or any
    /// feature rustc implies by one, is missing: a hypervisor can hide a
    /// single CPUID bit. Asks for the real tokens, so a token the host lacks
    /// anyway is only checked against its requirement.
    #[test]
    fn every_missing_feature_refuses_the_token() {
        let all = Features(u32::MAX);
        for token in TOKENS {
            assert_eq!(
                (token.granted)(),
                host().contains(token.required),
                "{}",
                token.name
            );
            for (i, (feature, _)) in FEATURES.iter().enumerate() {
                let without = Features(all.0 & !(1 << i));
                assert_eq!(
                    observed::with_only(Some(without), token.granted),
                    host().contains(token.required) && token.required.0 & (1 << i) == 0,
                    "{} without {feature}",
                    token.name
                );
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            // Spelled out where it matters most: the features rustc adds to
            // AVX-512F, and the one the SHA kernels add to SHA-NI.
            for implied in ["avx2", "fma", "f16c", "avx", "sse4.2"] {
                assert!(Avx512Ifma::REQUIRED.contains(bit(implied)), "{implied}");
            }
            assert!(ShaNi::REQUIRED.contains(bit("ssse3")));
        }
    }

    /// Every Mac with an Arm CPU has all the features in the table, and the
    /// macOS run is the one that has to show the kernels at work. Tests of a
    /// kernel skip what they are refused, so this fails unless only the mask
    /// takes something away.
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn a_mac_has_every_token() {
        let mask = process::settings().cap();
        for token in TOKENS {
            assert_eq!(
                (token.granted)(),
                mask.limit(token.required).contains(token.required),
                "{}",
                token.name
            );
        }
    }

    /// Two tokens of one name could not be told apart in a report.
    #[test]
    fn every_token_has_a_name_of_its_own() {
        let mut names: Vec<_> = TOKENS.iter().map(|token| token.isa).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), TOKENS.len());
    }

    /// The implied features against the compiler that builds this crate. A
    /// toolchain that starts turning on one more feature inside a kernel
    /// would otherwise go unnoticed until a CPU without it ran the kernel.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn implied_features_match_the_compiler() {
        use straumr_test_compiler as compiler;
        let control = if cfg!(target_arch = "x86_64") {
            "x86_64-unknown-linux-gnu"
        } else {
            "aarch64-unknown-linux-musl"
        };
        compare(compiler::TARGET);
        if control != compiler::TARGET {
            compare(control);
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn compare(target: &str) {
        let enabled = |extra: &str| {
            straumr_test_compiler::features(target, &std::format!("-Ctarget-feature={extra}"))
        };
        let baseline = enabled("");
        for (name, _) in FEATURES {
            let mut compiler = enabled(&std::format!("+{name}"));
            compiler.retain(|f| !baseline.contains(f));
            compiler.sort();
            let set = required(&[*name]);
            let mut table: Vec<_> = FEATURES
                .iter()
                .filter(|(f, _)| set.contains(bit(f)))
                .map(|(f, _)| std::string::ToString::to_string(f))
                .filter(|f| !baseline.contains(f))
                .collect();
            table.sort();
            assert_eq!(table, compiler, "what {name} implies on {target}");
        }
    }
}
