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
//! missing feature. Vectors are read and written with [`load`], [`store`],
//! [`from_array`] and [`to_array`], which are plain memory accesses and
//! need no token.
//!
//! Only a test binary, a benchmark build (`straumr_bench`) and a build that
//! tests look into from outside (`straumr_probe`) can take features away:
//! through `STRAUMR_TEST_CPU`, which `process` reads, or, but for the benchmarks, `levels`.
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
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod ops_arm;
#[cfg(target_arch = "x86_64")]
mod ops_x86;
#[cfg(any(test, straumr_bench, straumr_probe))]
pub(crate) mod process;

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

    #[cfg(any(test, straumr_bench, straumr_probe))]
    const fn intersection(self, other: Self) -> Self {
        Features(self.0 & other.0)
    }

    #[cfg(any(test, straumr_probe))]
    const fn without(self, other: Self) -> Self {
        Features(self.0 & !other.0)
    }

    /// The names of the features in the set.
    #[cfg(any(test, straumr_probe))]
    fn names(self) -> std::vec::Vec<&'static str> {
        let all = FEATURES.iter().map(|(name, _)| *name);
        all.filter(|name| self.contains(bit(name))).collect()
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

        /// What this build was compiled to use without asking.
        #[cfg(any(test, straumr_probe))]
        const COMPILED_IN: &[(&str, bool)] = &[$(($name, cfg!(target_feature = $name))),*];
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
#[cfg(all(
    any(test, straumr_probe),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
const TOKENS: &[Token] = &[];

/// A token as the tests of the table and the probe see it.
#[cfg(any(test, straumr_probe))]
struct Token {
    name: &'static str,
    required: Features,
    granted: fn() -> bool,
}

/// What every CPU of the architecture has, and every build for it uses.
#[cfg(any(test, straumr_probe))]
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
#[cfg(any(test, straumr_probe))]
fn compiled_beyond(allowed: Features) -> std::vec::Vec<&'static str> {
    #[cfg(target_arch = "x86_64")]
    macro_rules! compiled_in {
        ($($name:tt)+) => { &[$(($name, cfg!(target_feature = $name))),+] };
    }
    #[cfg(target_arch = "x86_64")]
    let unprobed: &[(&str, bool)] = compiled_in![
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

/// What this build was compiled to use that a Sandy Bridge lacks.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn compiled_beyond_sandy_bridge() -> std::vec::Vec<&'static str> {
    compiled_beyond(levels::named("sandybridge").features)
}

/// The detected features, minus what a test or bench run masks.
#[inline]
fn host() -> Features {
    static HOST: OnceLock<Features> = OnceLock::new();
    *HOST.get_or_init(|| {
        let found = detect();
        #[cfg(any(test, straumr_bench, straumr_probe))]
        let found = found.intersection(process::settings().cap().features);
        found
    })
}

/// Whether every feature of `needed` may be used now.
/// Keep this private. A dispatcher must obtain a token so the kernel's
/// entry point can require proof of the very features that were checked.
#[inline]
fn available(needed: Features) -> bool {
    #[cfg(not(any(test, straumr_probe)))]
    return host().contains(needed);
    #[cfg(any(test, straumr_probe))]
    levels::answer(host(), needed)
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

        /// Every token and what it needs, for the tests of the table and the
        /// probe.
        #[cfg(any(test, straumr_probe))]
        const TOKENS: &[Token] = &[$(Token {
            name: stringify!($Token),
            required: $Token::REQUIRED,
            granted: || $Token::get().is_some(),
        }),+];

        /// Writes the entry point of a kernel: a safe function whose first
        /// argument is the token that proves the CPU can run it.
        ///
        /// `entry!(Token => fn name(args) -> R = kernel;)` calls an attributed
        /// kernel, `... => body;` a token-passing one, with the token as its
        /// first argument. A generic entry lists its parameters twice, as
        /// declared and as passed on: `fn name{S: Schedule}[S](args)`.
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
        $(@$id:ident)?
        $(#[$meta:meta])*
        $vis:vis fn $name:ident $({$($generics:tt)*} [$($passed:tt)*])?
        ($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? = $kernel:path;
    ) => {
        $(
            #[cfg(test)]
            impl $crate::cpu::levels::Kernel {
                pub(crate) const $id: Self = Self(concat!(module_path!(), "::", stringify!($name)));
            }
        )?
        $(#[$meta])*
        #[inline]
        #[allow(unsafe_code, clippy::too_many_arguments)]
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
            #[cfg(test)]
            $crate::cpu::levels::entered($crate::cpu::levels::Kernel(concat!(module_path!(), "::", stringify!($name))));
            // SAFETY: the token exists only where the CPU has every feature
            // of its row, which are the features of `enter`.
            unsafe { enter $(::<$($passed)*>)? ($($arg),*) }
        }
    };
    (
        $Token:ident [$($feature:tt)+]
        $(@$id:ident)?
        $(#[$meta:meta])*
        $vis:vis fn $name:ident $({$($generics:tt)*} [$($passed:tt)*])?
        ($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? => $body:path;
    ) => {
        $(
            #[cfg(test)]
            impl $crate::cpu::levels::Kernel {
                pub(crate) const $id: Self = Self(concat!(module_path!(), "::", stringify!($name)));
            }
        )?
        $(#[$meta])*
        #[inline]
        #[allow(unsafe_code, clippy::too_many_arguments)]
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
            #[cfg(test)]
            $crate::cpu::levels::entered($crate::cpu::levels::Kernel(concat!(module_path!(), "::", stringify!($name))));
            // SAFETY: as above.
            unsafe { enter $(::<$($passed)*>)? (isa, $($arg),*) }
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

/// A vector register's worth of plain integers, for which every bit pattern
/// is a value. It proves nothing about the CPU.
///
/// # Safety
/// The type has no padding and is valid for every bit pattern.
pub(crate) unsafe trait Vector: Copy {}

#[cfg(target_arch = "x86_64")]
mod vectors {
    use core::arch::x86_64::{__m128i, __m256i, __m512i};
    // SAFETY: vectors of integers.
    unsafe impl super::Vector for __m128i {}
    // SAFETY: as above.
    unsafe impl super::Vector for __m256i {}
    // SAFETY: as above.
    unsafe impl super::Vector for __m512i {}
}
#[cfg(target_arch = "aarch64")]
mod vectors {
    use core::arch::aarch64::{uint8x16_t, uint32x4_t, uint64x2_t};
    // SAFETY: vectors of integers.
    unsafe impl super::Vector for uint8x16_t {}
    // SAFETY: as above.
    unsafe impl super::Vector for uint32x4_t {}
    // SAFETY: as above.
    unsafe impl super::Vector for uint64x2_t {}
}

// The registers of the model that Arm's SHA-512 kernel is tested over.
#[cfg(all(test, not(target_arch = "aarch64")))]
mod modelled_vectors {
    // SAFETY: arrays of integers.
    unsafe impl super::Vector for [u8; 16] {}
    // SAFETY: as above.
    unsafe impl super::Vector for [u64; 2] {}
}

/// An integer array element.
///
/// # Safety
/// The type has no padding and is valid for every bit pattern.
pub(crate) unsafe trait Word: Copy {}
// SAFETY: primitive integers.
unsafe impl Word for u8 {}
// SAFETY: as above.
unsafe impl Word for u32 {}
// SAFETY: as above.
unsafe impl Word for u64 {}

/// Reads the vector at `p`, which needs no alignment. Name the vector type at
/// the call: it decides how many bytes are read.
///
/// # Safety
/// `p` must be valid for reads of `size_of::<V>()` bytes.
#[inline(always)]
pub(crate) unsafe fn load<V: Vector>(p: *const u8) -> V {
    // SAFETY: the caller vouches for the bytes, and any bytes are a `V`.
    unsafe { p.cast::<V>().read_unaligned() }
}

/// Writes `v` to `p`, which needs no alignment.
///
/// # Safety
/// `p` must be valid for writes of `size_of::<V>()` bytes.
#[inline(always)]
pub(crate) unsafe fn store<V: Vector>(p: *mut u8, v: V) {
    // SAFETY: the caller vouches for the bytes.
    unsafe { p.cast::<V>().write_unaligned(v) }
}

/// The vector whose bytes are `words`, in memory order.
#[inline(always)]
pub(crate) fn from_array<V: Vector, T: Word, const N: usize>(words: &[T; N]) -> V {
    const { assert!(size_of::<V>() == size_of::<[T; N]>()) };
    // SAFETY: `words` is exactly as many readable bytes.
    unsafe { load(words.as_ptr().cast()) }
}

/// The bytes of `v` as `words`, in memory order.
#[inline(always)]
pub(crate) fn to_array<V: Vector, T: Word, const N: usize>(words: &mut [T; N], v: V) {
    const { assert!(size_of::<V>() == size_of::<[T; N]>()) };
    // SAFETY: `words` is exactly as many writable bytes.
    unsafe { store(words.as_mut_ptr().cast(), v) }
}

/// `N` vectors that kernels write whole and read back by the word, such as a
/// hash's message schedule. The bounds are checked; in a kernel whose rounds
/// are unrolled the checks fold away.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
pub(crate) struct WordBuffer<V, const N: usize>([V; N]);

#[cfg(target_arch = "x86_64")]
impl<V: Vector, const N: usize> WordBuffer<V, N> {
    #[inline(always)]
    pub(crate) fn zeroed() -> Self {
        // SAFETY: all-zero bytes are a value of every `Vector`.
        unsafe { core::mem::zeroed() }
    }

    /// Writes vector `i`.
    #[inline(always)]
    pub(crate) fn put(&mut self, i: usize, v: V) {
        self.0[i] = v;
    }

    /// Reads word `i` of the whole buffer.
    #[inline(always)]
    pub(crate) fn word<T: Word>(&self, i: usize) -> T {
        assert!(i < size_of::<[V; N]>() / size_of::<T>());
        // SAFETY: `i` is in bounds, a vector is aligned for its words, and
        // any bytes are a `Word`.
        unsafe { self.0.as_ptr().cast::<T>().add(i).read() }
    }

    /// Wipes the buffer.
    #[inline(always)]
    pub(crate) fn wipe(&mut self) {
        wipe(&mut self.0);
    }
}

/// Wipe key schedules, power tables and persistent accumulators, plus
/// reusable block buffers that can retain keystream. Round temporaries and
/// register-local groups are outside this contract. Neither registers nor
/// compiler-generated copies can be reliably scrubbed.
///
/// Best-effort wipe of vectors: volatile stores and a compiler fence, the
/// contract of [`crate::zeroize::Zeroize`], which cannot take a vendor vector
/// type. It reaches the memory the vectors live in and not the slots the
/// register allocator spills to. It executes no optional instruction, so a
/// `Drop` can call it.
#[inline(always)]
pub(crate) fn wipe<V: Vector>(vectors: &mut [V]) {
    #[cfg(test)]
    WIPED.set(WIPED.get().wrapping_add(vectors.len()));
    for v in vectors {
        // SAFETY: `v` is a live exclusive reference, and all-zero bytes are
        // a value of every `Vector`.
        unsafe { core::ptr::write_volatile(v, core::mem::zeroed()) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
std::thread_local! {
    static WIPED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts the vectors that `f` wipes on this thread. A kernel's result does
/// not show whether it left its copies of the key behind.
#[cfg(test)]
pub(crate) fn count_wiped(f: impl FnOnce()) -> usize {
    let before = WIPED.get();
    f();
    WIPED.get().wrapping_sub(before)
}

/// The one report of which accelerated kernels a differential test ran
/// against its reference on this host, so a test log shows the coverage the
/// CPU (and any `STRAUMR_TEST_CPU` mask) allowed: `what: RUNNING kernel` or
/// `SKIPPED: what: kernel (not supported here)`. Returns `ran`.
#[cfg(test)]
pub(crate) fn report_kernel(what: &str, kernel: &dyn core::fmt::Display, ran: bool) -> bool {
    if ran {
        std::eprintln!("{what}: RUNNING {kernel}");
    } else {
        straumr_test_support::skipped(format_args!("{what}: {kernel} (not supported here)"));
    }
    ran
}

/// Fails if a Mac refuses a token for `needed`, unless `STRAUMR_TEST_CPU` takes
/// one of its features away. Every Mac with an Arm CPU has all the features in
/// the table, and the macOS run is the one that has to show the kernels at
/// work, so a test skipped there must not pass.
#[cfg(all(test, target_arch = "aarch64"))]
pub(crate) fn assert_granted_on_a_mac(needed: Features, granted: bool) {
    assert!(
        granted
            || !cfg!(target_os = "macos")
            || !process::settings().cap().features.contains(needed),
        "a Mac without {needed:?}"
    );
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
        let native = process::settings().native;
        let beyond = compiled_beyond_sandy_bridge();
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
            levels::named("sandybridge").features.names(),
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
                    levels::with_only(without, token.granted),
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

    /// The implied features against the compiler that builds this crate. A
    /// toolchain that starts turning on one more feature inside a kernel
    /// would otherwise go unnoticed until a CPU without it ran the kernel.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn implied_features_match_the_compiler() {
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let enabled = |extra: &str| -> Vec<std::string::String> {
            let out = std::process::Command::new(&rustc)
                .args(["--print", "cfg", "--target"])
                .arg(if cfg!(target_arch = "x86_64") {
                    "x86_64-unknown-linux-gnu"
                } else {
                    "aarch64-unknown-linux-musl"
                })
                .arg(std::format!("-Ctarget-feature={extra}"))
                .output()
                .expect("rustc is required to compare implied CPU features");
            assert!(out.status.success(), "rustc --print cfg failed: {out:?}");
            let text = std::string::String::from_utf8(out.stdout).unwrap();
            text.lines()
                .filter_map(|l| l.strip_prefix("target_feature=\"")?.strip_suffix('"'))
                .map(std::string::ToString::to_string)
                .collect()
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
            assert_eq!(table, compiler, "what {name} implies");
        }
    }
}
