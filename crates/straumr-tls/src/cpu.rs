//! OS-aware runtime probes. Only the test binary and a benchmark build
//! (`straumr_bench`) can mask features, through `STRAUMR_TEST_CPU`.

#[cfg(any(test, straumr_bench))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestProfile {
    Host,
    Portable,
    Westmere,
    SandyBridge,
    Haswell,
}

#[cfg(any(test, straumr_bench))]
pub(crate) fn test_profile() -> TestProfile {
    static PROFILE: std::sync::OnceLock<TestProfile> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| match std::env::var("STRAUMR_TEST_CPU").as_deref() {
        Err(std::env::VarError::NotPresent) => TestProfile::Host,
        Ok("portable") => TestProfile::Portable,
        Ok("westmere") => TestProfile::Westmere,
        Ok("sandybridge") => TestProfile::SandyBridge,
        Ok("haswell") => TestProfile::Haswell,
        _ => panic!("STRAUMR_TEST_CPU must be portable, westmere, sandybridge or haswell"),
    })
}

/// The one report of which accelerated kernels a differential test ran
/// against its reference on this host, so a test log shows the coverage the
/// CPU (and any `STRAUMR_TEST_CPU` mask) allowed: `what: RUNNING kernel` or
/// `what: SKIPPED kernel (not supported here)`. Returns `ran`.
#[cfg(test)]
pub(crate) fn report_kernel(what: &str, kernel: &dyn core::fmt::Display, ran: bool) -> bool {
    if ran {
        std::eprintln!("{what}: RUNNING {kernel}");
    } else {
        std::eprintln!("{what}: SKIPPED {kernel} (not supported here)");
    }
    ran
}

#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn expect_xmm() -> bool {
    std::env::var_os("STRAUMR_EXPECT_XMM").is_some()
}

/// Whether the test run declares that it was compiled for its own CPU
/// (`-Ctarget-cpu=native` or similar), which lets the compiler use features
/// beyond the Sandy Bridge baseline everywhere, portable fallbacks included.
#[cfg(all(test, target_arch = "x86_64"))]
fn native_build_declared() -> bool {
    std::env::var_os("STRAUMR_NATIVE_BUILD").is_some()
}

/// Distributable builds target the baseline CPU (`CPU.md`): the runtime
/// dispatch picks AVX2 and newer paths itself, but a build compiled with
/// them enabled runs them unconditionally and faults on a Sandy Bridge.
/// Fails such a build unless the run declares itself native.
#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn build_stays_within_sandy_bridge() {
    let beyond: &[(&str, bool)] = &[
        ("avx2", cfg!(target_feature = "avx2")),
        ("bmi1", cfg!(target_feature = "bmi1")),
        ("bmi2", cfg!(target_feature = "bmi2")),
        ("adx", cfg!(target_feature = "adx")),
        ("movbe", cfg!(target_feature = "movbe")),
        ("sha", cfg!(target_feature = "sha")),
        ("fma", cfg!(target_feature = "fma")),
        ("avx512f", cfg!(target_feature = "avx512f")),
    ];
    let enabled: std::vec::Vec<&str> = beyond
        .iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        enabled.is_empty() || native_build_declared(),
        "compiled with {enabled:?}, beyond the Sandy Bridge baseline; build for the baseline \
         CPU, or set STRAUMR_NATIVE_BUILD for a build that never leaves this machine"
    );
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::is_x86_feature_detected as has;
    use std::sync::OnceLock;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Features {
        sse2: bool,
        sse3: bool,
        ssse3: bool,
        sse41: bool,
        sse42: bool,
        aes: bool,
        pclmulqdq: bool,
        sha: bool,
        avx: bool,
        avx2: bool,
        fma: bool,
        f16c: bool,
        avx512f: bool,
        avx512bw: bool,
        avx512vl: bool,
        avx512ifma: bool,
        bmi1: bool,
        bmi2: bool,
        vaes: bool,
        vpclmulqdq: bool,
    }

    impl Features {
        fn detect() -> Self {
            Self {
                sse2: has!("sse2"),
                sse3: has!("sse3"),
                ssse3: has!("ssse3"),
                sse41: has!("sse4.1"),
                sse42: has!("sse4.2"),
                aes: has!("aes"),
                pclmulqdq: has!("pclmulqdq"),
                sha: has!("sha"),
                avx: has!("avx"),
                avx2: has!("avx2"),
                fma: has!("fma"),
                f16c: has!("f16c"),
                avx512f: has!("avx512f"),
                avx512bw: has!("avx512bw"),
                avx512vl: has!("avx512vl"),
                avx512ifma: has!("avx512ifma"),
                bmi1: has!("bmi1"),
                bmi2: has!("bmi2"),
                vaes: has!("vaes"),
                vpclmulqdq: has!("vpclmulqdq"),
            }
        }

        // Require even the instructions rustc is implicitly allowed to use
        // (Rust Reference, attributes/codegen, target_feature). A hypervisor
        // can mask an intermediate feature independently of its successors.
        fn checked(mut self) -> Self {
            self.sse3 &= self.sse2;
            self.ssse3 &= self.sse3;
            self.sse41 &= self.ssse3;
            self.sse42 &= self.sse41;
            self.aes &= self.sse2;
            self.pclmulqdq &= self.sse2;
            self.sha &= self.sse41;
            self.avx &= self.sse42;
            self.avx2 &= self.avx;
            self.fma &= self.avx;
            self.f16c &= self.avx;
            self.avx512f &= self.avx2 && self.fma && self.f16c;
            self.avx512bw &= self.avx512f;
            self.avx512vl &= self.avx512f;
            self.avx512ifma &= self.avx512f;
            self.vaes &= self.avx2 && self.aes;
            self.vpclmulqdq &= self.avx2 && self.pclmulqdq;
            self
        }
    }

    fn features() -> &'static Features {
        static CPU: OnceLock<Features> = OnceLock::new();
        CPU.get_or_init(|| {
            let raw = Features::detect();
            #[cfg(any(test, straumr_bench))]
            let raw = {
                let mut f = raw;
                match super::test_profile() {
                    super::TestProfile::Portable => {
                        f.sse2 = false;
                        f.bmi1 = false;
                        f.bmi2 = false;
                    }
                    super::TestProfile::Westmere => {
                        // SSE4.2, AES-NI and PCLMULQDQ, but no AVX.
                        f.avx = false;
                        f.sha = false;
                        f.bmi1 = false;
                        f.bmi2 = false;
                    }
                    super::TestProfile::Haswell => {
                        // AVX2, FMA and BMI1/2, but no SHA-NI, AVX-512, VAES
                        // or VPCLMULQDQ (`checked` clears what needs F).
                        f.sha = false;
                        f.avx512f = false;
                        f.vaes = false;
                        f.vpclmulqdq = false;
                    }
                    super::TestProfile::SandyBridge => {
                        // Sandy Bridge has AVX but neither FMA nor F16C
                        // (both arrived with Ivy Bridge and Haswell).
                        f.avx2 = false;
                        f.fma = false;
                        f.f16c = false;
                        f.sha = false;
                        f.bmi1 = false;
                        f.bmi2 = false;
                    }
                    super::TestProfile::Host => {}
                }
                f
            };
            raw.checked()
        })
    }

    macro_rules! probes {
        ($($name:ident),*) => {$(
            #[inline]
            pub(crate) fn $name() -> bool { features().$name }
        )*};
    }
    probes!(
        sse2, ssse3, aes, pclmulqdq, sha, avx, avx2, avx512f, avx512bw, avx512vl, avx512ifma, bmi1,
        bmi2, vaes, vpclmulqdq
    );

    #[test]
    fn probes_match_supported_features() {
        let raw = Features::detect();
        let f = *features();
        if super::test_profile() == super::TestProfile::Host {
            assert_eq!(f, raw.checked());
        }
        assert!(!aes() || has!("aes"));
        assert!(!pclmulqdq() || has!("pclmulqdq"));
        assert!(!sha() || has!("sha") && has!("sse4.1"));
        assert!(!avx() || has!("avx") && ssse3());
        assert!(!avx2() || has!("avx2") && avx());
        assert!(!avx512f() || has!("avx512f") && avx2() && has!("fma") && has!("f16c"));
        assert!(!avx512ifma() || avx512f() && has!("avx512ifma"));
        assert!(!avx512vl() || avx512f() && has!("avx512vl"));
        assert!(!avx512bw() || avx512f() && has!("avx512bw"));
        assert!(!vaes() || avx2() && aes() && has!("vaes"));
        assert!(!vpclmulqdq() || avx2() && pclmulqdq() && has!("vpclmulqdq"));
        assert!(!bmi1() || has!("bmi1"));
        assert!(!bmi2() || has!("bmi2"));
        assert!(!sse2() || has!("sse2"));
        assert!(!ssse3() || has!("ssse3"));
    }
    #[test]
    fn incomplete_features_disable_dependents() {
        let all = Features {
            sse2: true,
            sse3: true,
            ssse3: true,
            sse41: true,
            sse42: true,
            aes: true,
            pclmulqdq: true,
            sha: true,
            avx: true,
            avx2: true,
            fma: true,
            f16c: true,
            avx512f: true,
            avx512bw: true,
            avx512vl: true,
            avx512ifma: true,
            bmi1: true,
            bmi2: true,
            vaes: true,
            vpclmulqdq: true,
        };
        assert!(all.checked().avx512ifma);
        for f in [
            Features { sse3: false, ..all },
            Features {
                sse42: false,
                ..all
            },
            Features { avx: false, ..all },
            Features { avx2: false, ..all },
            Features { f16c: false, ..all },
            Features { fma: false, ..all },
            Features {
                avx512f: false,
                ..all
            },
        ] {
            let f = f.checked();
            assert!(!f.avx512f && !f.avx512bw && !f.avx512vl && !f.avx512ifma);
        }
        let no_avx = Features { avx: false, ..all }.checked();
        assert!(!no_avx.fma && !no_avx.f16c);
        assert!(!Features { sse3: false, ..all }.checked().sha);
        assert!(!Features { aes: false, ..all }.checked().vaes);
        assert!(
            !Features {
                pclmulqdq: false,
                ..all
            }
            .checked()
            .vpclmulqdq
        );
    }
}
#[cfg(target_arch = "x86_64")]
pub(crate) use x86::*;

#[cfg(target_arch = "aarch64")]
macro_rules! arm_has {
    ($f:tt) => {
        std::arch::is_aarch64_feature_detected!($f)
    };
}

/// Advanced SIMD (NEON).
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn neon() -> bool {
    #[cfg(any(test, straumr_bench))]
    if test_profile() != TestProfile::Host {
        return false;
    }
    arm_has!("neon")
}
/// FEAT_AES (with FEAT_PMULL, which Rust bundles under `aes`).
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn aes() -> bool {
    neon() && arm_has!("aes")
}
/// FEAT_SHA1 + FEAT_SHA256 (Rust's `sha2`).
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn sha2() -> bool {
    neon() && arm_has!("sha2")
}
/// FEAT_SHA512 + FEAT_SHA3 (Rust's `sha3`).
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn sha3() -> bool {
    sha2() && arm_has!("sha3")
}
