//! What the environment says about the CPU of this process. Only this file reads
//! it, once and all of it, when something first asks what the CPU has. So everything in a
//! process goes by the same settings, and a wrong one fails whatever asked, also a test
//! that has no use for that setting.
//!
//! `docs/test-environment.md` in the repository is the guide to the variables.
#[cfg(any(test, straumr_probe))]
use super::Features;
use super::levels::{HOST, Level, find};
use std::ffi::{OsStr, OsString};
use std::format;
use std::string::String;
use std::sync::OnceLock;

const MASK: &str = "STRAUMR_TEST_CPU";
#[cfg(any(test, straumr_probe))]
const EXPECTED: &str = "STRAUMR_EXPECT_CPU";
#[cfg(all(test, target_arch = "x86_64"))]
const NATIVE: &str = "STRAUMR_NATIVE_BUILD";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    /// The level that was asked for. Nobody asking is not the same as somebody asking for
    /// `host`: a child under Valgrind has a default of its own.
    mask: Option<Level>,
    /// What this machine is said to be.
    #[cfg(any(test, straumr_probe))]
    expected: Option<Level>,
    /// The build may use whatever its own CPU has.
    #[cfg(all(test, target_arch = "x86_64"))]
    pub(super) native: bool,
}

impl Settings {
    /// Parses all of the variables, which `var` looks up.
    fn read(var: impl Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        let level = |name: &str| {
            var(name)
                .map(|value| find(text(name, &value)?).map_err(|e| format!("{name}: {e}")))
                .transpose()
        };
        Ok(Self {
            mask: level(MASK)?,
            #[cfg(any(test, straumr_probe))]
            expected: level(EXPECTED)?,
            #[cfg(all(test, target_arch = "x86_64"))]
            native: switch(NATIVE, var(NATIVE).as_deref())?,
        })
    }

    /// The level that this process is held to.
    pub(super) fn cap(&self) -> Level {
        self.mask.unwrap_or(HOST)
    }

    /// Whether this is the machine that the run was said to be on: the detector `found`
    /// just what the expected level lists, nothing was taken away, and it had to look,
    /// since the build has no feature of its own (`compiled`) beyond what every CPU of the
    /// architecture has. A CPU or a guest that shows the same features passes too.
    #[cfg(any(test, straumr_probe))]
    fn check_machine(&self, found: Features, compiled: &[&str]) -> Result<(), String> {
        let Some(Level { name, features }) = self.expected else {
            return Ok(());
        };
        if let Some(mask) = self.mask {
            return Err(format!(
                "{EXPECTED}={name} is about the CPU itself, so {MASK} has to be unset, not {}",
                mask.name
            ));
        }
        // On targets without kernels for them the x86 names stand for nothing at all.
        let Some(features) = features.filter(|f| *f != Features(0)) else {
            return Err(format!("{EXPECTED}={name} says nothing about this CPU"));
        };
        if !compiled.is_empty() {
            return Err(format!(
                "{EXPECTED}={name} needs a build for the baseline CPU, and this one was compiled \
                 with {compiled:?}"
            ));
        }
        if found != features {
            return Err(format!(
                "{EXPECTED}={name}, but this CPU lacks {:?} and has {:?} besides",
                features.without(found).names(),
                found.without(features).names()
            ));
        }
        Ok(())
    }

    /// The level for a child process in a tool that can run `most` and no more: the one of
    /// this process, or `most`. One that asks for more is refused. Lowered, it would pass
    /// for a check of kernels that never ran.
    #[cfg(all(test, target_arch = "x86_64"))]
    fn child_level(&self, most: Level) -> Result<Level, String> {
        match self.mask {
            Some(mask)
                if !match (most.features, mask.features) {
                    (None, _) => true,
                    (_, None) => false,
                    (Some(a), Some(b)) => a.contains(b),
                } =>
            {
                Err(format!(
                    "{MASK}={} asks for more than {}, which is all that this tool can run",
                    mask.name, most.name
                ))
            }
            mask => Ok(mask.unwrap_or(most)),
        }
    }
}

fn text<'a>(name: &str, value: &'a OsStr) -> Result<&'a str, String> {
    value
        .to_str()
        .ok_or_else(|| format!("{name}: {value:?} is not Unicode"))
}

/// A variable that is unset or `1`. Everything else is refused, so that a `0` does not
/// turn on what it was to turn off.
#[cfg(all(test, target_arch = "x86_64"))]
fn switch(name: &str, value: Option<&OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(format!("{name} must be unset or 1, not {value:?}")),
    }
}

/// The settings of this process, or what is wrong with them.
pub(crate) fn resolved() -> Result<&'static Settings, &'static str> {
    static SETTINGS: OnceLock<Result<Settings, String>> = OnceLock::new();
    SETTINGS
        .get_or_init(|| {
            let settings = Settings::read(|name| std::env::var_os(name))?;
            #[cfg(any(test, straumr_probe))]
            settings.check_machine(super::detect(), &super::compiled_beyond(super::BASELINE))?;
            Ok(settings)
        })
        .as_ref()
        .map_err(String::as_str)
}

/// The settings of this process.
///
/// # Panics
/// If one is wrong, on every call.
pub(super) fn settings() -> &'static Settings {
    resolved().unwrap_or_else(|e| panic!("{e}"))
}

/// Holds a `child` with these tests, in a tool that can run `most` and no more, to the
/// level of this process or else to `most`. What this machine is said to be was checked
/// here. The child has the CPU that the tool shows it.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn hold_child(child: &mut std::process::Command, most: Level) {
    let level = settings()
        .child_level(most)
        .unwrap_or_else(|e| panic!("{e}"));
    child.env(MASK, level.name).env_remove(EXPECTED);
}

#[cfg(test)]
mod tests {
    use super::super::levels::LEVELS;
    use super::*;

    fn read(set: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(|name| {
            let (_, value) = set.iter().find(|(n, _)| *n == name)?;
            Some(value.into())
        })
    }

    #[test]
    fn a_level_is_absent_or_one_of_the_table() {
        for name in [MASK, EXPECTED] {
            let of = |s: Settings| if name == MASK { s.mask } else { s.expected };
            assert_eq!(read(&[]).map(of), Ok(None));
            for level in LEVELS {
                assert_eq!(read(&[(name, level.name)]).map(of), Ok(Some(*level)));
            }
            for wrong in ["", " ", "none", "Haswell", "haswell ", "0", "1"] {
                let e = read(&[(name, wrong)]).unwrap_err();
                assert!(e.contains(name) && e.contains(&format!("{wrong:?}")), "{e}");
            }
        }
        // Both take nothing away, and stay apart.
        assert_eq!(read(&[]).unwrap().cap(), HOST);
        assert_eq!(read(&[(MASK, "host")]).unwrap().cap(), HOST);
        assert_ne!(read(&[]), read(&[(MASK, "host")]));
    }

    #[cfg(unix)]
    #[test]
    fn a_value_that_is_not_unicode_is_refused() {
        use std::os::unix::ffi::OsStringExt;

        for name in [
            MASK,
            EXPECTED,
            #[cfg(target_arch = "x86_64")]
            NATIVE,
        ] {
            let e = Settings::read(|n| (n == name).then(|| OsString::from_vec(b"host\xff".into())))
                .unwrap_err();
            assert!(e.contains(name), "{e}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_switch_is_unset_or_one() {
        assert!(!read(&[]).unwrap().native);
        assert!(read(&[(NATIVE, "1")]).unwrap().native);
        for wrong in ["", "0", "01", "1 ", "true", "yes"] {
            let e = read(&[(NATIVE, wrong)]).unwrap_err();
            assert!(e.contains("STRAUMR_NATIVE_BUILD must be unset or 1"), "{e}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn an_expected_cpu_is_the_detected_one() {
        let sandy = Level::SANDYBRIDGE.features.unwrap();
        let check = |set: &[(&str, &str)], found: Features, compiled: &[&str]| {
            read(set).unwrap().check_machine(found, compiled)
        };
        let expected = (EXPECTED, "sandybridge");
        assert_eq!(check(&[expected], sandy, &[]), Ok(()));
        // Nothing expected, nothing checked.
        assert_eq!(check(&[(MASK, "portable")], sandy, &["avx2"]), Ok(()));

        let fails = |set: &[(&str, &str)], found: Features, compiled: &[&str], why: &str| {
            let e = check(set, found, compiled).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        // A wider CPU, whether or not a mask makes it look like the one expected. Haswell
        // has the same AES-GCM kernels.
        for wider in [Level::HASWELL, Level::ALDERLAKE, Level::ICELAKE] {
            let found = wider.features.unwrap();
            fails(&[expected], found, &[], "besides");
            fails(&[expected, (MASK, "sandybridge")], found, &[], MASK);
        }
        fails(
            &[expected],
            Level::WESTMERE.features.unwrap(),
            &[],
            "[\"avx\"]",
        );
        // Also on the right CPU a mask leaves doubt, even one that takes nothing away.
        for level in LEVELS {
            fails(&[expected, (MASK, level.name)], sandy, &[], level.name);
        }
        fails(&[expected], sandy, &["aes"], "[\"aes\"]");
        // Names that would let any CPU pass, or one of another target.
        fails(&[(EXPECTED, "host")], Features(0), &[], "says nothing");
        fails(&[(EXPECTED, "portable")], Features(0), &[], "says nothing");
        // All the features there are is a level like any other.
        let all = Level::ICELAKE.features.unwrap();
        assert_eq!(check(&[(EXPECTED, "icelake")], all, &[]), Ok(()));
    }

    /// What Valgrind may be asked for, by hand for each level: a new one is not
    /// admitted or refused without somebody deciding it.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_tool_is_not_asked_for_more_than_it_runs() {
        let verdicts = [
            (Level::PORTABLE, true),
            (Level::AES_ONLY, true),
            (Level::CLMUL_ONLY, true),
            (Level::WESTMERE, true),
            (Level::SANDYBRIDGE, true),
            (Level::AVX2_NO_AES, true),
            (Level::AVX2_ONLY, true),
            (Level::HASWELL, true),
            (Level::ALDERLAKE, false),
            (Level::AVX512F_ONLY, false),
            (Level::SKYLAKE_X, false),
            (Level::IFMA_WITHOUT_VL, false),
            (Level::ICELAKE, false),
            (Level::HOST, false),
        ];
        assert!(
            LEVELS.iter().copied().eq(verdicts.map(|(n, _)| n)),
            "a level without a verdict"
        );
        let most = Level::HASWELL;
        assert_eq!(read(&[]).unwrap().child_level(most), Ok(most));
        for (level, runs) in verdicts {
            let name = level.name;
            let child = read(&[(MASK, name)]).unwrap().child_level(most);
            if runs {
                assert_eq!(child, Ok(level));
            } else {
                let e = child.unwrap_err();
                assert!(e.contains(name) && e.contains("haswell"), "{e}");
            }
        }
    }
}
