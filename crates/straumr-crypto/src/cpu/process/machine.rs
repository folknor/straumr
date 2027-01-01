//! What the environment says of the machine itself and of the build, and whether that is
//! true. The parent resolves it together with the mask.
use super::{MASK, Variables, level};
use crate::cpu::levels::Level;
use crate::cpu::{Features, detect, observed};
use std::format;
use std::string::String;

pub(super) const EXPECTED: &str = "STRAUMR_EXPECT_CPU";
#[cfg(all(test, target_arch = "x86_64"))]
const NATIVE: &str = "STRAUMR_NATIVE_BUILD";

#[derive(Debug, PartialEq, Eq)]
pub(in crate::cpu) struct Machine {
    /// What this machine is said to be.
    expected: Option<Level>,
    /// The build may use whatever its own CPU has.
    #[cfg(all(test, target_arch = "x86_64"))]
    pub(in crate::cpu) native: bool,
}

impl Machine {
    pub(super) fn read(var: &Variables<'_>) -> Result<Self, String> {
        Ok(Self {
            expected: level(var, EXPECTED)?,
            #[cfg(all(test, target_arch = "x86_64"))]
            native: switch(NATIVE, var(NATIVE).as_deref())?,
        })
    }

    /// Fails unless this is the machine that the run was said to be on.
    pub(super) fn check(&self, mask: Option<Level>) -> Result<(), String> {
        self.is(mask, detect(), &observed::compiled_beyond_baseline())
    }

    /// Whether this is the machine that the run was said to be on: the detector `found`
    /// just what the expected level lists, nothing was taken away, and it had to look,
    /// since the build has no feature of its own (`compiled`) beyond what every CPU of the
    /// architecture has. A CPU or a guest that shows the same features passes too.
    fn is(&self, mask: Option<Level>, found: Features, compiled: &[&str]) -> Result<(), String> {
        let Some(Level { name, features }) = self.expected else {
            return Ok(());
        };
        if let Some(mask) = mask {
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
}

/// A variable that is unset or `1`. Everything else is refused, so that a `0` does not
/// turn on what it was to turn off.
#[cfg(all(test, target_arch = "x86_64"))]
fn switch(name: &str, value: Option<&std::ffi::OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(format!("{name} must be unset or 1, not {value:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::Settings;
    use super::*;
    use crate::cpu::levels::LEVELS;
    use std::ffi::OsString;

    fn read(set: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(&|name| {
            let (_, value) = set.iter().find(|(n, _)| *n == name)?;
            Some(value.into())
        })
    }

    #[test]
    fn an_expected_level_is_absent_or_one_of_the_table() {
        let of = |s: Settings| s.machine.expected;
        assert_eq!(read(&[]).map(of), Ok(None));
        for level in LEVELS {
            assert_eq!(read(&[(EXPECTED, level.name)]).map(of), Ok(Some(*level)));
        }
        assert!(read(&[(EXPECTED, "none")]).unwrap_err().contains(EXPECTED));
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
            let e =
                Settings::read(&|n| (n == name).then(|| OsString::from_vec(b"host\xff".into())))
                    .unwrap_err();
            assert!(e.contains(name), "{e}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_switch_is_unset_or_one() {
        assert!(!read(&[]).unwrap().machine.native);
        assert!(read(&[(NATIVE, "1")]).unwrap().machine.native);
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
            let settings = read(set).unwrap();
            settings.machine.is(settings.mask, found, compiled)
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
}
