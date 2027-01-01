//! What the environment says about the CPU of this process. It is read here and in
//! `machine`, once and all of it, when something first asks what the CPU has. So
//! everything in a process goes by the same settings, and a wrong one fails whatever
//! asked, also a test that has no use for that setting.
//!
//! Nothing below asks [`host`](super::host), which waits for the answer.
//!
//! `docs/test-environment.md` in the repository is the guide to the variables.
use super::Features;
use super::levels::{Level, find};
use std::ffi::{OsStr, OsString};
use std::format;
use std::string::String;
use std::sync::OnceLock;

/// What this machine is said to be. Benchmarks say nothing of it.
#[cfg(any(test, straumr_probe))]
pub(super) mod machine;
#[cfg(not(any(test, straumr_probe)))]
// path: Select the whole machine module here so benchmarks never read test expectations.
#[path = "process/any_machine.rs"]
mod machine;

const MASK: &str = "STRAUMR_TEST_CPU";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    /// The level that was asked for. Nobody asking is not the same as somebody asking for
    /// `host`: a child under Valgrind has a default of its own.
    mask: Option<Level>,
    pub(super) machine: machine::Machine,
}

/// Looks up a variable.
type Variables<'a> = dyn Fn(&str) -> Option<OsString> + 'a;

impl Settings {
    /// Parses all of the variables, which `var` looks up.
    fn read(var: &Variables<'_>) -> Result<Self, String> {
        Ok(Self {
            mask: level(var, MASK)?,
            machine: machine::Machine::read(var)?,
        })
    }

    /// The level that this process is held to.
    pub(super) fn cap(&self) -> Level {
        self.mask.unwrap_or(Level::HOST)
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

/// The level that the variable `name` gives, if it is set.
fn level(var: &Variables<'_>, name: &str) -> Result<Option<Level>, String> {
    var(name)
        .map(|value| find(text(name, &value)?).map_err(|e| format!("{name}: {e}")))
        .transpose()
}

/// The settings of this process, or what is wrong with them.
pub(crate) fn resolved() -> Result<&'static Settings, &'static str> {
    static SETTINGS: OnceLock<Result<Settings, String>> = OnceLock::new();
    SETTINGS
        .get_or_init(|| {
            let settings = Settings::read(&|name| std::env::var_os(name))?;
            settings.machine.check(settings.mask)?;
            Ok(settings)
        })
        .as_ref()
        .map_err(String::as_str)
}

/// The explicit CPU mask for a probe worker, including an explicit `host`.
/// An unset mask lets the supervisor schedule a worker for each test CPU.
///
/// # Errors
/// Returns the same error the dispatcher would raise on first use.
#[cfg(straumr_probe)]
pub fn cpu_mask() -> Result<Option<&'static str>, &'static str> {
    resolved().map(|settings| settings.mask.map(|level| level.name))
}

/// The settings of this process.
///
/// # Panics
/// If one is wrong, on every call.
pub(super) fn settings() -> &'static Settings {
    resolved().unwrap_or_else(|e| panic!("{e}"))
}

/// What this process may use of the features that were `found`.
///
/// # Panics
/// As [`settings`].
pub(super) fn limit(found: Features) -> Features {
    settings().cap().limit(found)
}

/// Holds a `child` with these tests, in a tool that can run `most` and no more, to the
/// level of this process or else to `most`. What this machine is said to be was checked
/// here. The child has the CPU that the tool shows it.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn hold_child(child: &mut std::process::Command, most: Level) {
    let level = settings()
        .child_level(most)
        .unwrap_or_else(|e| panic!("{e}"));
    child.env(MASK, level.name).env_remove(machine::EXPECTED);
}

#[cfg(test)]
mod tests {
    use super::super::levels::LEVELS;
    use super::*;

    fn read(set: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(&|name| {
            let (_, value) = set.iter().find(|(n, _)| *n == name)?;
            Some(value.into())
        })
    }

    #[test]
    fn a_level_is_absent_or_one_of_the_table() {
        let name = "A_LEVEL";
        let of = |value: Option<&str>| level(&|_| value.map(OsString::from), name);
        assert_eq!(of(None), Ok(None));
        for level in LEVELS {
            assert_eq!(of(Some(level.name)), Ok(Some(*level)));
            assert_eq!(read(&[(MASK, level.name)]).unwrap().mask, Some(*level));
        }
        for wrong in ["", " ", "none", "Haswell", "haswell ", "0", "1"] {
            let e = of(Some(wrong)).unwrap_err();
            assert!(e.contains(name) && e.contains(&format!("{wrong:?}")), "{e}");
            assert!(read(&[(MASK, wrong)]).unwrap_err().contains(MASK));
        }
        // Both take nothing away, and stay apart.
        assert_eq!(read(&[]).unwrap().cap(), Level::HOST);
        assert_eq!(read(&[(MASK, "host")]).unwrap().cap(), Level::HOST);
        assert_ne!(read(&[]), read(&[(MASK, "host")]));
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
