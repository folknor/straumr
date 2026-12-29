//! OS arguments and exit status shared by both executables.
use crate::common::{Failure, Outcome};
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

/// The arguments after the subcommand: `--NAME VALUE` pairs, each name once.
/// Every name a subcommand reads must be taken, and [`Args::finish`] refuses
/// any left over, so a misspelt flag never runs a default workload.
pub struct Args {
    values: BTreeMap<String, OsString>,
    usage: Option<Usage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Missing,
    Text,
    Number,
    Range,
    Choice,
    Unknown,
}

impl Args {
    fn invalid(&mut self, class: Usage, message: String) -> Failure {
        self.usage = Some(class);
        message
    }

    pub fn reject(&mut self, message: impl Into<String>) -> Failure {
        self.invalid(Usage::Range, message.into())
    }

    pub fn failure_code(&self) -> std::process::ExitCode {
        if self.usage.is_some() {
            2.into()
        } else {
            std::process::ExitCode::FAILURE
        }
    }

    /// Parses `--NAME VALUE` pairs.
    pub fn parse(words: &[OsString]) -> Result<Self, Failure> {
        let mut values = BTreeMap::new();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let name = word
                .to_str()
                .and_then(|s| s.strip_prefix("--"))
                .filter(|name| !name.is_empty())
                .ok_or_else(|| format!("expected --NAME, got {word:?}"))?;
            let value = words
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            if values.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        }
        Ok(Self {
            values,
            usage: None,
        })
    }

    /// A required string.
    pub fn string(&mut self, name: &str) -> Result<String, Failure> {
        self.optional(name)?
            .ok_or_else(|| self.invalid(Usage::Missing, format!("--{name} is required")))
    }

    /// Copy a peer argument before the local parser consumes it.
    pub fn forwarded(&self, name: &str) -> Option<OsString> {
        self.values.get(name).cloned()
    }

    pub fn raw(&mut self, name: &str) -> Option<OsString> {
        self.values.remove(name)
    }

    /// Text parameters require Unicode. Paths and forwarded arguments do not.
    pub fn optional(&mut self, name: &str) -> Result<Option<String>, Failure> {
        self.raw(name)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| self.invalid(Usage::Text, format!("--{name} must be Unicode")))
            })
            .transpose()
    }

    pub fn path(&mut self, name: &str) -> Result<PathBuf, Failure> {
        self.raw(name)
            .map(PathBuf::from)
            .ok_or_else(|| self.invalid(Usage::Missing, format!("--{name} is required")))
    }

    /// The runner supplies an absolute iteration directory. Filesystem
    /// failures on that directory remain execution failures.
    pub fn scratch(&mut self) -> Result<PathBuf, Failure> {
        let path = self.path("scratch")?;
        if path.is_absolute() {
            Ok(path)
        } else {
            Err(self.reject("--scratch must be absolute"))
        }
    }

    /// A required unsigned integer.
    pub fn u64(&mut self, name: &str) -> Result<u64, Failure> {
        let text = self.string(name)?;
        text.parse()
            .map_err(|e| self.invalid(Usage::Number, format!("--{name} {text:?}: {e}")))
    }

    /// An absent option is distinct from an invalid number.
    pub fn optional_u64(&mut self, name: &str) -> Result<Option<u64>, Failure> {
        if self.values.contains_key(name) {
            self.u64(name).map(Some)
        } else {
            Ok(None)
        }
    }

    /// An unsigned number in the inclusive range.
    pub fn bounded(&mut self, name: &str, min: u64, max: u64) -> Result<u64, Failure> {
        let value = self.u64(name)?;
        if (min..=max).contains(&value) {
            Ok(value)
        } else {
            Err(self.invalid(Usage::Range, format!("--{name} {value}: {min} to {max}")))
        }
    }

    pub fn optional_choice(
        &mut self,
        name: &str,
        choices: &[&str],
    ) -> Result<Option<String>, Failure> {
        if self.values.contains_key(name) {
            self.choice(name, choices).map(Some)
        } else {
            Ok(None)
        }
    }

    /// One of `choices`.
    pub fn choice(&mut self, name: &str, choices: &[&str]) -> Result<String, Failure> {
        let value = self.string(name)?;
        if choices.contains(&value.as_str()) {
            Ok(value)
        } else {
            Err(self.invalid(
                Usage::Choice,
                format!("--{name} {value:?}: expected one of {choices:?}"),
            ))
        }
    }

    /// Refuses any argument no reader took.
    pub fn finish(&mut self) -> Outcome {
        match self.values.keys().next().cloned() {
            None => Ok(()),
            Some(name) => Err(self.invalid(Usage::Unknown, format!("unknown argument --{name}"))),
        }
    }
}

#[test]
fn peer_scratch_rejects_relative_paths_before_io() {
    let mut args = Args::parse(&["--scratch".into(), "relative".into()]).unwrap();
    assert!(args.scratch().is_err());
    assert_eq!(args.usage, Some(Usage::Range));
}

#[test]
fn peer_optional_number_only_defaults_when_absent() {
    let mut args = Args::parse(&["--count".into(), "bad".into()]).unwrap();
    assert_eq!(args.optional_u64("missing").unwrap(), None);
    assert!(args.optional_u64("count").is_err());
    assert_eq!(args.usage, Some(Usage::Number));
}

#[test]
fn peer_observation_bounds_are_usage_errors() {
    for value in [0, 1, 600, 601, u64::MAX] {
        let mut args = Args::parse(&["--seconds".into(), value.to_string().into()]).unwrap();
        let result = args.bounded("seconds", 1, 600);
        if matches!(value, 1 | 600) {
            assert_eq!(result.unwrap(), value);
        } else {
            assert!(result.is_err());
            assert_eq!(args.failure_code(), 2.into());
        }
    }
}

#[test]
fn peer_usage_is_distinct_from_runtime_failure() {
    let words = [OsString::from("--x"), OsString::from("bad")];
    let mut args = Args::parse(&words).unwrap();
    assert_eq!(args.failure_code(), std::process::ExitCode::FAILURE);
    assert!(args.finish().is_err());
    assert_eq!(args.failure_code(), 2.into());
    for reason in [Usage::Missing, Usage::Choice, Usage::Number] {
        let mut args = Args::parse(&words).unwrap();
        match reason {
            Usage::Missing => assert!(args.path("missing").is_err()),
            Usage::Choice => assert!(args.choice("x", &["yes"]).is_err()),
            _ => assert!(args.u64("x").is_err()),
        }
        assert_eq!(args.usage, Some(reason));
        assert_eq!(args.failure_code(), 2.into());
    }
    assert!(Args::parse(&words[..1]).is_err());
    assert!(Args::parse(&[words.clone(), words].concat()).is_err());
}

#[cfg(unix)]
#[test]
fn peer_non_unicode_values_are_paths_only() {
    use std::os::unix::ffi::OsStringExt as _;
    let raw = OsString::from_vec(vec![0xff]);
    let words = [OsString::from("--path"), raw.clone()];
    let mut args = Args::parse(&words).unwrap();
    assert_eq!(args.path("path").unwrap().into_os_string(), raw);
    let mut args = Args::parse(&words).unwrap();
    assert!(args.string("path").is_err());
    assert_eq!(args.failure_code(), 2.into());
}
