//! What the programs run in that a system keeps its settings behind.
use crate::{Error, InvalidInput, Result};
use std::{ffi::OsString, sync::Arc};

type Variables = Vec<(OsString, OsString)>;

/// None is that of this process, as it is when a program starts. Never made from the
/// variables for discovery: those are filtered, and can be anybody's idea of a
/// desktop.
#[derive(Clone, Default)]
pub(crate) struct HelperEnvironment(Option<Arc<Variables>>);

impl HelperEnvironment {
    pub(crate) fn is_pinned(&self) -> bool {
        self.0.is_some()
    }

    /// These and no others. They are judged only where such programs run, since a
    /// Windows process can have variables that begin with `=`.
    pub(crate) fn pinned(vars: Variables) -> Result<Self> {
        let vars = if cfg!(all(unix, not(target_os = "macos"))) {
            checked(vars)?
        } else {
            vars
        };
        Ok(Self(Some(Arc::new(vars))))
    }

    #[cfg(any(
        all(unix, any(test, not(target_os = "macos"))),
        all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
    ))]
    pub(super) fn apply(&self, command: &mut std::process::Command) {
        if let Some(vars) = &self.0 {
            command
                .env_clear()
                .envs(vars.iter().map(|(name, value)| (name, value)));
        }
    }
}

/// The first of several with one name counts, as in the variables for discovery.
///
/// `PATH` keeps its absolute directories only, so that the working directory never
/// supplies a program. It has to have one. The system would look in places of its own
/// choice without it, and a program that is not found counts as a desktop that is not
/// in use: leaving `PATH` out would quietly mean that no proxy is configured.
fn checked(vars: Variables) -> Result<Variables> {
    let mut seen = std::collections::BTreeSet::new();
    let mut kept = Variables::new();
    let mut searches = false;
    for (name, value) in vars {
        let bytes = name.as_encoded_bytes();
        if bytes.is_empty()
            || bytes.iter().any(|b| matches!(b, 0 | b'='))
            || value.as_encoded_bytes().contains(&0)
        {
            return Err(Error::Invalid(InvalidInput::HelperVariable));
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        let value = if name == "PATH" {
            let mut dirs = std::env::split_paths(&value)
                .filter(|dir| dir.is_absolute())
                .peekable();
            searches = dirs.peek().is_some();
            std::env::join_paths(dirs).map_err(|_| Error::Invalid(InvalidInput::HelperPath))?
        } else {
            value
        };
        kept.push((name, value));
    }
    if searches {
        Ok(kept)
    } else {
        Err(Error::Invalid(InvalidInput::HelperPath))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_environment_says_where_programs_are() {
        let check = |vars: &[(&str, &str)]| {
            checked(
                vars.iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
            )
        };
        let good = check(&[
            ("PATH", ":bin:/a/bin:.:/b/bin:"),
            ("X", ""),
            ("X", "later"),
            ("PATH", "/evil"),
        ])
        .unwrap();
        assert_eq!(
            good,
            [
                ("PATH".into(), "/a/bin:/b/bin".into()),
                ("X".into(), "".into())
            ]
        );
        for (vars, expected) in [
            (&[][..], InvalidInput::HelperPath),
            (&[("X", "y")], InvalidInput::HelperPath),
            (&[("PATH", "")], InvalidInput::HelperPath),
            (&[("PATH", ".:bin")], InvalidInput::HelperPath),
            // The first one counts, also if a later one would do.
            (
                &[("PATH", "bin"), ("PATH", "/bin")],
                InvalidInput::HelperPath,
            ),
            (&[("PATH", "/bin"), ("", "y")], InvalidInput::HelperVariable),
            (
                &[("PATH", "/bin"), ("A=B", "y")],
                InvalidInput::HelperVariable,
            ),
            (
                &[("PATH", "/bin"), ("A", "y\0")],
                InvalidInput::HelperVariable,
            ),
        ] {
            assert!(
                matches!(check(vars), Err(Error::Invalid(what)) if what == expected),
                "{vars:?}"
            );
        }
    }
}
