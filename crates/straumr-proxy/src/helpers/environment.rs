//! What the programs run in that a system keeps its settings behind.
#[cfg(all(unix, any(test, not(target_os = "macos"))))]
use crate::error::InvalidInput;
use crate::error::LookupResult as Result;
use std::ffi::OsString;
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
use std::sync::Arc;

/// As the application gives them, in types that do not wipe what they hold.
type Plain = Vec<(OsString, OsString)>;

#[derive(Clone, Default)]
pub(crate) enum HelperEnvironment {
    #[default]
    Unused,
    #[cfg(all(unix, not(target_os = "macos")))]
    Session(std::result::Result<Arc<Search>, InvalidInput>),
    #[cfg(all(unix, any(test, not(target_os = "macos"))))]
    Pinned(Arc<Search>),
    /// The user supplied variables but the plan or platform has no helper.
    /// Preserve the choice for validation without retaining the values.
    Ignored,
}
#[cfg(all(test, any(feature = "pac", all(unix, not(target_os = "macos")))))]
impl HelperEnvironment {
    pub(crate) fn process() -> Self {
        Self::session(&crate::environment::EnvironmentSnapshot::process())
    }
}

impl HelperEnvironment {
    /// Whether this system keeps settings behind programs at all.
    pub(crate) const USED: bool = cfg!(all(unix, not(target_os = "macos")));

    #[cfg(not(all(unix, not(target_os = "macos"))))]
    pub(crate) fn session(_: &crate::environment::EnvironmentSnapshot) -> Self {
        Self::Unused
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    pub(crate) fn session(snapshot: &crate::environment::EnvironmentSnapshot) -> Self {
        let names = [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "DBUS_SESSION_BUS_ADDRESS",
            "DBUS_SYSTEM_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "XDG_CONFIG_DIRS",
            "XDG_DATA_HOME",
            "XDG_DATA_DIRS",
            "XDG_CURRENT_DESKTOP",
            "GSETTINGS_BACKEND",
            "GSETTINGS_SCHEMA_DIR",
            "DCONF_PROFILE",
            // Where dconf is no module of the GLib that `gsettings` is linked with, as on NixOS,
            // only these say where it is. Without it `gsettings` succeeds with the defaults,
            // which means no proxy.
            "GIO_EXTRA_MODULES",
            "GIO_MODULE_DIR",
        ];
        let vars = names
            .into_iter()
            .filter_map(|name| Some((name.into(), snapshot.get(name)?.to_owned())))
            .collect();
        Self::Session(checked(vars).map(Arc::new))
    }

    pub(crate) fn is_pinned(&self) -> bool {
        match self {
            Self::Ignored => true,
            Self::Unused => false,
            #[cfg(all(unix, any(test, not(target_os = "macos"))))]
            Self::Pinned(_) => true,
            #[cfg(all(unix, not(target_os = "macos")))]
            Self::Session(_) => false,
        }
    }
    pub(crate) fn unavailable(&self) -> bool {
        match self {
            Self::Unused | Self::Ignored => true,
            #[cfg(all(unix, not(target_os = "macos")))]
            Self::Session(vars) => vars.is_err(),
            #[cfg(all(unix, any(test, not(target_os = "macos"))))]
            Self::Pinned(_) => false,
        }
    }
    pub(crate) fn discard(&mut self) {
        *self = if self.is_pinned() {
            Self::Ignored
        } else {
            Self::Unused
        };
    }

    pub(crate) fn pinned(vars: Plain) -> Result<Self> {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            checked(vars)
                .map(Arc::new)
                .map(Self::Pinned)
                .map_err(crate::error::LookupError::Invalid)
        }
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        {
            drop(crate::environment::hold_variables(vars.into_iter()));
            Ok(Self::Ignored)
        }
    }

    #[cfg(any(
        all(unix, any(test, not(target_os = "macos"))),
        all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
    ))]
    pub(super) fn search(
        &self,
    ) -> std::result::Result<Arc<Search>, crate::error::SettingsProgramFailure> {
        use crate::error::SettingsProgramFailure::Environment;
        match self {
            #[cfg(all(unix, not(target_os = "macos")))]
            Self::Session(Ok(search)) => Ok(Arc::clone(search)),
            #[cfg(unix)]
            Self::Pinned(search) => Ok(Arc::clone(search)),
            #[cfg(all(unix, not(target_os = "macos")))]
            Self::Session(Err(reason)) => Err(Environment(*reason)),
            Self::Unused | Self::Ignored => {
                Err(Environment(crate::error::InvalidInput::HelperPath))
            }
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn fixture(directory: &std::path::Path) -> Self {
        Self::Pinned(Arc::new(
            checked(vec![("PATH".into(), directory.into())]).unwrap(),
        ))
    }
}

/// Only the proxy searches for these programs. Certificate and desktop
/// directory lists have their own rules. Keep the absolute search path
/// and the other child variables together, all wiped on last drop.
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) struct Search {
    #[cfg(unix)]
    path: straumr_base::wipe::Zeroizing<Vec<u8>>,
    #[cfg(unix)]
    vars: crate::environment::Variables,
}

#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
impl Search {
    // Use the very PATH the child sees, without asking the launcher to
    // search or guessing from file metadata.
    #[cfg(unix)]
    pub(super) fn commands(
        &self,
        program: crate::error::SettingsHelper,
    ) -> impl Iterator<Item = std::process::Command> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::OsStr::from_bytes(&self.path);
        std::env::split_paths(path).map(move |dir| {
            let mut command = std::process::Command::new(dir.join(program.command()));
            command.env_clear().env("PATH", path).envs(
                self.vars
                    .iter()
                    .map(|(name, value)| (name, std::ffi::OsStr::from_bytes(value))),
            );
            command
        })
    }

    #[cfg(not(unix))]
    pub(super) fn commands(
        &self,
        _: crate::error::SettingsHelper,
    ) -> impl Iterator<Item = std::process::Command> {
        std::iter::empty()
    }
}

/// The first of several with one name counts, as in the variables for discovery.
///
/// `PATH` keeps its absolute directories only, so that the working directory never
/// supplies a program. It has to have one. The system would look in places of its own
/// choice without it, and a program that is not found counts as a desktop that is not
/// in use: leaving `PATH` out would quietly mean that no proxy is configured.
#[cfg(all(unix, any(test, not(target_os = "macos"))))]
fn checked(vars: Plain) -> std::result::Result<Search, InvalidInput> {
    let mut seen = std::collections::BTreeSet::new();
    let mut kept = Vec::new();
    let mut search = None;
    for (name, value) in crate::environment::hold_variables(vars.into_iter()) {
        if !seen.insert(name.clone()) {
            continue;
        }
        let bytes = name.as_encoded_bytes();
        if bytes.is_empty() || bytes.iter().any(|b| matches!(b, 0 | b'=')) || value.contains(&0) {
            return Err(InvalidInput::HelperVariable);
        }
        if name == "PATH" {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::OsStr::from_bytes(&value);
            let dirs = std::env::split_paths(path).filter(|dir| dir.is_absolute());
            search = Some(straumr_base::wipe::Zeroizing::new(
                std::env::join_paths(dirs)
                    .map_err(|_| InvalidInput::HelperPath)?
                    .into_encoded_bytes(),
            ));
        } else {
            kept.push((name, value));
        }
    }
    let path = search
        .filter(|path| !path.is_empty())
        .ok_or(InvalidInput::HelperPath)?;
    Ok(Search { path, vars: kept })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn session_is_filtered_and_does_not_use_relative_search_paths() {
        let snapshot = |path: &str| {
            let vars = [
                ("PATH", path),
                ("TOKEN", "secret"),
                ("HOME", "/home/session"),
                ("GIO_EXTRA_MODULES", "/modules"),
            ];
            let vars = crate::environment::hold_variables(
                vars.into_iter().map(|(k, v)| (k.into(), v.into())),
            );
            HelperEnvironment::session(&crate::environment::EnvironmentSnapshot::new(vars, false))
        };
        let bad = snapshot(".:relative");
        assert!(bad.unavailable());
        assert!(matches!(
            bad.search(),
            Err(crate::SettingsProgramFailure::Environment(
                InvalidInput::HelperPath
            ))
        ));
        let environment = snapshot(":/absolute:.");
        let search = environment.search().unwrap();
        let mut commands = search.commands(crate::error::SettingsHelper::Gsettings);
        let cmd = commands.next().unwrap();
        assert_eq!(cmd.get_program(), "/absolute/gsettings");
        assert!(commands.next().is_none());
        let vars = cmd.get_envs().collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(vars.len(), 3);
        assert_eq!(
            vars[std::ffi::OsStr::new("PATH")],
            Some(std::ffi::OsStr::new("/absolute"))
        );
    }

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
            ("X", "later\0"),
            ("PATH", "/evil"),
        ])
        .unwrap();
        assert_eq!(good.path.as_slice(), b"/a/bin:/b/bin");
        assert_eq!(
            good.vars
                .iter()
                .map(|(k, v)| (k.to_str().unwrap(), v.as_slice()))
                .collect::<Vec<_>>(),
            [("X", b"".as_slice())]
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
                matches!(check(vars), Err(what) if what == expected),
                "{vars:?}"
            );
        }
    }
}
