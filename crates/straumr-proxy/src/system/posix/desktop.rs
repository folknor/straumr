//! Which desktop runs, and what KDE goes by besides its files.
use crate::environment::EnvironmentSnapshot;
#[cfg(all(unix, not(target_os = "macos")))]
use crate::error::{DesktopIssue, DesktopRoot};
use std::collections::BTreeMap;
use straumr_base::wipe::Zeroizing;
// The file is read again on refresh and can then name different variables.
// Keep the resolver's snapshot, wiping the values when it is dropped.
pub(super) type KdeEnvironment = BTreeMap<String, Zeroizing<Vec<u8>>>;

pub(super) fn kde_variables(vars: EnvironmentSnapshot) -> KdeEnvironment {
    vars.into_vars()
        .into_iter()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value)))
        .collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
#[derive(Default)]
pub(super) struct DesktopEnvironment {
    pub(super) desktop: Desktop,
    pub(super) variables: KdeEnvironment,
    /// Where KDE keeps its files, the least important directory first.
    pub(super) config_dirs: Vec<(DesktopRoot, std::path::PathBuf)>,
    pub(super) issues: Vec<DesktopIssue>,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl DesktopEnvironment {
    #[cfg(test)]
    pub(super) fn from_vars(
        vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        use crate::environment::hold_variables;
        let vars = hold_variables(vars.into_iter());
        Self::from_snapshot(EnvironmentSnapshot::new(vars, false))
    }

    pub(super) fn from_snapshot(vars: EnvironmentSnapshot) -> Self {
        use std::path::PathBuf;
        use {DesktopIssue as Issue, DesktopRoot as Root};
        let get = |key| vars.get(key);
        let mut issues = Vec::new();
        let desktop = match get("XDG_CURRENT_DESKTOP").map(|s| s.to_str()) {
            Some(None) => {
                issues.push(Issue::InvalidDesktopEncoding);
                Desktop::Unnamed
            }
            Some(Some(name)) => Desktop::from(name),
            None => Desktop::Unnamed,
        };
        let mut config_dirs = Vec::new();
        let variables = if matches!(desktop, Desktop::Unnamed | Desktop::Kde) {
            if let Some(shared) = get("XDG_CONFIG_DIRS").filter(|dirs| !dirs.is_empty()) {
                for (i, path) in std::env::split_paths(shared).enumerate() {
                    if path.is_absolute() {
                        config_dirs.push((Root::Shared(i), path));
                    } else {
                        issues.push(Issue::Relative(Root::Shared(i)));
                    }
                }
                config_dirs.reverse();
            } else {
                config_dirs.push((Root::DefaultShared, PathBuf::from("/etc/xdg")));
            }
            let mut absolute = |key, kind| {
                let path = PathBuf::from(get(key).filter(|s| !s.is_empty())?);
                if path.is_absolute() {
                    Some((kind, path))
                } else {
                    issues.push(Issue::Relative(kind));
                    None
                }
            };
            let user = absolute("XDG_CONFIG_HOME", Root::ConfigHome).or_else(|| {
                absolute("HOME", Root::Home).map(|(root, h)| (root, h.join(".config")))
            });
            if let Some(user) = user {
                config_dirs.push(user);
            } else {
                issues.push(Issue::MissingUserRoot);
            }
            kde_variables(vars)
        } else {
            KdeEnvironment::new()
        };
        Self {
            desktop,
            issues,
            config_dirs,
            variables,
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Desktop {
    #[default]
    Unnamed,
    Kde,
    GSettings,
}
impl From<&str> for Desktop {
    fn from(raw: &str) -> Self {
        if raw.is_empty() {
            Self::Unnamed
        } else if raw.split(':').any(|name| name.eq_ignore_ascii_case("KDE")) {
            Self::Kde
        } else {
            Self::GSettings
        }
    }
}
