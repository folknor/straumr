//! One snapshot for desktop and proxy settings.
use std::ffi::OsString;
use straumr_base::wipe::Zeroizing;

/// The value of any of them can be a secret, a login of a proxy or something that has
/// nothing to do with proxies. So each is held as its encoded bytes, which are wiped, also
/// where it is left out right after.
pub(crate) type Variables = Vec<(OsString, Zeroizing<Vec<u8>>)>;

pub(crate) fn hold_variables(vars: impl Iterator<Item = (OsString, OsString)>) -> Variables {
    vars.map(|(key, value)| (key, Zeroizing::new(value.into_encoded_bytes())))
        .collect()
}

/// Resolve duplicates and remove request headers before any desktop or proxy
/// lookup. An empty first value still shadows later copies of the same name.
pub(crate) struct EnvironmentSnapshot {
    vars: Variables,
    ignore_case: bool,
}

impl EnvironmentSnapshot {
    pub(crate) fn process() -> Self {
        Self::new(hold_variables(std::env::vars_os()), cfg!(windows))
    }
    pub(crate) fn new(mut vars: Variables, ignore_case: bool) -> Self {
        let canonical = |name: &str| {
            if ignore_case {
                name.to_ascii_uppercase()
            } else {
                name.to_owned()
            }
        };
        let mut seen = std::collections::BTreeSet::new();
        vars.retain(|(key, _)| {
            key.to_str()
                .is_some_and(|name| seen.insert(canonical(name)))
        });
        // CGI supplies HTTP_* from request headers, including the Proxy header.
        if seen.contains("REQUEST_METHOD") {
            vars.retain(|(key, _)| {
                key.to_str()
                    .is_some_and(|name| !canonical(name).starts_with("HTTP_"))
            });
        }
        Self { vars, ignore_case }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    pub(crate) fn get(&self, name: &str) -> Option<&std::ffi::OsStr> {
        use std::os::unix::ffi::OsStrExt;
        let (_, value) = self.vars.iter().find(|(key, _)| key == name)?;
        Some(std::ffi::OsStr::from_bytes(value))
    }

    #[cfg(any(test, all(unix, not(target_os = "macos"))))]
    pub(crate) fn into_vars(self) -> Variables {
        self.vars
    }

    pub(crate) fn proxy(&self, name: &str) -> Option<&(OsString, Zeroizing<Vec<u8>>)> {
        let find = |name: &str| {
            self.vars.iter().find(|(key, value)| {
                key.to_str()
                    .is_some_and(|k| k == name || self.ignore_case && k.eq_ignore_ascii_case(name))
                    && !std::str::from_utf8(value).is_ok_and(|v| v.trim().is_empty())
            })
        };
        find(name).or_else(|| find(&name.to_ascii_lowercase()))
    }
}

#[cfg(any(test, all(unix, not(target_os = "macos"))))]
mod desktop {
    use super::*;
    use std::collections::BTreeMap;
    // The file is read again on refresh and can then name different variables.
    // Keep the resolver's snapshot, wiping the values when it is dropped.
    pub(crate) type KdeEnvironment = BTreeMap<String, Zeroizing<Vec<u8>>>;

    #[cfg(any(test, all(unix, not(target_os = "macos"))))]
    pub(crate) fn kde_variables(vars: crate::input::EnvironmentSnapshot) -> KdeEnvironment {
        vars.into_vars()
            .into_iter()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value)))
            .collect()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[derive(Default)]
    pub(crate) struct DesktopEnvironment {
        pub(crate) desktop: Desktop,
        pub(crate) variables: KdeEnvironment,
        /// Where KDE keeps its files, the least important directory first.
        pub(crate) config_dirs: Vec<(crate::DesktopRoot, std::path::PathBuf)>,
        pub(crate) issues: Vec<crate::DesktopIssue>,
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    impl DesktopEnvironment {
        #[cfg(test)]
        pub(crate) fn from_vars(
            vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
        ) -> Self {
            use crate::input::{EnvironmentSnapshot, hold_variables};
            let vars = hold_variables(vars.into_iter());
            Self::from_snapshot(EnvironmentSnapshot::new(vars, false))
        }

        pub(crate) fn from_snapshot(vars: crate::input::EnvironmentSnapshot) -> Self {
            use crate::{DesktopIssue as Issue, DesktopRoot as Root};
            use std::path::PathBuf;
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
    pub(crate) enum Desktop {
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
}
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
pub(crate) use desktop::*;
