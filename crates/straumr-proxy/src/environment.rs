//! One snapshot of the variables, for the proxies named there and for whoever finds out which
//! desktop runs.
use std::ffi::OsString;

const CGI: &str = "REQUEST_METHOD";
pub(crate) const BYPASS: &str = "NO_PROXY";

/// Uppercase names that select environment proxies, bypass them or suppress
/// request headers under CGI. Proxy and bypass names can also be lowercase.
pub fn proxy_variables() -> impl Iterator<Item = &'static str> {
    crate::routing::RouteSlot::ALL
        .iter()
        .filter_map(|slot| slot.variable())
        .chain([BYPASS, CGI])
}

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
        Self::given(hold_variables(std::env::vars_os()))
    }
    /// With names as this system has them.
    pub(crate) fn given(vars: Variables) -> Self {
        Self::new(vars, cfg!(windows))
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
        if seen.contains(CGI) {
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
