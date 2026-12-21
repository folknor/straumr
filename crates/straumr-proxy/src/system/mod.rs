//! The proxy settings of the operating system or desktop. Reading and parsing
//! are apart, so every format is tested on every host.
use crate::proxy::{RouteSlot, Vocabulary};
use crate::{Bypass, Proxy, Result, Route, Scheme, Target};
use std::time::Duration;

#[cfg(any(target_os = "macos", straumr_check_macos))]
pub(crate) mod cfnetwork;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
mod posix;
// The Windows test build needs it only for the WPAD tests.
#[cfg(any(unix, all(feature = "pac", any(test, not(windows)))))]
pub(crate) mod process;
#[cfg(windows)]
pub(crate) mod winhttp;
#[cfg(any(windows, test))]
mod wininet;

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) use posix::{DesktopEnvironment, read as read_posix};

pub use straumr_diagnostics::ProxySettingsOrigin as Origin;

/// Proxy settings as a system stores them. With no field set they say to
/// connect directly.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemSettings {
    pub origin: Origin,
    /// Look for a PAC script with WPAD.
    pub auto_detect: bool,
    pub pac_url: Option<String>,
    pub pac_script: Option<String>,
    pub http: Option<Proxy>,
    pub https: Option<Proxy>,
    /// For every scheme without its own proxy.
    pub socks: Option<Proxy>,
    /// Applies to the proxies above, never to the answer of a PAC script.
    pub bypass: Bypass,
    unreadable: std::collections::HashSet<RouteSlot>,
    pub(crate) invalid_pac: bool,
}
/// Without the script or its location, which can hold a token.
impl std::fmt::Debug for SystemSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemSettings")
            .field("origin", &self.origin)
            .field("pac", &self.uses_pac())
            .field("http", &self.http)
            .field("https", &self.https)
            .field("socks", &self.socks)
            .finish_non_exhaustive()
    }
}
impl SystemSettings {
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            auto_detect: false,
            pac_url: None,
            pac_script: None,
            http: None,
            https: None,
            socks: None,
            bypass: Bypass::parse("", crate::Dialect::NoProxy),
            unreadable: Default::default(),
            invalid_pac: false,
        }
    }
    /// Read this machine's settings. None when there are none, and an error
    /// when there may be some that cannot be read. A helper program that is
    /// missing or reports failure counts as having nothing to read, since that
    /// is how it looks where its desktop or service is not in use.
    ///
    /// Windows gives the Internet Options of the user and macOS the output of
    /// `scutil --proxy`. Other Unix systems give those of the running desktop
    /// where `XDG_CURRENT_DESKTOP` names one, then NetworkManager. This may
    /// run helper programs, which share the given timeout.
    pub fn read(timeout: Duration) -> Result<Option<Self>> {
        #[cfg(windows)]
        {
            // WinHTTP exposes a synchronous current-user query without a timeout.
            let _ = timeout;
            winhttp::read()
        }
        #[cfg(target_os = "macos")]
        {
            macos::read(timeout)
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let vars =
                posix::DesktopEnvironment::from_vars(&std::env::vars_os().collect::<Vec<_>>());
            posix::read(timeout, &vars)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = timeout;
            Ok(None)
        }
    }
    pub fn uses_pac(&self) -> bool {
        self.auto_detect || self.pac_url.is_some() || self.pac_script.is_some()
    }
    #[cfg(any(unix, test))]
    pub(crate) fn configured(&self) -> bool {
        self.uses_pac()
            || self.invalid_pac
            || !self.unreadable.is_empty()
            || self.http.is_some()
            || self.https.is_some()
            || self.socks.is_some()
    }
    /// The answer of the manual proxies.
    pub fn manual(&self, target: &Target) -> Result<Vec<Route>> {
        target.slot().routes(&self.bypass, target, |slot| {
            let proxy = match slot {
                RouteSlot::Http => &self.http,
                RouteSlot::Https => &self.https,
                RouteSlot::Fallback => &self.socks,
            };
            proxy.as_ref().map(Ok).or_else(|| {
                self.unreadable
                    .contains(&slot)
                    .then_some(Err(crate::Error::InvalidSystemSettings(self.origin)))
            })
        })
    }

    fn store(&mut self, slot: RouteSlot, proxy: Result<Proxy>) {
        let destination = match slot {
            RouteSlot::Http => &mut self.http,
            RouteSlot::Https => &mut self.https,
            RouteSlot::Fallback => &mut self.socks,
        };
        match proxy {
            Ok(proxy) => {
                self.unreadable.remove(&slot);
                *destination = Some(proxy);
            }
            Err(_) => {
                self.unreadable.insert(slot);
                *destination = None;
            }
        }
    }

    /// Store a proxy setting under its scheme. An empty one is not set.
    #[cfg(any(unix, windows, test))]
    fn set(&mut self, slot: RouteSlot, value: &str, vocabulary: Vocabulary) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        let scheme = match slot {
            RouteSlot::Http => "http",
            RouteSlot::Https => "https",
            RouteSlot::Fallback => "socks",
        };
        let default = Scheme::from_vocabulary(scheme, vocabulary)
            .expect("system vocabulary covers manual proxy schemes");
        self.store(slot, Proxy::parse_endpoint(value, default, vocabulary));
    }
    /// Validate an enabled slot with its host and port kept apart.
    /// Readers pass None when their settings leave a slot disabled.
    /// A port of zero selects the scheme's default.
    #[cfg(any(unix, test))]
    pub(crate) fn set_at(
        &mut self,
        slot: RouteSlot,
        endpoint: Option<(&str, &str)>,
        vocabulary: Vocabulary,
    ) {
        let Some((host, port)) = endpoint else {
            return;
        };
        let host = host.trim().trim_end_matches('/');
        if host.is_empty() {
            self.store(
                slot,
                Err(crate::Error::Invalid(crate::InvalidInput::ProxyHost)),
            );
            return;
        }
        let (prefix, address) = host
            .split_once("://")
            .map_or(("", host), |(scheme, address)| {
                (&host[..scheme.len() + 3], address)
            });
        let host = if address.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("{prefix}[{address}]")
        } else {
            host.into()
        };
        match port.trim() {
            "" | "0" => self.set(slot, &host, vocabulary),
            port => self.set(slot, &format!("{host}:{port}"), vocabulary),
        }
    }
}

#[cfg(windows)]
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_proxy_that_cannot_be_read_never_becomes_direct() {
        let mut s = SystemSettings::new(Origin::Application);
        s.set(RouteSlot::Https, "nonsense://p:1", Vocabulary::GSettings);
        let target = |u| Target::parse(u).unwrap();
        assert!(s.manual(&target("https://a.x/")).is_err());
        assert_eq!(
            s.manual(&target("https://localhost/")).unwrap(),
            [Route::Direct]
        );
        assert_eq!(s.manual(&target("http://a.x/")).unwrap(), [Route::Direct]);
        s.set_at(
            RouteSlot::Fallback,
            Some(("2001:db8::1", "0")),
            Vocabulary::GSettings,
        );
        assert_eq!(
            s.socks.as_ref().unwrap().to_string(),
            "socks5h://[2001:db8::1]:1080"
        );
        assert!(s.manual(&target("wss://a.x/")).is_err());
        assert!(matches!(
            &s.manual(&target("http://a.x/")).unwrap()[0],
            Route::Proxy(_)
        ));
    }
}
