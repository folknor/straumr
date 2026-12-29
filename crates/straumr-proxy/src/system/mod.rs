//! The proxy settings of the operating system or desktop. Reading and parsing
//! are apart, so every format is tested on every host.
use crate::{Bypass, ManualProxies, Result, Route, Target};
#[cfg(any(unix, test))]
use crate::{Proxy, ProxySlot, RouteSlot, Scheme, proxy::Vocabulary};
use straumr_time::Cutoff;

#[cfg(target_os = "macos")]
pub(crate) mod cfnetwork;
mod helpers;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod native_pac;
#[cfg(any(
    test,
    all(unix, not(target_os = "macos")),
    all(feature = "pac", not(any(windows, target_os = "macos")))
))]
pub(crate) mod nmcli;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
mod posix;
// The Windows test build needs it only for the WPAD tests.
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod process;
#[cfg(windows)]
pub(crate) mod winhttp;
#[cfg(any(windows, test))]
mod wininet;

pub(crate) use helpers::HelperEnvironment;
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) use posix::read as read_posix;

/// Where the selected proxy settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origin {
    Windows,
    MacOs,
    /// The GSettings schema `org.gnome.system.proxy`, which MATE and other
    /// desktops share with GNOME.
    Gnome,
    Kde,
    NetworkManager,
    Application,
}

impl From<Origin> for straumr_diagnostics::ProxySettingsOrigin {
    fn from(origin: Origin) -> Self {
        match origin {
            Origin::Windows => Self::Windows,
            Origin::MacOs => Self::MacOs,
            Origin::Gnome => Self::Gnome,
            Origin::Kde => Self::Kde,
            Origin::NetworkManager => Self::NetworkManager,
            Origin::Application => Self::Application,
        }
    }
}

/// A PAC script named by the settings, tried after automatic discovery.
#[derive(Clone, PartialEq, Eq)]
pub enum PacSource {
    Location(String),
    Text(String),
    /// A script was required but its location or its text could not be read.
    Unreadable,
}

impl PacSource {
    /// Blank optional locations are absent. A required location uses
    /// `Unreadable` when this returns `None`.
    pub(crate) fn location(url: &str) -> Option<Self> {
        Self::location_url(url).map(Self::Location)
    }

    pub(crate) fn location_url(url: &str) -> Option<String> {
        let url = url.trim();
        (!url.is_empty()).then(|| url.into())
    }
}

impl std::fmt::Debug for PacSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Location(_) => "Location(..)",
            Self::Text(_) => "Text(..)",
            Self::Unreadable => "Unreadable",
        })
    }
}

/// Proxy settings as a system stores them. With no field set they say to
/// connect directly.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SystemSettings {
    pub origin: Origin,
    /// Look for a PAC script with WPAD.
    pub auto_detect: bool,
    pub source_problem: Option<crate::SettingCause>,
    /// A discovery decision tied to this store generation. An application
    /// enabling discovery on its own has no such snapshot.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) apple_discovery: Option<std::result::Result<String, ()>>,
    pub pac: Option<PacSource>,
    pub proxies: ManualProxies,
    /// Applies to the proxies above, never to the answer of a PAC script.
    pub bypass: Bypass,
}
/// Without the script or its location, which can hold a token.
impl std::fmt::Debug for SystemSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemSettings")
            .field("origin", &self.origin)
            .field("pac", &self.uses_pac())
            .field("proxies", &self.proxies)
            .finish_non_exhaustive()
    }
}
/// Where the KDE file came from, without disclosing a path. Shared
/// ordinals count from zero in the original XDG_CONFIG_DIRS order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopRoot {
    DefaultShared,
    Shared(usize),
    ConfigHome,
    Home,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopIssue {
    UnknownDesktop,
    InvalidDesktopEncoding,
    Relative(DesktopRoot),
    MissingUserRoot,
}

impl SystemSettings {
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            auto_detect: false,
            source_problem: None,
            #[cfg(any(target_os = "macos", test))]
            apple_discovery: None,
            pac: None,
            proxies: ManualProxies::default(),
            bypass: Bypass::default(),
        }
    }
    /// Something is chosen here and what it is cannot be read, so every
    /// target that these settings decide for is refused.
    #[cfg(any(unix, test))]
    fn unreadable(origin: Origin) -> Self {
        let mut s = Self::new(origin);
        s.source_problem = Some(crate::SettingCause::Malformed);
        s
    }
    /// Read this machine's settings. None when there are none, and an error
    /// when there may be some that cannot be read. A helper program that is
    /// missing, exits with 1 or reports inactive NetworkManager counts as
    /// having nothing to read. Unexpected exits fail the read.
    ///
    /// Windows gives the Internet Options of the user and macOS the proxies of
    /// System Configuration. Other Unix systems give those of the running desktop
    /// where `XDG_CURRENT_DESKTOP` names one, then NetworkManager. This may
    /// run helper programs and read files. It stops waiting at the given cutoff and
    /// leaves it to a thread to kill what still runs. What the system itself
    /// holds up, such as a file or the start of a program on a server that is
    /// gone, keeps that thread until the system lets go of it, and only then is
    /// such a program killed. The events of the read are reported after it, which
    /// can delay the return. In a [`SettingsSource::reader`](crate::SettingsSource::reader)
    /// they are left to the resolver. Only so many reads and programs can be under way
    /// in a process, these included. One more fails at once. A native
    /// query can outlive the caller but holds its place until it finishes.
    ///
    /// On Unix desktops other than macOS this standalone read samples the
    /// desktop environment on each call. A resolver instead captures desktop
    /// selection and KDE variables at construction. Helpers receive the session
    /// variables from the same snapshot with the usual locale overrides.
    pub fn read(end: &Cutoff) -> Result<Option<Self>> {
        crate::work::told_after(|| Self::read_now(end))
    }
    fn read_now(end: &Cutoff) -> Result<Option<Self>> {
        #[cfg(windows)]
        {
            native_read(end, crate::Error::WinHttpSettings, winhttp::read)
        }
        #[cfg(target_os = "macos")]
        {
            native_read(end, crate::Error::MacOsSettings, || {
                cfnetwork::settings().map(|values| macos::settings(&values))
            })
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let snapshot = crate::input::EnvironmentSnapshot::process();
            let helpers = HelperEnvironment::session(&snapshot);
            let vars = crate::input::DesktopEnvironment::from_snapshot(snapshot);
            posix::read(end, &vars, &helpers)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = end;
            Ok(None)
        }
    }
    pub fn uses_pac(&self) -> bool {
        self.auto_detect || self.pac.is_some()
    }
    /// Whether anything is set for targets other than FTP.
    #[cfg(any(all(unix, not(target_os = "macos")), test))]
    pub(crate) fn covers_more_than_ftp(&self) -> bool {
        self.source_problem.is_some()
            || self.uses_pac()
            || RouteSlot::ALL
                .iter()
                .any(|&key| key != RouteSlot::Ftp && !self.proxies.get(key).is_unset())
    }
    /// Manual discovery with an empty NO_PROXY. Only NO_PROXY may lift
    /// implicit loopback protection, even if the system list requests it.
    pub fn manual(&self, target: &Target) -> Result<Vec<Route>> {
        if Bypass::default().matches(target) {
            return Ok(vec![Route::Direct]);
        }
        self.after_environment(target)
    }
    pub(crate) fn after_environment(&self, target: &Target) -> Result<Vec<Route>> {
        let context = crate::bypass::Context::AlreadyApplied;
        if let Some(cause) = self.source_problem {
            return Err(crate::Error::InvalidSystemSettings(crate::SystemProblem {
                origin: self.origin,
                field: crate::SettingField::Source,
                cause,
                index: None,
            }));
        }
        self.proxies
            .routes(&self.bypass, context, target, |slot, failure| {
                crate::Error::InvalidSystemSettings(crate::SystemProblem::slot(
                    self.origin,
                    slot,
                    failure,
                ))
            })
    }

    #[cfg(any(unix, test))]
    fn store(&mut self, slot: RouteSlot, proxy: Result<Proxy>) {
        self.proxies.set(
            slot,
            proxy.map_or_else(
                |error| {
                    ProxySlot::Invalid(crate::SlotFailure::Endpoint {
                        cause: error.into(),
                        index: None,
                    })
                },
                ProxySlot::from,
            ),
        );
    }

    /// A desktop with separate fields supplies a port even when it is
    /// empty or zero. A disabled slot supplies no endpoint at all.
    #[cfg(any(unix, test))]
    fn set_at(&mut self, slot: RouteSlot, endpoint: Option<(&str, &str)>, vocabulary: Vocabulary) {
        if let Some((host, port)) = endpoint {
            self.set_endpoint(slot, host, Some(port.trim()), vocabulary);
        }
    }

    #[cfg(any(unix, test))]
    fn set_endpoint(
        &mut self,
        slot: RouteSlot,
        value: &str,
        separate_port: Option<&str>,
        vocabulary: Vocabulary,
    ) {
        let scheme = match slot {
            // What stands in a field for FTP without a scheme is taken for an
            // HTTP proxy, as browsers did. `ftp://` before it names a gateway
            // that speaks FTP. That is no proxy scheme here, so the slot
            // becomes unreadable.
            RouteSlot::Http | RouteSlot::Ftp => "http",
            RouteSlot::Https => "https",
            RouteSlot::Fallback => "socks",
        };
        let default = Scheme::from_vocabulary(scheme, vocabulary)
            .expect("system vocabulary covers manual proxy schemes");
        self.store(
            slot,
            Proxy::parse_endpoint(value, default, vocabulary, separate_port),
        );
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
        s.set_endpoint(
            RouteSlot::Https,
            "nonsense://p:1",
            None,
            Vocabulary::GSettings,
        );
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
            s.proxies.fallback.expect_proxy().to_string(),
            "socks5h://[2001:db8::1]:1080"
        );
        assert!(s.manual(&target("wss://a.x/")).is_err());
        assert!(matches!(
            &s.manual(&target("http://a.x/")).unwrap()[0],
            Route::Proxy(_)
        ));
    }
}

#[cfg(any(target_os = "macos", windows, test))]
fn native_read(
    end: &Cutoff,
    error: fn(crate::NativeSettingsFailure) -> crate::Error,
    query: impl FnOnce() -> Result<Option<SystemSettings>> + Send + 'static,
) -> Result<Option<SystemSettings>> {
    use crate::{
        NativeSettingsFailure as Failure,
        work::aside::{Unanswered, aside},
    };
    static READS: async_lock::Semaphore =
        async_lock::Semaphore::new(crate::tuning::SETTINGS_READERS);
    aside(end, &READS, move |_slot| query()).map_err(|why| {
        error(match why {
            Unanswered::Expired => Failure::Deadline,
            Unanswered::Worker(why) => Failure::Worker(why),
        })
    })?
}

#[test]
fn windows_read_checks_its_budget_before_calling_the_system() {
    use crate::{Error::WinHttpSettings, NativeSettingsFailure::Deadline};
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), std::time::Duration::ZERO);
    assert!(matches!(
        native_read(&end, WinHttpSettings, || panic!("expired")),
        Err(WinHttpSettings(Deadline))
    ));
    let end = Cutoff::after(clock.handle(), std::time::Duration::MAX);
    assert!(
        native_read(&end, WinHttpSettings, || Ok(None))
            .unwrap()
            .is_none()
    );
}
