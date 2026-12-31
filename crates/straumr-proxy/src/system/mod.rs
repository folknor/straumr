//! The proxy settings of the operating system or desktop. Reading and parsing
//! are apart, so every format is tested on every host.
use crate::{Bypass, LookupResult as Result, ManualProxies, Route, RouteSlot, Scheme, Target};
#[cfg(any(unix, test))]
use crate::{Proxy, ProxySlot, proxy::Vocabulary};
use straumr_base::time::Cutoff;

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
#[cfg(any(
    test,
    all(unix, not(target_os = "macos")),
    all(feature = "pac", not(any(windows, target_os = "macos")))
))]
pub(crate) mod query;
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

impl Origin {
    pub(crate) fn default_scheme(self, slot: RouteSlot) -> Scheme {
        match slot {
            // Destination keys, including FTP gateways without an explicit scheme.
            RouteSlot::Http | RouteSlot::Https | RouteSlot::Ftp => Scheme::Http,
            RouteSlot::Fallback => match self {
                Self::Windows | Self::Application => Scheme::Socks4,
                Self::Gnome | Self::Kde | Self::NetworkManager | Self::MacOs => Scheme::Socks5h,
            },
        }
    }
    fn dialect(self) -> crate::Dialect {
        use crate::Dialect;
        match self {
            Self::Windows => Dialect::WinInet,
            Self::MacOs => Dialect::MacOs,
            Self::Gnome => Dialect::GSettings,
            Self::Kde => Dialect::Kde,
            Self::Application | Self::NetworkManager => Dialect::NoProxy,
        }
    }
}

impl From<Origin> for crate::model::ProxySettingsOrigin {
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

#[cfg(any(unix, windows, test))]
use crate::PacSource;

/// Automatic discovery, including the answer captured by System Configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Discovery {
    #[default]
    Off,
    Search,
    #[cfg(any(target_os = "macos", test))]
    #[non_exhaustive]
    Found(crate::ScriptLocation),
    #[cfg(any(target_os = "macos", test))]
    #[non_exhaustive]
    Unreadable,
}

/// A failed source cannot contain usable overrides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemSettings {
    Configured(Box<SystemRules>),
    Unreadable {
        origin: Origin,
        cause: crate::SettingCause,
    },
}
impl From<SystemRules> for SystemSettings {
    fn from(rules: SystemRules) -> Self {
        Self::Configured(Box::new(rules))
    }
}
/// Discovery runs first. The bypass applies only to manual proxies, except with
/// [`Origin::Gnome`]: there it comes before discovery and the script too, and a
/// host on it goes direct without either being asked, as in GLib.
#[derive(Clone, PartialEq, Eq)]
pub struct SystemRules {
    pub origin: Origin,
    pub discovery: Discovery,
    pub pac: Option<crate::PacSource>,
    pub proxies: ManualProxies,
    pub bypass: Bypass,
}
impl std::fmt::Debug for SystemRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemRules")
            .field("origin", &self.origin)
            .field("discovery", &self.discovery)
            .field("pac", &self.pac)
            .field("bypass", &self.bypass)
            .field("proxies", &self.proxies)
            .finish()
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
    InvalidDesktopEncoding,
    Relative(DesktopRoot),
    MissingUserRoot,
}

impl SystemSettings {
    pub fn origin(&self) -> Origin {
        match self {
            Self::Configured(r) => r.origin,
            Self::Unreadable { origin, .. } => *origin,
        }
    }
    pub fn rules(&self) -> std::result::Result<&SystemRules, crate::SystemProblem> {
        match self {
            Self::Configured(r) => Ok(r),
            Self::Unreadable { origin, cause } => Err(crate::SystemProblem {
                origin: *origin,
                cause: *cause,
                field: crate::SettingField::Source,
                index: None,
            }),
        }
    }
    #[cfg(any(unix, test))]
    fn unreadable(origin: Origin) -> Self {
        Self::Unreadable {
            origin,
            cause: crate::SettingCause::Malformed,
        }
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
    ///
    /// Fails with [`UnsupportedFeature::BlockingClock`](crate::UnsupportedFeature::BlockingClock)
    /// if the clock of the cutoff needs a runtime to go on.
    pub fn read(end: &Cutoff) -> Result<Option<Self>> {
        crate::work::check_blocking(end.clock().as_ref())?;
        straumr_diagnostics::told_after(|| Self::read_now(end))
    }
    fn read_now(end: &Cutoff) -> Result<Option<Self>> {
        #[cfg(windows)]
        {
            native_read(end, crate::LookupError::WinHttpSettings, winhttp::read)
        }
        #[cfg(target_os = "macos")]
        {
            native_read(end, crate::LookupError::MacOsSettings, || {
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
    #[cfg(any(test, all(unix, not(target_os = "macos"))))]
    fn covers_more_than_ftp(&self) -> bool {
        match self {
            Self::Unreadable { .. } => true,
            Self::Configured(rules) => rules.covers_more_than_ftp(),
        }
    }
    /// Only NO_PROXY can lift implicit loopback protection.
    pub fn manual(&self, target: &Target) -> Result<Vec<Route>> {
        if Bypass::default().matches(target) {
            return Ok(vec![Route::Direct]);
        }
        self.rules()
            .map_err(crate::LookupError::InvalidSystemSettings)?
            .after_environment(target)
    }
}
impl SystemRules {
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            discovery: Discovery::Off,
            pac: None,
            proxies: Default::default(),
            bypass: Default::default(),
        }
    }
    pub fn auto_detect(&self) -> bool {
        self.discovery != Discovery::Off
    }
    pub fn uses_pac(&self) -> bool {
        self.auto_detect() || self.pac.is_some()
    }
    #[cfg(any(all(unix, not(target_os = "macos")), test))]
    fn covers_more_than_ftp(&self) -> bool {
        self.uses_pac()
            || RouteSlot::ALL
                .iter()
                .any(|&key| key != RouteSlot::Ftp && !self.proxies.get(key).is_unset())
    }
    /// Whether the target goes direct without discovery or the script being
    /// asked. Only GNOME's exceptions are said to apply to those.
    pub(crate) fn excepts_from_script(&self, target: &Target) -> bool {
        let before_script = match self.origin {
            Origin::Gnome => self.uses_pac(),
            Origin::Windows
            | Origin::MacOs
            | Origin::Kde
            | Origin::NetworkManager
            | Origin::Application => false,
        };
        // As for a manual proxy: what is left of a damaged list does not turn a
        // refusal into a direct connection.
        let refused = matches!(
            self.pac,
            Some(
                crate::PacSource::Unreadable
                    | crate::PacSource::InvalidLocation
                    | crate::PacSource::TooLong
            )
        );
        before_script
            && !(refused && self.bypass.damaged())
            && (self.bypass).in_context(target, crate::bypass::Context::AlreadyApplied)
    }
    pub(crate) fn after_environment(&self, target: &Target) -> Result<Vec<Route>> {
        self.proxies
            .routes(&self.bypass, crate::bypass::Context::AlreadyApplied, target)
            .map_err(|(slot, failure)| {
                crate::LookupError::InvalidSystemSettings(crate::SystemProblem::slot(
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
    fn set_at(&mut self, slot: RouteSlot, endpoint: Option<(&str, &str)>) {
        if let Some((host, port)) = endpoint {
            self.set_endpoint(slot, host, Some(port.trim()));
        }
    }

    #[cfg(any(unix, test))]
    fn set_endpoint(&mut self, slot: RouteSlot, value: &str, separate_port: Option<&str>) {
        let default = self.origin.default_scheme(slot);
        self.store(
            slot,
            Proxy::parse_endpoint(
                value,
                default,
                Vocabulary::System(self.origin),
                separate_port,
            ),
        );
    }
}

#[cfg(windows)]
pub(crate) fn wide(text: &str) -> Vec<u16> {
    // A script URL may contain a token. Never release a partial buffer.
    let mut wide = Vec::with_capacity(text.len() + 1);
    wide.extend(text.encode_utf16());
    wide.push(0);
    wide
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_proxy_that_cannot_be_read_never_becomes_direct() {
        let mut s = SystemRules::new(Origin::Gnome);
        s.set_endpoint(RouteSlot::Https, "nonsense://p:1", None);
        let target = |u| Target::parse(u).unwrap();
        assert!(
            SystemSettings::from(s.clone())
                .manual(&target("https://a.x/"))
                .is_err()
        );
        assert_eq!(
            SystemSettings::from(s.clone())
                .manual(&target("https://localhost/"))
                .unwrap(),
            [Route::Direct]
        );
        assert_eq!(
            SystemSettings::from(s.clone())
                .manual(&target("http://a.x/"))
                .unwrap(),
            [Route::Direct]
        );
        s.set_at(RouteSlot::Fallback, Some(("2001:db8::1", "0")));
        assert_eq!(
            s.proxies.fallback.expect_proxy().to_string(),
            "socks5h://[2001:db8::1]:1080"
        );
        assert!(
            SystemSettings::from(s.clone())
                .manual(&target("wss://a.x/"))
                .is_err()
        );
        assert!(matches!(
            &SystemSettings::from(s.clone())
                .manual(&target("http://a.x/"))
                .unwrap()[0],
            Route::Proxy(_)
        ));
    }
}

#[cfg(any(target_os = "macos", windows, test))]
fn native_read(
    end: &Cutoff,
    error: fn(crate::NativeSettingsFailure) -> crate::LookupError,
    query: impl FnOnce() -> Result<Option<SystemSettings>> + Send + 'static,
) -> Result<Option<SystemSettings>> {
    use crate::{
        NativeSettingsFailure as Failure,
        work::aside::{Unanswered, aside},
    };
    static READS: straumr_base::Capacity =
        straumr_base::Capacity::new(crate::tuning::SETTINGS_READERS);
    aside(end, &READS, move |_slot| query()).map_err(|why| {
        error(match why {
            Unanswered::Expired => Failure::Deadline,
            Unanswered::Worker(why) => Failure::Worker(why),
        })
    })?
}

#[test]
fn windows_read_checks_its_budget_before_calling_the_system() {
    use crate::{LookupError::WinHttpSettings, NativeSettingsFailure::Deadline};
    let clock = straumr_test_support::HandClock::new();
    let end = Cutoff::after(clock.handle(), std::time::Duration::ZERO);
    assert!(matches!(
        native_read(&end, WinHttpSettings, || panic!("expired")),
        Err(WinHttpSettings(Deadline))
    ));
    let end = Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
    assert!(
        native_read(&end, WinHttpSettings, || Ok(None))
            .unwrap()
            .is_none()
    );
}
