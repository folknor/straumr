//! How a resolver is put together.
use super::{
    Inner, Resolver, Selection,
    config::Table,
    issue::ConfigOption,
    logins::ConfiguredLogins,
    plan::{Live, Plan, Settings, System},
    snapshot::{PacFailure, Snapshot, Stage},
    store::{SettingsRead, SettingsReader},
};
use crate::environment::{EnvironmentSnapshot, Variables, hold_variables};
use crate::error::LookupResult as Result;
use crate::helpers::HelperEnvironment;
use crate::model::ProxyBypassList;
use crate::network_change::NetworkChanges;
use crate::pac::{Engine, Setup};
use crate::pac_source::PacSource;
use crate::proxy::Proxy;
use crate::system::{DesktopReader, SystemSettings};
use crate::work::{Errand, Runner};
use std::{ffi::OsString, fmt, sync::Arc};
use straumr_base::time::Cutoff;

#[derive(Default)]
pub(super) struct Options {
    pub(super) ignored: Vec<ConfigOption>,
    pub(super) refresh: Option<straumr_base::time::Timeout>,
    pub(super) failure_ttl: Option<straumr_base::time::Timeout>,
    pub(super) failure: Option<PacFailure>,
    pub(super) clock: Option<straumr_base::Shared<dyn straumr_base::time::Clock>>,
    pub(super) lookup_timeout: Option<straumr_base::time::Timeout>,
    pub(super) auto_logon: Option<bool>,
    pub(super) helpers: HelperEnvironment,
    #[cfg(feature = "pac")]
    pub(super) pac_tuning: Option<crate::tuning::PacTuning>,
    pub(super) logins: ConfiguredLogins,
}
impl Options {
    pub(super) fn lookup_timeout(&self) -> straumr_base::time::Timeout {
        self.lookup_timeout
            .unwrap_or(straumr_base::time::Timeout::After(
                crate::tuning::LOOKUP_TIMEOUT,
            ))
    }
    pub(super) fn refresh(&self) -> straumr_base::time::Timeout {
        self.refresh.unwrap_or(straumr_base::time::Timeout::After(
            crate::tuning::SETTINGS_REFRESH,
        ))
    }
    pub(super) fn failure_ttl(&self) -> straumr_base::time::Timeout {
        self.failure_ttl
            .unwrap_or(straumr_base::time::Timeout::After(
                crate::tuning::SETTINGS_FAILURE_TTL,
            ))
    }
    pub(super) fn build(mut self, plan: Plan) -> Resolver {
        if !plan.helpers() {
            self.helpers.discard();
        }
        let system = || straumr_host::SystemClock::shared().clone();
        let clock = self.clock.clone().unwrap_or_else(system);
        let network = NetworkChanges::default();
        let engine = plan.runs().then(|| {
            Arc::new(self.engine(
                clock.clone(),
                #[cfg(feature = "pac")]
                straumr_dial::TlsPolicy::default(),
                &network,
            ))
        });
        let selection = Selection {
            plan,
            callers: Default::default(),
            apart: Runner::apart(),
            clock,
            options: self,
            network,
            engines: Default::default(),
        };
        if let Some(engine) = &engine {
            selection.register(engine);
        }
        Resolver(Arc::new(Inner {
            engine,
            #[cfg(feature = "pac")]
            pac_tls: false,
            selection: Arc::new(selection),
        }))
    }
    pub(super) fn engine(
        &self,
        clock: straumr_base::Shared<dyn straumr_base::time::Clock>,
        #[cfg(feature = "pac")] tls: straumr_dial::TlsPolicy,
        network: &NetworkChanges,
    ) -> Engine {
        Engine::new(&Setup {
            timeout: self.lookup_timeout(),
            auto_logon: self.auto_logon.unwrap_or_default(),
            clock,
            helpers: &self.helpers,
            network,
            #[cfg(feature = "pac")]
            tuning: self.pac_tuning.clone().unwrap_or_default(),
            #[cfg(feature = "pac")]
            tls,
        })
    }
}

/// Where to look when no proxy variable is set. The default is Desktop.
#[derive(Default)]
pub enum SettingsSource {
    #[default]
    Desktop,
    Disabled,
    Fixed(SystemSettings),
    Reader(straumr_base::Shared<SettingsReader>),
}
impl From<SystemSettings> for SettingsSource {
    fn from(settings: SystemSettings) -> Self {
        Self::Fixed(settings)
    }
}
impl From<crate::system::SystemRules> for SettingsSource {
    fn from(rules: crate::system::SystemRules) -> Self {
        Self::Fixed(rules.into())
    }
}
impl SettingsSource {
    /// Concurrent callers share a read. Honour the supplied cutoff on the
    /// resolver clock, passing it on unchanged so spent time stays spent.
    /// After [`Resolver::network_changed`] nobody joins a read that began before it, so two can
    /// run at once.
    ///
    /// The reader can call [`SystemSettings::read`], another resolver or an HTTP client of
    /// straumr-http. The events of straumr-diagnostics that come of it on the reader's own
    /// thread, and on those that such a call starts, are reported once the result is there
    /// for everybody, or once nobody can come to wait for it since the network has changed. A logger that asks the resolver then does not wait for itself. If the
    /// reader panics they are lost. Threads of your own, those of the other crates, and
    /// connections of an HTTP client that were open before report at once.
    pub fn reader(
        read: impl Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync + 'static,
    ) -> Self {
        Self::Reader(straumr_base::Shared::new(Arc::new(read)))
    }
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::Disabled => "Disabled",
            Self::Fixed(_) => "Fixed",
            Self::Reader(_) => "Reader",
        }
    }
}

#[must_use]
#[derive(Default)]
pub struct ResolverBuilder {
    environment: Option<Variables>,
    source: Option<SettingsSource>,
    options: Options,
}
/// Effective times for settings and script discovery.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct DiscoveryTimes {
    pub lookup_timeout: straumr_base::time::Timeout,
    pub refresh: straumr_base::time::Timeout,
    pub failure_ttl: straumr_base::time::Timeout,
}

impl ResolverBuilder {
    /// Snapshot of the discovery budgets selected so far.
    pub fn times(&self) -> DiscoveryTimes {
        DiscoveryTimes {
            lookup_timeout: self.options.lookup_timeout(),
            refresh: self.options.refresh(),
            failure_ttl: self.options.failure_ttl(),
        }
    }

    /// Supplies the clock for what is kept here and for the time a lookup may
    /// take, and for a [`ProxyConnector`](crate::ProxyConnector) made with
    /// this resolver. All of these outlive a connection, and a lookup can
    /// block a thread, so a clock whose timers need a runtime will not do: what
    /// reads settings or runs a script fails then with
    /// [`UnsupportedFeature::BlockingClock`](crate::UnsupportedFeature::BlockingClock), and so
    /// does every call that blocks.
    pub fn clock(mut self, clock: straumr_base::Shared<dyn straumr_base::time::Clock>) -> Self {
        self.options.clock = Some(clock);
        self
    }

    /// Use these variables for proxy discovery and desktop selection. The helper
    /// programs of the system never get them: see [`Self::helper_environment`].
    /// The values are wiped when they are no longer needed, from here on.
    pub fn environment<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        let vars = vars.into_iter().map(|(k, v)| (k.into(), v.into()));
        self.environment = Some(hold_variables(vars));
        self
    }
    /// Runs the helper programs of the system with these variables and none of the
    /// application's: `gsettings` and `nmcli`, for the settings of the desktop and for the DHCP lease
    /// that WPAD begins with. By default helpers receive selected desktop
    /// session variables and an absolute search path captured at build time.
    ///
    /// Give all that such a program needs, `DBUS_SESSION_BUS_ADDRESS` and
    /// `XDG_RUNTIME_DIR` among them. `std::env::vars_os()` pins everything there is
    /// now, the application's secrets included: they are kept as long as the resolver.
    /// The first of several with one name counts. `LC_ALL` is
    /// `C.UTF-8`, `CHARSET` is `UTF-8` and `LANGUAGE` is left out whatever is given, since the output has to
    /// be readable.
    ///
    /// The programs are looked for in the absolute directories of its `PATH`, which
    /// are all that they get of it, and nowhere else. One that is not there counts as
    /// not installed. An error if there is no such directory, or for a variable that no
    /// process can have.
    ///
    /// Which desktop is asked and where KDE keeps its files is still up to
    /// [`Self::environment`]. Windows and macOS run no helper, so there it is ignored,
    /// which [`Resolver::validate`] tells.
    pub fn helper_environment<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self> {
        self.options.helpers = HelperEnvironment::pinned(
            vars.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )?;
        Ok(self)
    }
    /// Replace the previous source. Accepts fixed [`SystemSettings`] directly.
    /// Any proxy variable still takes precedence, including a malformed one.
    pub fn settings(mut self, source: impl Into<SettingsSource>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// How long successful settings reads are kept, 60 s by default.
    /// [`straumr_base::time::Timeout::Off`] keeps the first successful reading. Failed reads are
    /// retried after at most 30 seconds by default.
    pub fn refresh(mut self, refresh: straumr_base::time::Timeout) -> Self {
        self.options.refresh = Some(refresh);
        self
    }
    /// Maximum cache lifetime of a failed system settings read. A shortage of
    /// readers or a worker that failed to start allows an immediate retry.
    pub fn settings_failure_ttl(mut self, ttl: straumr_base::time::Timeout) -> Self {
        self.options.failure_ttl = Some(ttl);
        self
    }

    pub fn pac_failure(mut self, failure: PacFailure) -> Self {
        self.options.failure = Some(failure);
        self
    }
    /// For reading settings or getting a script, 3 seconds by default.
    /// `straumr_base::time::Timeout::Off` turns it off. Waiting for other lookups does not count.
    ///
    /// Such work goes on after the connection that asked for it was given up,
    /// so that the next one finds the result. All connections of a resolver
    /// share it, and a resolver can only take a few of the places that all
    /// lookups of the process have. Without a limit, work that hangs keeps
    /// its place, so enough resolvers with one can still stop the others.
    ///
    /// A file or a program can be held up by the system for ever, as by a file
    /// server that is gone. Reading the settings of a desktop, or a script from
    /// a file, fails in time all the same and leaves a thread behind until that
    /// ends. There can be only so many in a process: past that, reads fail at
    /// once with a [`WorkerFailure::Capacity`](crate::WorkerFailure::Capacity). A reader given with
    /// [`SettingsSource::reader`] has to keep to the time itself.
    pub fn lookup_timeout(mut self, timeout: straumr_base::time::Timeout) -> Self {
        self.options.lookup_timeout = Some(timeout);
        self
    }
    /// Sets cache lifetimes and DNS timeouts for the portable PAC engine.
    /// On Windows only text uses it. macOS runs all resolver scripts natively.
    #[cfg(feature = "pac")]
    pub fn pac_tuning(mut self, tuning: crate::tuning::PacTuning) -> Self {
        self.options.pac_tuning = Some(tuning);
        self
    }

    /// Let Windows log in as the user to fetch a PAC script. Off by default,
    /// since whoever answers the discovery gets to ask for the login.
    pub fn pac_auto_logon(mut self, allow: bool) -> Self {
        self.options.auto_logon = Some(allow);
        self
    }
    /// The login for a discovered proxy that comes without one. It is used
    /// only where scheme, host and port are those of this proxy.
    /// First match wins. A proxy without credentials masks later defaults.
    /// Headers belong on explicit routes and are rejected here.
    pub fn login(mut self, proxy: Proxy) -> Result<Self> {
        self.options.logins.add(proxy)?;
        Ok(self)
    }
    /// Use only this script, with the selected clock, login defaults and budgets.
    /// Environment bypass and system fallback do not apply.
    pub fn pac_url(self, url: &str) -> Resolver {
        self.script(PacSource::url(url))
    }

    /// Use only this inline script with the selected runtime options.
    pub fn pac_script(self, text: &str) -> Resolver {
        self.script(PacSource::inline(text))
    }
    fn script(mut self, source: PacSource) -> Resolver {
        if self.source.is_some() {
            self.options.ignored.push(ConfigOption::Settings);
        }
        if self.environment.is_some() {
            self.options.ignored.push(ConfigOption::Environment);
        }
        self.options.build(Plan::Pac(Stage::named(source, None)))
    }

    /// Nothing is read from the system until the first lookup.
    pub fn build(self) -> Resolver {
        let mut options = self.options;
        let session = EnvironmentSnapshot::process();
        if !options.helpers.is_pinned() {
            options.helpers = HelperEnvironment::session(&session);
        }
        let vars = self.environment.map_or(session, EnvironmentSnapshot::given);
        let table = Table::environment(&vars);
        table.bypass.report_skipped(ProxyBypassList::Environment);
        let shadowed = !table.proxies.is_empty();
        if shadowed
            && self
                .source
                .as_ref()
                .is_some_and(|s| !matches!(s, SettingsSource::Disabled))
        {
            options.ignored.push(ConfigOption::Settings);
        }
        let source = if shadowed {
            SettingsSource::Disabled
        } else {
            self.source.unwrap_or_default()
        };
        let live = |reader| Settings::Live {
            reader: Arc::new(reader),
            read: crate::locks::SettingsLock::new(Arc::new(SettingsRead::new(
                Errand::new(),
                Default::default(),
            ))),
            news: Arc::default(),
        };
        let source = match source {
            SettingsSource::Disabled => return options.build(Plan::Table(Box::new(table))),
            SettingsSource::Fixed(s) => {
                if let Ok(rules) = s.rules() {
                    rules
                        .bypass
                        .report_skipped(ProxyBypassList::System(rules.origin.into()));
                }
                Settings::Fixed(Snapshot::new(s, options.failure.unwrap_or_default()))
            }
            SettingsSource::Reader(reader) => live(Live::Reader(reader)),
            SettingsSource::Desktop => live(Live::Desktop(DesktopReader::new(
                vars,
                options.helpers.clone(),
            ))),
        };
        let plan = Plan::System(Box::new(System {
            bypass: table.bypass,
            source,
        }));
        options.build(plan)
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Options");
        d.field("custom_clock", &self.clock.is_some())
            .field("lookup_timeout", &self.lookup_timeout())
            .field("refresh", &self.refresh())
            .field("settings_failure_ttl", &self.failure_ttl())
            .field("pac_failure", &self.failure.unwrap_or_default())
            .field("pac_auto_logon", &self.auto_logon.unwrap_or_default())
            .field("helper_environment", &self.helpers.is_pinned())
            .field("logins", &self.logins.len())
            .field("shadowed_logins", &self.logins.duplicates);
        #[cfg(feature = "pac")]
        d.field("pac_tuning", &self.pac_tuning.clone().unwrap_or_default());
        d.finish()
    }
}

impl fmt::Debug for ResolverBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolverBuilder")
            .field("custom_environment", &self.environment.is_some())
            .field("source", &self.source.as_ref().map(SettingsSource::name))
            .field("requested", &self.options)
            .finish()
    }
}
