//! Which routes a target takes.
use crate::input::{EnvironmentSnapshot, Variables, hold_variables};
use crate::model::ProxyBypassList;
use crate::{
    Bypass, Dialect, LookupError as Error, LookupResult as Result, ManualProxies, PacSource, Proxy,
    ProxySlot, Route, RouteSlot, SystemSettings, Target,
    auth::ConfiguredLogins,
    network_change::NetworkChanges,
    pac::{Backend, Engine, Pac, ScriptKind, Source},
    secret::SecretText,
    system::HelperEnvironment,
    work::{Allowance, Errand, Flight, Runner},
};
use futures_lite::future::block_on;
use std::{
    ffi::OsString,
    fmt,
    sync::{Arc, Weak},
};
use straumr_base::time::Cutoff;

use crate::tuning::VARIABLE_BYTES;

/// An environment variable that selects a proxy, in the spelling that was found.
/// Padded with zeros to the longest of the names, so that it can be copied.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyVariable([u8; VARIABLE_BYTES]);

impl ProxyVariable {
    #[cfg(test)]
    pub(crate) fn new(name: &str) -> Self {
        RouteSlot::ALL
            .iter()
            .find_map(|slot| Self::matched(*slot, name))
            .unwrap()
    }
    fn matched(slot: RouteSlot, name: &str) -> Option<Self> {
        if !slot.variable()?.eq_ignore_ascii_case(name) {
            return None;
        }
        let mut bytes = [0; VARIABLE_BYTES];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self(bytes))
    }

    /// The name of the variable, such as `https_proxy`.
    pub fn name(&self) -> &str {
        std::str::from_utf8(&self.0)
            .expect("ASCII variable")
            .trim_end_matches(char::from(0))
    }
}

impl fmt::Debug for ProxyVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyVariable({})", self.name())
    }
}

impl fmt::Display for ProxyVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Explicit routing that replaces the environment and the system. The values
/// have the syntax of `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
/// `NO_PROXY`. With every field empty all connections are direct. Loopback
/// is not special here: list it in `no_proxy` to keep it direct.
///
/// The three that can have a login are wiped when this is dropped. `no_proxy` is not, and
/// [`Resolver::skipped_bypass_entries`] shows parts of it, so it is no place for a secret.
#[derive(Clone, Default)]
pub struct ProxyConfig {
    /// For http and ws.
    pub http: SecretText,
    /// For https and wss.
    pub https: SecretText,
    /// For every scheme without its own proxy.
    pub all: SecretText,
    pub no_proxy: String,
}
/// A malformed endpoint in a named field of [`ProxyConfig`].
#[non_exhaustive]
#[derive(Debug)]
pub struct ConfigError {
    /// The field name, one of `http`, `https` or `all`.
    pub field: crate::ConfigField,
    /// What is wrong with it, without its text.
    pub source: Error,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyConfig.{} names no usable proxy", self.field.name())
    }
}

impl std::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
impl straumr_base::QuotesNobody for ConfigError {}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("http", &!self.http.trim().is_empty())
            .field("https", &!self.https.trim().is_empty())
            .field("all", &!self.all.trim().is_empty())
            .field("no_proxy", &!self.no_proxy.trim().is_empty())
            .finish()
    }
}

/// What happens when a PAC script named by the system cannot be reached.
/// A script that runs and fails is an error either way, and so is a failure
/// that does not say whether one ran, such as the end of the time for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacFailure {
    /// Use the manual proxies, or go direct, as browsers do. The usual cause
    /// is a laptop away from the network it was set up for.
    #[default]
    NextSource,
    /// Fail. Choose this where going around the proxy must not happen.
    /// On Windows this also blocks fallback when WinHTTP reports a download
    /// failure for a missing script path (HTTP 404).
    Error,
}

struct Table {
    context: crate::bypass::Context,
    proxies: ManualProxies<crate::VariableProblem>,
    bypass: Bypass,
}
impl Table {
    fn new(context: crate::bypass::Context) -> Self {
        Self {
            context,
            proxies: Default::default(),
            bypass: Default::default(),
        }
    }
}
mod plan;
use plan::{Live, Plan, Settings, Snapshot, Stage, System};
mod store;
#[cfg(test)]
use crate::work::Budget;
use store::{SettingsRead, SettingsReader};
mod inspection;
mod news;

pub use inspection::{ConfigIssue, ConfigOption};
use news::News;

struct Inner {
    selection: Arc<Selection>,
    /// With the scripts that were fetched, which hold for one TLS policy alone.
    engine: Option<Arc<Engine>>,
    /// The application has said whom to trust for them.
    #[cfg(feature = "pac")]
    pac_tls: bool,
}
impl std::ops::Deref for Inner {
    type Target = Selection;

    fn deref(&self) -> &Selection {
        &self.selection
    }
}

/// All that does not depend on how a script is fetched. Resolvers that differ in nothing else
/// have it in common, the settings that were read and the places for lookups included.
struct Selection {
    /// Of the caches, which outlive every lookup and are filled on threads
    /// of their own.
    clock: Arc<dyn straumr_base::time::Clock>,
    options: Options,
    plan: Plan,
    callers: crate::work::Callers,
    apart: Runner,
    network: NetworkChanges,
    /// Each that was made for this, to be told of a change of the network.
    engines: crate::locks::EnginesLock<Vec<Weak<Engine>>>,
}
impl Selection {
    /// Before anybody can use it. One that a change does not find here has nothing yet.
    fn register(&self, engine: &Arc<Engine>) {
        let mut engines = self.engines.lock();
        engines.retain(|engine| engine.strong_count() != 0);
        engines.push(Arc::downgrade(engine));
    }
}

/// Chooses routes. Clones share caches.
///
/// `NO_PROXY` and the proxy variables come first. When any proxy variable is
/// set they decide alone. After that come the settings of the system: its PAC
/// script, then its manual proxies. Loopback stays direct unless `NO_PROXY`
/// holds `<-loopback>`. A setting that cannot be used is an error for the
/// targets it covers and never silently means direct.
#[derive(Clone)]
pub struct Resolver(Arc<Inner>);
impl Default for Resolver {
    fn default() -> Self {
        Self::builder().build()
    }
}
impl Resolver {
    /// Follow the environment of this process and the system.
    pub fn builder() -> ResolverBuilder {
        ResolverBuilder {
            environment: None,
            source: None,
            options: Options::default(),
        }
    }
    pub(crate) fn clock(&self) -> &Arc<dyn straumr_base::time::Clock> {
        &self.0.clock
    }
    pub(crate) fn given_clock(&self) -> Option<&Arc<dyn straumr_base::time::Clock>> {
        self.0.options.clock.as_ref()
    }

    fn plain(plan: Plan) -> Self {
        Options::default().build(plan)
    }
    pub(crate) fn network(&self) -> &NetworkChanges {
        &self.0.network
    }
    #[cfg(all(test, feature = "pac", not(any(windows, target_os = "macos"))))]
    pub(crate) fn engine(&self) -> Option<&Arc<Engine>> {
        self.0.engine.as_ref()
    }

    /// Say that the network is another one, as when a VPN goes up or a laptop has moved. Nothing
    /// here watches for that, so without this call what was found out holds until it is too old,
    /// and for good where a lifetime is [`Timeout::Off`](straumr_base::time::Timeout::Off).
    ///
    /// From then on the settings of the system are read again, scripts are searched for, fetched
    /// and loaded again and ask for their names again, failures of all this are forgotten, and so
    /// is which proxies did not answer. An HTTP client with an
    /// `HttpConnector` of this resolver looks up each path again of which it remembers the route.
    /// On Windows WinHTTP gets a new session, without what it had kept in this process. This is for every clone, for what
    /// `with_pac_tls` makes, and for each [`ProxyConnector`](crate::ProxyConnector) with one of
    /// them. It is there on every platform and with any features, and does nothing where nothing
    /// is kept. Nothing is read before the next lookup.
    ///
    /// A lookup under way can finish with settings or a script that it already had, and what it
    /// does after that can be on the new network. Work that began before the call is for those who
    /// had joined it, and is not kept. So a [`SettingsSource::reader`] can be called while an
    /// earlier call of it has not returned.
    ///
    /// Refused logins stay refused, settings that were given stay as they are, and open connections
    /// keep their route. Do not hold a lock that a logger or an error of your own takes when it is
    /// dropped.
    pub fn network_changed(&self) {
        self.0.network.advance();
        // Not told with the lock held: what an engine drops can be the application's.
        let engines: Vec<_> = {
            let engines = self.0.engines.lock();
            engines.iter().filter_map(Weak::upgrade).collect()
        };
        for engine in engines {
            engine.retire();
        }
    }

    pub fn direct() -> Self {
        Self::routes(vec![Route::Direct])
    }
    /// The same routes for every target. An empty plan fails closed at lookup
    /// and is reported by [`Self::validate`] before any connection is needed.
    pub fn routes(routes: Vec<Route>) -> Self {
        Self::plain(Plan::Fixed(
            (!routes.is_empty())
                .then_some(routes)
                .ok_or(crate::InvalidInput::EmptyRouteList),
        ))
    }
    /// Reports the first malformed proxy field in http, https, all order.
    pub fn explicit(config: &ProxyConfig) -> std::result::Result<Self, ConfigError> {
        let mut table = Table::new(crate::bypass::Context::Explicit);
        for &key in RouteSlot::ALL {
            let Some((field, value)) = key.explicit(config) else {
                continue;
            };
            let proxy =
                parse_proxy_setting(value).map_err(|source| ConfigError { field, source })?;
            table.proxies.set(key, proxy);
        }
        table.bypass = Bypass::parse(&config.no_proxy, Dialect::NoProxy);
        table.bypass.report_skipped(ProxyBypassList::Config);
        Ok(Self::plain(Plan::Table(Box::new(table))))
    }
    /// Ask the PAC script at an `http`, `https` or `file` URL. One with a login, or with white
    /// space or control characters in or around it, is no location of a script on any platform.
    pub fn pac_url(url: &str) -> Self {
        Self::builder().pac_url(url)
    }
    /// Ask this script. macOS runs it natively and shows it what it shows the one
    /// of [`Self::pac_url`]. Every other system needs the `pac` feature.
    pub fn pac_script(text: &str) -> Self {
        Self::builder().pac_script(text)
    }

    /// Authenticate the servers of PAC scripts by this policy. Without it they are, as
    /// [`TlsPolicy::default`](crate::TlsPolicy) has it, by the roots that are compiled in,
    /// whatever a [`ProxyConnector`](crate::ProxyConnector) says of proxies and origins:
    ///
    /// ```
    /// use straumr_proxy::straumr_dial::TlsPolicy;
    /// use straumr_proxy::{ProxyConnector, Resolver};
    /// # fn corporate() -> TlsPolicy { TlsPolicy::default() }
    /// let resolver = Resolver::pac_url("https://pac.corp.example/proxy.pac")
    ///     .with_pac_tls(corporate());
    /// let proxies = ProxyConnector::new(resolver).with_tls(corporate());
    /// # let _ = proxies;
    /// ```
    ///
    /// It is for every HTTPS server that a script is asked of: that of the location that was
    /// named, one that the network names for a search, and wherever a redirect leads. Any of
    /// them can ask for a client identity. A policy made with
    /// [`TlsPolicy::custom`](crate::TlsPolicy::custom) is told the name of the server and the
    /// protocols to offer, and nothing of how the server was found. What its own errors say is
    /// passed on.
    ///
    /// The result has the settings in common with this resolver, also those that were read
    /// already. If it can come to fetch a script it begins without any, so make it once.
    ///
    /// Windows and macOS fetch scripts themselves and trust what the machine trusts.
    /// [`Self::validate`] tells where the policy is not used.
    #[cfg(feature = "pac")]
    pub fn with_pac_tls(&self, policy: crate::TlsPolicy) -> Self {
        self.fetching_by(policy, true)
    }

    /// The same, where the application did not ask for it by name, so that it is not told that
    /// this is of no use.
    #[cfg(all(feature = "pac", feature = "system-trust"))]
    pub(crate) fn trusting(&self, policy: crate::TlsPolicy) -> Self {
        self.fetching_by(policy, self.0.pac_tls)
    }

    /// Where no script is ever fetched the engine stays, with what it knows of those that it
    /// runs.
    #[cfg(feature = "pac")]
    fn fetching_by(&self, policy: crate::TlsPolicy, pac_tls: bool) -> Self {
        let selection = Arc::clone(&self.0.selection);
        let engine = if selection.plan.web() {
            let clock = Arc::clone(&selection.clock);
            let engine = selection.options.engine(clock, policy, &selection.network);
            let engine = Arc::new(engine);
            selection.register(&engine);
            Some(engine)
        } else {
            self.0.engine.clone()
        };
        Self(Arc::new(Inner {
            selection,
            engine,
            pac_tls,
        }))
    }

    /// The routes to try for a target, in order and never empty.
    ///
    /// This can run programs, fetch a script and resolve names. Keep it off
    /// an async executor. `ProxyConnector` does.
    ///
    /// This thread shares settings reads and script loads with connectors.
    /// If a connector has begun one, this thread waits for it. That work has a
    /// thread of its own and is never queued in a pool of the application.
    pub fn lookup(&self, target: &Target) -> Result<Vec<Route>> {
        self.check_blocking()?;
        block_on(self.lookup_with(target, &Runner::Caller))
    }

    pub(crate) fn check_blocking(&self) -> Result<()> {
        crate::work::check_blocking(self.0.clock.as_ref())
    }

    /// The same with what blocks on threads of its own. Only that needs a
    /// place: a route known without it is given at once. Dropped, this
    /// starts nothing more; what it began for others too is finished.
    pub(crate) async fn lookup_async(&self, target: &Target) -> Result<Vec<Route>> {
        self.lookup_with(target, &self.0.apart).await
    }

    async fn lookup_with(&self, target: &Target, runner: &Runner) -> Result<Vec<Route>> {
        let _caller = self.0.callers.enter()?;
        let mut routes = self.select(target, runner).await?;
        self.0.options.logins.apply(&mut routes);
        Ok(routes)
    }

    fn allowance(&self) -> Allowance {
        Allowance::new(Arc::clone(&self.0.clock), self.0.options.lookup_timeout())
    }

    /// False if all paths of this URL's origin get the same routes. Only a PAC
    /// script can tell them apart, so this asks whether its engine is given the
    /// path. That CFNetwork keeps it from the script is not relied on: each path is
    /// looked up all the same. The answer never changes for a resolver and an origin.
    ///
    /// The fixed script plan is consulted before constructing a target.
    #[cfg(feature = "http-connector")]
    pub(crate) fn path_dependent(&self, url: &url::Url) -> bool {
        Target::would_show_path(url)
            && self.0.plan.runs()
            && Target::of_origin(url).is_ok_and(|target| self.0.plan.for_target(&target).is_some())
    }

    /// Whether a proxy with TLS is configured here. One that the system's settings or a
    /// script name is not known before a lookup.
    pub(crate) fn names_https_proxy(&self) -> bool {
        let secure = |proxy: &Proxy| proxy.scheme().secure();
        match &self.0.plan {
            Plan::Fixed(routes) => routes
                .iter()
                .flatten()
                .any(|route| matches!(route, Route::Proxy(p) if secure(p))),
            Plan::Table(table) => table.proxies.names_https(),
            Plan::System(system) => system
                .given()
                .and_then(|s| s.settings.rules().ok())
                .is_some_and(|s| s.proxies.names_https()),
            Plan::Pac(_) => false,
        }
    }
    async fn select(&self, target: &Target, runner: &Runner) -> Result<Vec<Route>> {
        let Some(plan) = self.0.plan.for_target(target) else {
            return Ok(vec![Route::Direct]);
        };
        // Reading settings and running a script block a thread by this clock, also for a
        // caller that is async.
        if self.0.plan.live().is_some() || self.0.plan.runs() {
            self.check_blocking()?;
        }
        let mut time = self.allowance();
        match plan {
            Plan::Fixed(routes) => routes.clone().map_err(Error::Invalid),
            Plan::Table(table) => table
                .proxies
                .routes(&table.bypass, table.context, target)
                .map_err(|(_, p)| Error::InvalidEnvironment(p)),
            Plan::Pac(stage) => {
                self.0
                    .execute(std::slice::from_ref(stage), None, target, runner, &mut time)
                    .await
            }
            Plan::System(_) => match self.settings_with(runner, &mut time).await? {
                None => Ok(vec![Route::Direct]),
                Some(snapshot) if snapshot.excepts(target) => Ok(vec![Route::Direct]),
                Some(snapshot) => {
                    self.0
                        .execute(
                            &snapshot.stages,
                            Some(&snapshot.settings),
                            target,
                            runner,
                            &mut time,
                        )
                        .await
                }
            },
        }
    }
    /// Proxy variables with invalid values, in HTTP, HTTPS, and ALL order.
    /// Reports only the selected variable for each slot, according to
    /// the same precedence as lookup. Values are never returned.
    pub fn invalid_environment_variables(&self) -> impl Iterator<Item = ProxyVariable> + '_ {
        self.variable_problems().map(|p| p.variable)
    }
    fn variable_problems(&self) -> impl Iterator<Item = crate::VariableProblem> + '_ {
        RouteSlot::ALL.iter().filter_map(|&slot| {
            let Plan::Table(table) = &self.0.plan else {
                return None;
            };
            match table.proxies.get(slot) {
                ProxySlot::Invalid(problem) => Some(*problem),
                _ => None,
            }
        })
    }

    /// The configuration field or variable behind [`Self::skipped_bypass_entries`].
    /// Returns `None` when there are no skipped entries.
    pub fn skipped_bypass_source(&self) -> Option<ProxyBypassList> {
        if self.skipped_bypass_entries().is_empty() {
            return None;
        }
        match &self.0.plan {
            Plan::Table(table) if matches!(table.context, crate::bypass::Context::Explicit) => {
                Some(ProxyBypassList::Config)
            }
            _ => Some(ProxyBypassList::Environment),
        }
    }

    /// Entries ignored while parsing the explicit or environment bypass list.
    /// The entries may contain private host names.
    pub fn skipped_bypass_entries(&self) -> &[crate::SkippedBypass] {
        match &self.0.plan {
            Plan::Table(table) => table.bypass.skipped(),
            Plan::System(system) => system.bypass.skipped(),
            Plan::Fixed(_) | Plan::Pac(_) => &[],
        }
    }

    /// The system settings in use, read again once they are old enough.
    pub fn settings(&self) -> Result<Option<Arc<SystemSettings>>> {
        self.check_blocking()?;
        let _caller = self.0.callers.enter()?;
        block_on(self.settings_with(&Runner::Caller, &mut self.allowance()))
            .map(|s| s.map(|s| Arc::clone(&s.settings)))
    }
}
#[derive(Default)]
struct Options {
    ignored: Vec<ConfigOption>,
    refresh: Option<straumr_base::time::Timeout>,
    failure_ttl: Option<straumr_base::time::Timeout>,
    failure: Option<PacFailure>,
    clock: Option<Arc<dyn straumr_base::time::Clock>>,
    lookup_timeout: Option<straumr_base::time::Timeout>,
    auto_logon: Option<bool>,
    helpers: HelperEnvironment,
    #[cfg(feature = "pac")]
    pac_tuning: Option<crate::PacTuning>,
    logins: ConfiguredLogins,
}
impl Options {
    fn lookup_timeout(&self) -> straumr_base::time::Timeout {
        self.lookup_timeout
            .unwrap_or(straumr_base::time::Timeout::After(
                crate::tuning::LOOKUP_TIMEOUT,
            ))
    }
    fn refresh(&self) -> straumr_base::time::Timeout {
        self.refresh.unwrap_or(straumr_base::time::Timeout::After(
            crate::tuning::SETTINGS_REFRESH,
        ))
    }
    fn failure_ttl(&self) -> straumr_base::time::Timeout {
        self.failure_ttl
            .unwrap_or(straumr_base::time::Timeout::After(
                crate::tuning::SETTINGS_FAILURE_TTL,
            ))
    }
    fn build(mut self, plan: Plan) -> Resolver {
        if !plan.helpers() {
            self.helpers.discard();
        }
        let system = || straumr_dial::Driver::Blocking.clock();
        let clock = self.clock.clone().unwrap_or_else(system);
        let network = NetworkChanges::default();
        let engine = plan.runs().then(|| {
            Arc::new(self.engine(
                #[cfg(feature = "pac")]
                Arc::clone(&clock),
                #[cfg(feature = "pac")]
                crate::TlsPolicy::default(),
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
    fn engine(
        &self,
        #[cfg(feature = "pac")] clock: Arc<dyn straumr_base::time::Clock>,
        #[cfg(feature = "pac")] tls: crate::TlsPolicy,
        network: &NetworkChanges,
    ) -> Engine {
        Engine::new(
            self.lookup_timeout(),
            self.auto_logon.unwrap_or_default(),
            #[cfg(feature = "pac")]
            clock,
            #[cfg(feature = "pac")]
            self.pac_tuning.clone().unwrap_or_default(),
            #[cfg(feature = "pac")]
            tls,
            &self.helpers,
            network,
        )
    }
}

/// Where to look when no proxy variable is set. The default is Desktop.
#[derive(Default)]
pub enum SettingsSource {
    #[default]
    Desktop,
    Disabled,
    Fixed(SystemSettings),
    Reader(Arc<SettingsReader>),
}
impl From<SystemSettings> for SettingsSource {
    fn from(settings: SystemSettings) -> Self {
        Self::Fixed(settings)
    }
}
impl From<crate::SystemRules> for SettingsSource {
    fn from(rules: crate::SystemRules) -> Self {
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
        Self::Reader(Arc::new(read))
    }
    fn name(&self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::Disabled => "Disabled",
            Self::Fixed(_) => "Fixed",
            Self::Reader(_) => "Reader",
        }
    }
}

#[must_use]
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
    pub fn clock(mut self, clock: Arc<dyn straumr_base::time::Clock>) -> Self {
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
    pub fn pac_tuning(mut self, tuning: crate::PacTuning) -> Self {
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
        #[cfg(all(unix, not(target_os = "macos")))]
        if !options.helpers.is_pinned() {
            options.helpers = HelperEnvironment::session(&session);
        }
        let vars = self.environment.map_or(session, |vars| {
            EnvironmentSnapshot::new(vars, cfg!(windows))
        });
        let table = environment(&vars);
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
            SettingsSource::Desktop => live(Live::Desktop {
                #[cfg(all(unix, not(target_os = "macos")))]
                environment: crate::input::DesktopEnvironment::from_snapshot(vars),
                #[cfg(all(unix, not(target_os = "macos")))]
                helpers: options.helpers.clone(),
            }),
        };
        let plan = Plan::System(Box::new(System {
            bypass: table.bypass,
            source,
        }));
        options.build(plan)
    }
}

mod compile;
use compile::{environment, parse_proxy_setting};
#[cfg(test)]
mod tests;
