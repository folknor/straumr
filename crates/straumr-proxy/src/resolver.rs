//! Which routes a target takes.
use crate::{
    Bypass, Dialect, Error, ManualProxies, PacSource, Proxy, ProxySlot, Result, Route,
    SystemSettings, Target,
    auth::ConfiguredLogins,
    pac::{Engine, Pac, Source},
    secret::SecretText,
    system::HelperEnvironment,
    target::RouteSlot,
    work::{Allowance, Flight, Runner},
};
use futures_lite::future::block_on;
use std::{ffi::OsString, fmt, sync::Arc, time::Duration};
use straumr_base::Lock;
use straumr_crypto::Zeroizing;
use straumr_diagnostics::ProxyBypassList;
use straumr_http::Cutoff;

/// An environment variable that selects a proxy, in the spelling that was found.
/// Padded with zeros to the longest of the names, so that it can be copied.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyVariable([u8; "HTTPS_PROXY".len()]);

impl ProxyVariable {
    pub(crate) fn new(name: &str) -> Self {
        let mut bytes = [0; "HTTPS_PROXY".len()];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Self(bytes)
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
    pub field: &'static str,
    /// What is wrong with it, without its text.
    pub source: Error,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyConfig.{} names no usable proxy", self.field)
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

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

#[derive(Default)]
struct Table {
    /// The variable behind each unreadable slot of `proxies`.
    invalid: Vec<(RouteSlot, ProxyVariable)>,
    /// From a [`ProxyConfig`] and not from variables.
    explicit: bool,
    proxies: ManualProxies,
    bypass: Bypass,
}

/// Those with a variable of their own. `FTP_PROXY` is none of them, though the
/// settings of KDE can name it. A variable listed here keeps the settings of
/// the system from being read, so one for FTP would take the system's proxies
/// from every other target.
const SLOTS: [RouteSlot; 3] = [RouteSlot::Http, RouteSlot::Https, RouteSlot::Fallback];

fn variable(slot: RouteSlot) -> &'static str {
    match slot {
        RouteSlot::Http => "HTTP_PROXY",
        RouteSlot::Https => "HTTPS_PROXY",
        RouteSlot::Ftp | RouteSlot::Fallback => "ALL_PROXY",
    }
}

enum Kind {
    Fixed(Vec<Route>),
    Table(Box<Table>),
    /// Given by the application, so a failure is never papered over.
    Pac(Source),
    System(Box<System>),
}
type SettingsReader = dyn Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync;
type SettingsRead = Flight<Reading>;

struct Reading {
    result: std::result::Result<Option<SystemSettings>, Arc<Error>>,
    ttl: Option<Duration>,
}

fn cache_settings_error(error: &Error, whole: bool) -> bool {
    match error {
        Error::SettingsProgram { cause, .. } => cause.says().lasts(whole),
        Error::KdeSettings(cause) => cause.says().lasts(whole),
        Error::MacOsSettings(cause) => cause.says().lasts(whole),
        Error::SystemRead(inner) => cache_settings_error(inner, whole),
        // A custom reader can return any other error.
        _ => true,
    }
}

struct System {
    /// `NO_PROXY` holds for the system's proxies too.
    bypass: Bypass,
    source: Settings,
}

enum Settings {
    Fixed(Box<SystemSettings>),
    Live {
        reader: Arc<SettingsReader>,
        read: Lock<Arc<SettingsRead>>,
        news: Arc<News>,
    },
}
impl System {
    fn given(&self) -> Option<&SystemSettings> {
        match &self.source {
            Settings::Fixed(s) => Some(s),
            Settings::Live { .. } => None,
        }
    }
}
mod inspection;
mod news;
pub use inspection::ConfigIssue;
use news::News;

struct Inner {
    selection: Arc<Selection>,
    /// With the scripts that were fetched, which hold for one TLS policy alone.
    engine: Arc<Engine>,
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
    /// Of the caches, which outlive every lookup and are filled on the
    /// blocking pool.
    clock: Arc<dyn straumr_http::Clock>,
    options: Options,
    kind: Kind,
    pool: Runner,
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
            source: SettingsSource::Desktop,
            options: Options::default(),
        }
    }
    pub(crate) fn clock(&self) -> &Arc<dyn straumr_http::Clock> {
        &self.0.clock
    }
    pub(crate) fn given_clock(&self) -> Option<&Arc<dyn straumr_http::Clock>> {
        self.0.options.clock.as_ref()
    }

    fn plain(kind: Kind) -> Self {
        Options::default().build(kind)
    }
    pub fn direct() -> Self {
        Self::routes(vec![Route::Direct])
    }
    /// The same routes for every target. An empty plan fails closed at lookup
    /// and is reported by [`Self::validate`] before any connection is needed.
    pub fn routes(routes: Vec<Route>) -> Self {
        Self::plain(Kind::Fixed(routes))
    }
    /// Reports the first malformed proxy field in http, https, all order.
    pub fn explicit(config: &ProxyConfig) -> std::result::Result<Self, ConfigError> {
        let mut table = Table {
            explicit: true,
            ..Table::default()
        };
        for (key, field, value) in [
            (RouteSlot::Http, "http", &config.http),
            (RouteSlot::Https, "https", &config.https),
            (RouteSlot::Fallback, "all", &config.all),
        ] {
            let proxy =
                parse_proxy_setting(value).map_err(|source| ConfigError { field, source })?;
            table.proxies.set(key, proxy);
        }
        table.bypass = Bypass::parse(&config.no_proxy, Dialect::NoProxy);
        table.bypass.loopback = false;
        table.bypass.report_skipped(ProxyBypassList::Config);
        Ok(Self::plain(Kind::Table(Box::new(table))))
    }
    /// Ask the PAC script at an `http`, `https` or `file` URL.
    pub fn pac_url(url: &str) -> Self {
        let url = PacSource::location_url(url).unwrap_or_default();
        Self::plain(Kind::Pac(Source::Location(url)))
    }
    /// Ask this script. macOS runs it natively and shows it what it shows the one
    /// of [`Self::pac_url`]. Every other system needs the `pac` feature.
    pub fn pac_script(text: &str) -> Self {
        Self::plain(Kind::Pac(Source::Text(text.into())))
    }

    /// Authenticate the servers of PAC scripts by this policy. Without it they are, as
    /// [`TlsPolicy::default`](crate::TlsPolicy) has it, by the roots that are compiled in,
    /// whatever a [`ProxyConnector`](crate::ProxyConnector) says of proxies and origins:
    ///
    /// ```
    /// use straumr_proxy::{ProxyConnector, Resolver, TlsPolicy};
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
        let engine = if selection.fetches_scripts() {
            let clock = Arc::clone(&selection.clock);
            Arc::new(selection.options.engine(clock, policy))
        } else {
            Arc::clone(&self.0.engine)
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
    /// If a connector has already queued that work on the application's
    /// blocking pool, this thread waits for it even when every worker is busy.
    pub fn lookup(&self, target: &Target) -> Result<Vec<Route>> {
        block_on(self.lookup_with(target, &Runner::Caller))
    }

    /// The same with what blocks on the blocking pool. Only that needs a
    /// place there: a route known without it is given at once. Dropped, this
    /// starts nothing more; what it began for others too is finished.
    pub(crate) async fn lookup_async(&self, target: &Target) -> Result<Vec<Route>> {
        self.lookup_with(target, &self.0.pool).await
    }

    async fn lookup_with(&self, target: &Target, runner: &Runner) -> Result<Vec<Route>> {
        let mut routes = self.select(target, runner).await?;
        self.0.options.logins.apply(&mut routes);
        Ok(routes)
    }

    fn allowance(&self) -> Allowance {
        Allowance::new(Arc::clone(&self.0.clock), self.0.options.lookup_timeout())
    }

    /// False if all paths of this URL's origin get the same routes. Only a PAC
    /// script can tell them apart, so this asks whether one could be shown the
    /// path. The answer never changes for a resolver: settings that are read
    /// again can gain a script, and count as having one.
    #[cfg(feature = "http-connector")]
    pub(crate) fn path_dependent(&self, url: &url::Url) -> bool {
        Engine::AVAILABLE
            && !matches!(self.0.kind, Kind::Fixed(_) | Kind::Table(_))
            && Target::from_url(url)
                .is_ok_and(|target| target.shows_path() && self.0.may_ask_script(&target))
    }

    /// Whether a proxy with TLS is configured here. One that the system's settings or a
    /// script name is not known before a lookup.
    #[cfg(feature = "http-connector")]
    pub(crate) fn names_https_proxy(&self) -> bool {
        let secure = |proxy: &Proxy| proxy.scheme == crate::Scheme::Https;
        let manual = |proxies: &ManualProxies| {
            let slots = [
                &proxies.http,
                &proxies.https,
                &proxies.ftp,
                &proxies.fallback,
            ];
            slots
                .into_iter()
                .any(|slot| matches!(slot, ProxySlot::Proxies(list) if list.iter().any(secure)))
        };
        match &self.0.kind {
            Kind::Fixed(routes) => routes
                .iter()
                .any(|route| matches!(route, Route::Proxy(proxy) if secure(proxy))),
            Kind::Table(table) => manual(&table.proxies),
            Kind::System(system) => {
                let given = system.given();
                given.is_some_and(|settings| manual(&settings.proxies))
            }
            Kind::Pac(_) => false,
        }
    }

    async fn select(&self, target: &Target, runner: &Runner) -> Result<Vec<Route>> {
        let inner = &*self.0;
        let mut time = self.allowance();
        let routes = match &inner.kind {
            Kind::Fixed(routes) => routes.clone(),
            Kind::Table(table) => table.proxies.routes(&table.bypass, target, |slot| {
                let selected = table.invalid.iter().find(|(key, _)| *key == slot);
                Error::InvalidEnvironment(selected.expect("invalid slot").1)
            })?,
            Kind::Pac(source) => inner
                .named(source, target, runner, &mut time)
                .await?
                .map_err(|why| source.failure(why))?,
            Kind::System(s) if s.bypass.matches(target) => vec![Route::Direct],
            Kind::System(_) => match self.settings_with(runner, &mut time).await? {
                Some(s) => {
                    let failure = inner.options.failure.unwrap_or_default();
                    inner.system(s, target, failure, runner, &mut time).await?
                }
                None => vec![Route::Direct],
            },
        };
        if routes.is_empty() {
            return Err(Error::Invalid(crate::InvalidInput::EmptyRouteList));
        }
        Ok(routes)
    }
    /// Proxy variables with invalid values, in HTTP, HTTPS, and ALL order.
    /// Reports only the selected variable for each slot, according to
    /// the same precedence as lookup. Values are never returned.
    pub fn invalid_environment_variables(&self) -> impl Iterator<Item = ProxyVariable> + '_ {
        let invalid = match &self.0.kind {
            Kind::Table(table) => table.invalid.as_slice(),
            _ => &[],
        };
        invalid.iter().map(|&(_, key)| key)
    }

    /// The configuration field or variable behind [`Self::skipped_bypass_entries`].
    /// Returns `None` when there are no skipped entries.
    pub fn skipped_bypass_source(&self) -> Option<&'static str> {
        if self.skipped_bypass_entries().is_empty() {
            return None;
        }
        match &self.0.kind {
            Kind::Table(table) if table.explicit => Some("ProxyConfig.no_proxy"),
            _ => Some("NO_PROXY"),
        }
    }

    /// Entries ignored while parsing the explicit or environment bypass list.
    /// The entries may contain private host names.
    pub fn skipped_bypass_entries(&self) -> &[String] {
        match &self.0.kind {
            Kind::Table(table) => table.bypass.skipped(),
            Kind::System(system) => system.bypass.skipped(),
            Kind::Fixed(_) | Kind::Pac(_) => &[],
        }
    }

    /// The system settings in use, read again once they are old enough.
    pub fn settings(&self) -> Result<Option<SystemSettings>> {
        block_on(self.settings_with(&Runner::Caller, &mut self.allowance()))
    }

    async fn settings_with(
        &self,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Option<SystemSettings>> {
        let Kind::System(system) = &self.0.kind else {
            return Ok(None);
        };
        let (reader, read, news) = match &system.source {
            Settings::Fixed(s) => return Ok(Some((**s).clone())),
            Settings::Live { reader, read, news } => (Arc::clone(reader), read, news),
        };
        // The last read may have the error of an application's reader, which can do
        // anything when it is dropped: ask for these settings, for one.
        let mut expired = None;
        let entry = {
            let now = self.0.clock.now();
            let mut read = read.lock();
            if read.done().is_some_and(|(at, reading)| {
                reading
                    .ttl
                    .is_some_and(|ttl| now.saturating_duration_since(at) >= ttl)
            }) {
                expired = Some(std::mem::take(&mut *read));
            }
            Arc::clone(&read)
        };
        drop(expired);
        let whole = time.is_whole();
        let refresh = self.0.options.refresh();
        let failure_ttl = self.0.options.failure_ttl();
        let (seen, told) = (Arc::clone(news), Arc::clone(news));
        let work = move |end: &Cutoff| {
            let (result, events) = straumr_diagnostics::gather(|| reader(end).map_err(Arc::new));
            let ttl = match &result {
                Ok(_) => refresh,
                Err(error) if cache_settings_error(error, whole) => {
                    Some(refresh.map_or(failure_ttl, |r| r.min(failure_ttl)))
                }
                Err(_) => Some(Duration::ZERO),
            };
            (Reading { result, ttl }, events)
        };
        // They go out in the order of the reads, with what there is to say of the result.
        let keep = move |reading: &Reading, events| {
            let result = reading.result.as_ref();
            seen.read(events, result.map(Option::as_ref).map_err(|e| &**e))
        };
        let read = entry.join_then(runner, time, work, keep, move |read| told.deliver(read));
        match &read.await.result {
            Ok(settings) => Ok(settings.clone()),
            Err(error) => Err(Error::SystemRead(Arc::clone(error))),
        }
    }
}
impl Inner {
    /// False if no engine is ever asked to run a script for this target.
    fn may_ask_script(&self, target: &Target) -> bool {
        match &self.kind {
            Kind::Fixed(_) | Kind::Table(_) => false,
            Kind::Pac(_) => true,
            Kind::System(system) => {
                !system.bypass.matches(target)
                    && system.given().is_none_or(SystemSettings::uses_pac)
            }
        }
    }
    /// The only way to a script, so that every lookup that asks one checks what
    /// connections are pooled by.
    async fn ask(
        &self,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        debug_assert!(self.may_ask_script(target), "{target:?}");
        self.engine.evaluate(source, target, runner, time).await
    }
    /// The routes of a script that somebody named, or why there is no way to it.
    async fn named(
        &self,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<std::result::Result<Vec<Route>, Arc<crate::PacFailureCause>>> {
        match self.ask(source, target, runner, time).await? {
            Pac::Routes(routes) => Ok(Ok(routes)),
            Pac::Unreachable(why) => Ok(Err(why)),
            #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
            Pac::Absent => unreachable!("only a search comes to no script"),
        }
    }
    /// The routes of the script of this network, or `None` if it has none.
    async fn detected(
        &self,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Option<Vec<Route>>> {
        match self.ask(&Source::Detect, target, runner, time).await? {
            Pac::Routes(routes) => Ok(Some(routes)),
            _ => Ok(None),
        }
    }
    async fn system(
        &self,
        mut s: SystemSettings,
        target: &Target,
        failure: PacFailure,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Vec<Route>> {
        if s.auto_detect {
            // Without an engine there is no discovery, which is the same as
            // finding nothing.
            match self.detected(target, runner, time).await {
                Ok(Some(routes)) => return Ok(routes),
                Err(Error::MissingEngine) => {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::ProxyDiscoveryEngineMissing,
                    );
                }
                Ok(None) => {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::ProxyDiscoveryUnavailable,
                    );
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(named) = s.pac.take() {
            let source = match named {
                PacSource::Location(url) => Source::Location(url),
                PacSource::Text(script) => Source::Text(script),
                PacSource::Unreadable => return Err(Error::InvalidSystemSettings(s.origin)),
            };
            match self.named(&source, target, runner, time).await? {
                Ok(routes) => return Ok(routes),
                Err(why) if failure == PacFailure::Error => return Err(source.failure(why)),
                Err(_) => {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPacFallback);
                }
            }
        }
        // The environment bypass was already applied, including its
        // loopback policy. Only explicit system exceptions remain.
        s.bypass.loopback = false;
        s.manual(target)
    }
}

#[derive(Default)]
struct Options {
    requested_source: Option<SourceKind>,
    refresh: Option<Option<Duration>>,
    failure_ttl: Option<Duration>,
    failure: Option<PacFailure>,
    clock: Option<Arc<dyn straumr_http::Clock>>,
    lookup_timeout: Option<Duration>,
    auto_logon: Option<bool>,
    helpers: HelperEnvironment,
    #[cfg(feature = "pac")]
    pac_tuning: Option<crate::PacTuning>,
    logins: ConfiguredLogins,
}
impl Options {
    fn lookup_timeout(&self) -> Duration {
        self.lookup_timeout.unwrap_or(crate::tuning::LOOKUP_TIMEOUT)
    }
    fn refresh(&self) -> Option<Duration> {
        self.refresh
            .unwrap_or(Some(crate::tuning::SETTINGS_REFRESH))
    }
    fn failure_ttl(&self) -> Duration {
        self.failure_ttl
            .unwrap_or(crate::tuning::SETTINGS_FAILURE_TTL)
    }
    fn build(self, kind: Kind) -> Resolver {
        let system = || straumr_http::Driver::Blocking.clock();
        let clock = self.clock.clone().unwrap_or_else(system);
        let engine = self.engine(
            #[cfg(feature = "pac")]
            Arc::clone(&clock),
            #[cfg(feature = "pac")]
            crate::TlsPolicy::default(),
        );
        Resolver(Arc::new(Inner {
            engine: Arc::new(engine),
            #[cfg(feature = "pac")]
            pac_tls: false,
            selection: Arc::new(Selection {
                kind,
                pool: Runner::pool(),
                clock,
                options: self,
            }),
        }))
    }
    fn engine(
        &self,
        #[cfg(feature = "pac")] clock: Arc<dyn straumr_http::Clock>,
        #[cfg(feature = "pac")] tls: crate::TlsPolicy,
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
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    Desktop,
    Disabled,
    Fixed,
    Reader,
}

/// Where to look when no proxy variable is set. The default is Desktop.
pub enum SettingsSource {
    Desktop,
    Disabled,
    Fixed(Box<SystemSettings>),
    Reader(Arc<SettingsReader>),
}
impl From<SystemSettings> for SettingsSource {
    fn from(settings: SystemSettings) -> Self {
        Self::Fixed(Box::new(settings))
    }
}
impl SettingsSource {
    /// Concurrent callers share a read. Honour the supplied cutoff on the
    /// resolver clock, passing it on unchanged so spent time stays spent.
    ///
    /// The reader can call [`SystemSettings::read`], another resolver or an HTTP client of
    /// straumr-http. The events of straumr-diagnostics that come of it on the reader's own
    /// thread, and on those that such a call starts, are reported once the result is there
    /// for everybody. A logger that asks the resolver then does not wait for itself. If the
    /// reader panics they are lost. Threads of your own, those of the other crates, and
    /// connections of an HTTP client that were open before report at once.
    pub fn reader(
        read: impl Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync + 'static,
    ) -> Self {
        Self::Reader(Arc::new(read))
    }
    fn kind(&self) -> SourceKind {
        match self {
            Self::Desktop => SourceKind::Desktop,
            Self::Disabled => SourceKind::Disabled,
            Self::Fixed(_) => SourceKind::Fixed,
            Self::Reader(_) => SourceKind::Reader,
        }
    }
}

#[must_use]
pub struct ResolverBuilder {
    environment: Option<Variables>,
    source: SettingsSource,
    options: Options,
}
impl ResolverBuilder {
    /// Supplies the clock for what is kept here and for the time a lookup may
    /// take, and for a [`ProxyConnector`](crate::ProxyConnector) made with
    /// this resolver. All of these outlive a connection, and a lookup can
    /// block the thread that asked, so a clock whose timers need that thread
    /// will not do.
    pub fn clock(mut self, clock: Arc<dyn straumr_http::Clock>) -> Self {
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
    /// that WPAD begins with. Without this they inherit the environment of the
    /// application, as it is whenever one starts, and with it the desktop session it
    /// reaches by then.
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
        self.source = source.into();
        self.options.requested_source = Some(self.source.kind());
        self
    }

    /// How long successful settings reads are kept, one minute by default.
    /// None keeps the first successful reading. Failed reads are retried
    /// after at most 30 seconds by default.
    pub fn refresh(mut self, refresh: Option<Duration>) -> Self {
        self.options.refresh = Some(refresh);
        self
    }
    /// Maximum cache lifetime of a failed system settings read. A shortage of
    /// readers or a worker that failed to start allows an immediate retry.
    pub fn settings_failure_ttl(mut self, ttl: Duration) -> Self {
        self.options.failure_ttl = Some(ttl);
        self
    }

    pub fn pac_failure(mut self, failure: PacFailure) -> Self {
        self.options.failure = Some(failure);
        self
    }
    /// For reading settings or getting a script, 3 seconds by default.
    /// `Duration::MAX` turns it off. Waiting for other lookups does not count.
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
    pub fn lookup_timeout(mut self, timeout: Duration) -> Self {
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
    /// Nothing is read from the system until the first lookup.
    pub fn build(self) -> Resolver {
        let vars = self
            .environment
            .unwrap_or_else(|| hold_variables(std::env::vars_os()));
        let vars = EnvironmentSnapshot::new(vars, cfg!(windows));
        let table = environment(&vars, cfg!(windows));
        table.bypass.report_skipped(ProxyBypassList::Environment);
        let kind = if !table.proxies.is_empty() || matches!(self.source, SettingsSource::Disabled) {
            Kind::Table(Box::new(table))
        } else {
            let live = |reader| Settings::Live {
                reader,
                read: Lock::default(),
                news: Arc::default(),
            };
            let source = match self.source {
                SettingsSource::Disabled => unreachable!("handled with the environment"),
                SettingsSource::Fixed(s) => {
                    let list = ProxyBypassList::System(s.origin.into());
                    s.bypass.report_skipped(list);
                    Settings::Fixed(s)
                }
                SettingsSource::Reader(reader) => live(reader),
                SettingsSource::Desktop => {
                    #[cfg(all(unix, not(target_os = "macos")))]
                    {
                        let desktop = crate::system::DesktopEnvironment::from_snapshot(vars);
                        let helpers = self.options.helpers.clone();
                        live(Arc::new(move |end| {
                            crate::system::read_posix(end, &desktop, &helpers)
                        }))
                    }
                    #[cfg(not(all(unix, not(target_os = "macos"))))]
                    live(Arc::new(SystemSettings::read))
                }
            };
            Kind::System(Box::new(System {
                bypass: table.bypass,
                source,
            }))
        };
        self.options.build(kind)
    }
}

fn parse_proxy_setting(value: &str) -> Result<ProxySlot> {
    if value.trim().is_empty() {
        Ok(ProxySlot::default())
    } else {
        Proxy::parse(value).map(ProxySlot::from)
    }
}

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
pub(crate) struct EnvironmentSnapshot(Variables);

impl EnvironmentSnapshot {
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
        Self(vars)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    pub(crate) fn get(&self, name: &str) -> Option<&std::ffi::OsStr> {
        use std::os::unix::ffi::OsStrExt;
        let (_, value) = self.0.iter().find(|(key, _)| key == name)?;
        Some(std::ffi::OsStr::from_bytes(value))
    }

    #[cfg(any(test, all(unix, not(target_os = "macos"))))]
    pub(crate) fn into_vars(self) -> Variables {
        self.0
    }

    fn proxy(&self, name: &str, ignore_case: bool) -> Option<&(OsString, Zeroizing<Vec<u8>>)> {
        let find = |name: &str| {
            self.0.iter().find(|(key, value)| {
                key.to_str()
                    .is_some_and(|k| k == name || ignore_case && k.eq_ignore_ascii_case(name))
                    && !std::str::from_utf8(value).is_ok_and(|v| v.trim().is_empty())
            })
        };
        find(name).or_else(|| find(&name.to_ascii_lowercase()))
    }
}

fn environment(vars: &EnvironmentSnapshot, ignore_case: bool) -> Table {
    let get = |name: &str| vars.proxy(name, ignore_case);
    let mut table = Table::default();
    for slot in SLOTS {
        if let Some((key, value)) = get(variable(slot)) {
            let proxy = std::str::from_utf8(value)
                .ok()
                .and_then(|value| parse_proxy_setting(value).ok())
                .unwrap_or(ProxySlot::Unreadable);
            if matches!(proxy, ProxySlot::Unreadable) {
                let name = key.to_str().expect("matched ASCII key");
                table.invalid.push((slot, ProxyVariable::new(name)));
            }
            table.proxies.set(slot, proxy);
        }
    }
    let list = get("NO_PROXY").map(|(_, v)| String::from_utf8_lossy(v));
    table.bypass = Bypass::parse(&list.unwrap_or_default(), Dialect::NoProxy);
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Origin;
    use std::{sync::Mutex, time::Instant};

    fn show(result: Result<Vec<Route>>) -> String {
        match result {
            Err(e) => format!("{e}"),
            Ok(routes) => routes
                .iter()
                .map(|r| match r {
                    Route::Direct => "direct".into(),
                    Route::Proxy(p) => p.to_string(),
                })
                .collect::<Vec<_>>()
                .join(","),
        }
    }
    fn env(vars: &[(&str, &str)], url: &str) -> String {
        let r = Resolver::builder()
            .environment(vars.iter().copied())
            .settings(SettingsSource::Disabled)
            .build();
        show(r.lookup(&Target::parse(url).unwrap()))
    }
    const BAD: &str = "invalid proxy environment variable HTTPS_PROXY";

    #[test]
    fn empty_first_copy_shadows_a_duplicate() {
        let vars = [
            ("HTTP_PROXY".into(), "".into()),
            ("HTTP_PROXY".into(), "p".into()),
        ];
        assert!(environment(&vars, false).proxies.is_empty());
    }

    fn environment(vars: &[(OsString, OsString)], ignore_case: bool) -> Table {
        let vars = hold_variables(vars.iter().cloned());
        let snapshot = EnvironmentSnapshot::new(vars, ignore_case);
        super::environment(&snapshot, ignore_case)
    }

    #[test]
    fn discovery_environment_precedence() {
        let vars = [
            ("HTTP_PROXY".into(), "  ".into()),
            ("http_proxy".into(), "p".into()),
        ];
        assert_eq!(
            environment(&vars, false).proxies.http.expect_proxy().host(),
            "p"
        );
        let windows = [
            ("http_proxy".into(), "p".into()),
            ("Request_Method".into(), "".into()),
        ];
        assert!(environment(&windows, true).proxies.is_empty());
        assert!(!environment(&windows, false).proxies.is_empty());
    }

    #[test]
    fn discovery_loopback_override_reaches_system_routes() {
        let mut settings = SystemSettings::new(Origin::Application);
        settings.proxies.http = ProxySlot::from(Proxy::parse("p").unwrap());
        settings.bypass = Bypass::parse("localhost:81", Dialect::WinInet);
        let resolver = Resolver::builder()
            .environment([("NO_PROXY", "<-loopback>")])
            .settings(settings)
            .build();
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let target = Target::new("http", host, 80).unwrap();
            assert_eq!(show(resolver.lookup(&target)), "http://p:80");
        }
        let listed = Target::new("http", "localhost", 81).unwrap();
        assert_eq!(show(resolver.lookup(&listed)), "direct");
    }

    #[test]
    fn variables() {
        for (vars, url, expected) in [
            (&[][..], "http://a.x/", "direct"),
            (&[("HTTP_PROXY", "p:1")], "http://a.x/", "http://p:1"),
            (&[("HTTP_PROXY", "p:1")], "ws://a.x/", "http://p:1"),
            (&[("HTTP_PROXY", "p:1")], "https://a.x/", "direct"),
            (&[("https_proxy", "p:1")], "wss://a.x/", "http://p:1"),
            (
                &[("ALL_PROXY", "socks5h://s"), ("HTTP_PROXY", "p:1")],
                "https://a.x/",
                "socks5h://s:1080",
            ),
            (
                &[("ALL_PROXY", "socks5h://s"), ("HTTP_PROXY", "p:1")],
                "http://a.x/",
                "http://p:1",
            ),
            (
                &[("ALL_PROXY", "socks://s")],
                "https://a.x/",
                "socks4://s:1080",
            ),
            // Uppercase first, and an empty value is no value. Windows names
            // are case-insensitive, so there the first spelling listed wins
            // (its own environment block cannot hold both).
            (
                &[("http_proxy", "low:1"), ("HTTP_PROXY", "up:1")],
                "http://a.x/",
                if cfg!(windows) {
                    "http://low:1"
                } else {
                    "http://up:1"
                },
            ),
            (
                &[("http_proxy", "low:1"), ("HTTP_PROXY", "")],
                "http://a.x/",
                "http://low:1",
            ),
            (&[("HTTP_PROXY", "  ")], "http://a.x/", "direct"),
            // A request header cannot choose the proxy of a CGI program. On
            // Windows `http_proxy` is the same variable as the header's, so
            // a CGI program there takes neither.
            (
                &[("HTTP_PROXY", "evil:1"), ("REQUEST_METHOD", "GET")],
                "http://a.x/",
                "direct",
            ),
            (
                &[
                    ("HTTP_PROXY", "evil:1"),
                    ("http_proxy", "ok:1"),
                    ("REQUEST_METHOD", "GET"),
                ],
                "http://a.x/",
                if cfg!(windows) {
                    "direct"
                } else {
                    "http://ok:1"
                },
            ),
            (
                &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
                "https://b.a.x/",
                "direct",
            ),
            (
                &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
                "https://10.1.1.1/",
                "direct",
            ),
            (
                &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
                "https://c.x/",
                "http://p:1",
            ),
            (&[("HTTP_PROXY", "p:1")], "http://127.0.0.1/", "direct"),
            // What cannot be read must not turn into a direct connection.
            (&[("HTTPS_PROXY", "gopher://p:1")], "https://a.x/", BAD),
            (&[("HTTPS_PROXY", "http://p:bad")], "https://a.x/", BAD),
            (
                &[("HTTPS_PROXY", "http://p:bad"), ("ALL_PROXY", "q:1")],
                "https://a.x/",
                BAD,
            ),
            (&[("HTTPS_PROXY", "http://p:bad")], "http://a.x/", "direct"),
        ] {
            assert_eq!(env(vars, url), expected, "{vars:?} {url}");
        }
        let windows = [("Http_Proxy".into(), "p:1".into())];
        assert_eq!(
            environment(&windows, true)
                .proxies
                .http
                .expect_proxy()
                .host(),
            "p"
        );
        assert!(environment(&windows, false).proxies.is_empty());
    }
    #[test]
    fn environment_validation_and_loopback_defaults() {
        let malformed = Resolver::builder()
            .environment([("HTTPS_PROXY", "bogus://proxy"), ("ALL_PROXY", "proxy:bad")])
            .settings(SettingsSource::Disabled)
            .build();
        assert_eq!(
            malformed
                .invalid_environment_variables()
                .collect::<Vec<_>>(),
            [
                ProxyVariable::new("HTTPS_PROXY"),
                ProxyVariable::new("ALL_PROXY")
            ]
        );

        let explicit = Resolver::explicit(&ProxyConfig {
            all: "proxy:80".into(),
            ..ProxyConfig::default()
        })
        .unwrap();
        for host in [
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "[::1]",
            "external.example",
        ] {
            let url = format!("http://{host}/");
            assert_eq!(
                env(&[("ALL_PROXY", "proxy:80")], &url),
                if host == "external.example" {
                    "http://proxy:80"
                } else {
                    "direct"
                }
            );
            assert_eq!(
                show(explicit.lookup(&Target::parse(&url).unwrap())),
                "http://proxy:80"
            );
        }
    }

    #[test]
    fn a_short_deadline_is_only_shared_with_the_current_readers() {
        let late = Error::MacOsSettings(crate::MacOsSettingsFailure::Deadline);
        assert!(!cache_settings_error(&late, false));
        assert!(cache_settings_error(&late, true));
        let start = || crate::WorkerFailure::Start(std::io::Error::other("thread"));
        for here in [
            Error::KdeSettings(crate::FileFailure::Worker(start())),
            Error::MacOsSettings(crate::MacOsSettingsFailure::Worker(start())),
        ] {
            assert!(!cache_settings_error(&here, true));
        }
    }

    #[test]
    fn a_busy_reader_does_not_poison_the_settings_cache() {
        let first = std::sync::atomic::AtomicBool::new(true);
        let resolver = Resolver::builder()
            .environment([("", ""); 0])
            .settings(SettingsSource::reader(move |_| {
                if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    let full = crate::WorkerFailure::Capacity;
                    return Err(Error::KdeSettings(crate::FileFailure::Worker(full)));
                }
                Ok(None)
            }))
            .build();
        assert!(resolver.settings().is_err());
        assert!(resolver.settings().is_ok());
    }

    #[test]
    fn system_read_failure_is_shared_and_expires() {
        struct Clock(Mutex<Instant>);
        impl straumr_http::Clock for Clock {
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }

            fn sleep_until(
                &self,
                _: Instant,
            ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Clock(Mutex::new(crate::testing::monotonic_now())));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let (ready, wait) = std::sync::mpsc::sync_channel(0);
        let (release, proceed) = std::sync::mpsc::sync_channel(0);
        let proceed = Mutex::new(proceed);
        let own: Arc<dyn straumr_http::Clock> = Arc::<Clock>::clone(&clock);
        let resolver = Resolver::builder()
            .environment([("", ""); 0])
            .clock(Arc::clone(&own))
            .settings(SettingsSource::reader(move |end| {
                assert!(Arc::ptr_eq(end.clock(), &own));
                let result = if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    ready.send(()).unwrap();
                    proceed.lock().unwrap().recv().unwrap();
                    Err(Error::Invalid(crate::InvalidInput::ProxyHost))
                } else {
                    Ok(None)
                };
                assert_eq!(end.left(), crate::tuning::LOOKUP_TIMEOUT);
                result
            }))
            .build();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| resolver.settings());
            wait.recv().unwrap();
            let second = scope.spawn(|| resolver.settings());
            release.send(()).unwrap();
            let Err(Error::SystemRead(first)) = first.join().unwrap() else {
                panic!("first read should fail")
            };
            let Err(Error::SystemRead(second)) = second.join().unwrap() else {
                panic!("second read should fail")
            };
            assert!(Arc::ptr_eq(&first, &second));
        });
        *clock.0.lock().unwrap() += crate::tuning::SETTINGS_FAILURE_TTL;
        assert!(resolver.settings().unwrap().is_none());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Everyone who joined a read gets its result, also when nothing is kept.
    /// A route that needs no read is given meanwhile, on the same resolver.
    #[test]
    fn a_read_is_shared_and_only_what_needs_it_waits() {
        use futures_lite::future::poll_once;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let hold = Mutex::new(hold);
        let resolver = Resolver::builder()
            .environment([("NO_PROXY", "near.example")])
            .refresh(Some(Duration::ZERO))
            .settings(SettingsSource::reader(move |_| {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                hold.lock().unwrap().recv().unwrap();
                Ok(None)
            }))
            .build();
        let target = |host| Target::parse(&format!("http://{host}/")).unwrap();
        let (far, near) = (target("far.example"), target("near.example"));
        block_on(async {
            let mut waiting: Vec<_> = (0..20)
                .map(|_| Box::pin(resolver.lookup_async(&far)))
                .collect();
            for lookup in &mut waiting {
                assert!(poll_once(lookup).await.is_none());
            }
            let direct = poll_once(resolver.lookup_async(&near)).await.unwrap();
            assert_eq!(show(direct), "direct");
            release.send(()).unwrap();
            for lookup in waiting {
                assert_eq!(show(lookup.await), "direct");
            }
        });
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The settings that name a script arrive after the caller has gone. They
    /// are kept, and the script is not asked for that caller.
    #[cfg(feature = "pac")]
    #[test]
    fn an_abandoned_read_does_not_go_on_to_the_script() {
        use futures_lite::future::poll_once;
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let hold = Mutex::new(hold);
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let resolver = Resolver::builder()
            .environment([("", ""); 0])
            .settings(SettingsSource::reader(move |_| {
                entered_tx.send(()).unwrap();
                hold.lock().unwrap().recv().unwrap();
                let mut s = SystemSettings::new(Origin::Application);
                s.pac = Some(PacSource::Text(
                    "var n = 0; function FindProxyForURL(u, h) { return 'PROXY p:' + ++n; }".into(),
                ));
                Ok(Some(s))
            }))
            .build();
        let target = Target::parse("http://far.example/").unwrap();
        block_on(async {
            let mut lookups: Vec<_> = (0..5)
                .map(|_| Box::pin(resolver.lookup_async(&target)))
                .collect();
            for lookup in &mut lookups {
                assert!(poll_once(lookup).await.is_none());
            }
            entered.recv().unwrap();
            drop(lookups);
            release.send(()).unwrap();
            assert_eq!(show(resolver.lookup_async(&target).await), "http://p:1");
        });
        assert!(entered.try_recv().is_err(), "the settings were read again");
    }

    /// What is said of the engine holds when it is asked.
    #[cfg(feature = "http-connector")]
    #[test]
    fn an_engine_is_missing_only_where_there_is_none() {
        let target = Target::parse("http://a.x/").unwrap();
        let routes = Resolver::pac_url("file:///no/such.pac").lookup(&target);
        let missing = matches!(routes, Err(Error::MissingEngine));
        assert_eq!(missing, !Engine::AVAILABLE);
    }

    /// Paths are told apart only where a script could be asked about them.
    #[cfg(feature = "http-connector")]
    #[test]
    fn only_a_script_makes_the_route_depend_on_the_path() {
        let build = |change: &dyn Fn(ResolverBuilder) -> ResolverBuilder| {
            change(Resolver::builder().environment([("NO_PROXY", "near.x")])).build()
        };
        let given = |change: &dyn Fn(&mut SystemSettings)| {
            let mut s = SystemSettings::new(Origin::Application);
            s.proxies.http = ProxySlot::from(Proxy::parse("p").unwrap());
            change(&mut s);
            build(&|b| b.settings(s.clone()))
        };
        let explicit = ProxyConfig {
            all: "p:1".into(),
            ..ProxyConfig::default()
        };
        // Whether a script can be asked, and whether `NO_PROXY` and loopback
        // come before it.
        for (case, resolver, script, bypass) in [
            ("direct", Resolver::direct(), false, false),
            (
                "explicit",
                Resolver::explicit(&explicit).unwrap(),
                false,
                false,
            ),
            (
                "no system",
                build(&|b| b.settings(SettingsSource::Disabled)),
                false,
                false,
            ),
            (
                "variables",
                Resolver::builder()
                    .environment([("HTTP_PROXY", "p:1")])
                    .build(),
                false,
                false,
            ),
            ("manual", given(&|_| ()), false, false),
            ("system", build(&|b| b), true, true),
            // Whatever it says now, it can name a script the next time.
            (
                "reader",
                build(&|b| b.settings(SettingsSource::reader(|_| Ok(None)))),
                true,
                true,
            ),
            ("discovery", given(&|s| s.auto_detect = true), true, true),
            (
                "named",
                given(&|s| s.pac = Some(PacSource::Location("http://w/p".into()))),
                true,
                true,
            ),
            ("url", Resolver::pac_url("http://w/p"), true, false),
            ("text", Resolver::pac_script(""), true, false),
        ] {
            let ask = |url| resolver.path_dependent(&url::Url::parse(url).unwrap());
            let script = script && Engine::AVAILABLE;
            // A script is shown the path of these two.
            assert_eq!(ask("HTTP://far.x/a"), script, "{case}");
            assert_eq!(ask("ws://far.x/a"), script, "{case}");
            for url in ["http://near.x/a", "http://localhost/a", "http://[::1]/a"] {
                assert_eq!(ask(url), script && !bypass, "{case} {url}");
            }
            for url in ["https://far.x/a", "wss://far.x/a", "imap://far.x:143/a"] {
                assert!(!ask(url), "{case} {url}");
            }
        }
    }

    #[test]
    fn explicit_config() {
        let config = ProxyConfig {
            https: "http://u:p@p:1".into(),
            no_proxy: "in.x,10.0.0.0/33".into(),
            ..Default::default()
        };
        assert!(!format!("{config:?}").contains('@'));
        let r = Resolver::explicit(&config).unwrap();
        assert_eq!(r.skipped_bypass_entries(), ["10.0.0.0/33"]);
        let go = |r: &Resolver, u| show(r.lookup(&Target::parse(u).unwrap()));
        assert_eq!(go(&r, "https://a.x/"), "http://p:1");
        assert_eq!(go(&r, "https://b.in.x/"), "direct");
        assert_eq!(go(&r, "http://a.x/"), "direct");
        assert_eq!(go(&r, "https://127.0.0.1/"), "http://p:1");
        let none = Resolver::explicit(&ProxyConfig::default()).unwrap();
        assert_eq!(go(&none, "https://a.x/"), "direct");
        let bad = ProxyConfig {
            http: "nope://p".into(),
            ..Default::default()
        };
        let error = Resolver::explicit(&bad).unwrap_err();
        assert_eq!(error.field, "http");
        let source = std::error::Error::source(&error).unwrap().to_string();
        assert!(!error.to_string().contains(&source));
        assert!(!error.to_string().contains("nope"));
        assert_eq!(r.skipped_bypass_source(), Some("ProxyConfig.no_proxy"));
        assert_eq!(none.skipped_bypass_source(), None);
    }
    #[test]
    fn unreadable_environment_slot_identifies_the_selected_variable() {
        let vars = [
            ("REQUEST_METHOD".into(), "GET".into()),
            ("HTTP_PROXY".into(), "ignored".into()),
            ("http_proxy".into(), "bad:port".into()),
        ];
        let selected = environment(&vars, false).invalid[0].1;
        assert_eq!(selected.name(), "http_proxy");
        assert_eq!(format!("{selected:?}"), "ProxyVariable(http_proxy)");
        let mixed = [("Https_Proxy".into(), "bad:port".into())];
        assert_eq!(environment(&mixed, true).invalid[0].1.name(), "Https_Proxy");
        let env = Resolver::builder()
            .environment([("HTTP_PROXY", "bad:port"), ("ALL_PROXY", "fallback:81")])
            .build();
        for scheme in ["http", "ws"] {
            let target = Target::new(scheme, "a.x", 81).unwrap();
            assert!(matches!(
                env.lookup(&target),
                Err(Error::InvalidEnvironment(key)) if key.name() == "HTTP_PROXY"
            ));
        }
        for scheme in ["https", "wss", "imap"] {
            let target = Target::new(scheme, "a.x", 81).unwrap();
            assert_eq!(show(env.lookup(&target)), "http://fallback:81");
        }
    }

    #[test]
    fn unreadable_system_slot_identifies_the_settings_source() {
        let mut settings = SystemSettings::new(Origin::Application);
        settings.proxies.http = ProxySlot::Unreadable;
        settings.proxies.fallback = ProxySlot::from(Proxy::parse("fallback:81").unwrap());
        let system = Resolver::builder()
            .environment([("", ""); 0])
            .settings(settings)
            .build();
        for scheme in ["http", "ws"] {
            let target = Target::new(scheme, "a.x", 81).unwrap();
            assert!(matches!(
                system.lookup(&target),
                Err(Error::InvalidSystemSettings(Origin::Application))
            ));
        }
        for scheme in ["https", "wss", "imap"] {
            let target = Target::new(scheme, "a.x", 81).unwrap();
            assert_eq!(show(system.lookup(&target)), "http://fallback:81");
        }
    }

    #[test]
    fn proxy_login_keys_ignore_a_single_dns_root_label() {
        let dotted = Proxy::parse("http://SYS.:80").unwrap();
        let plain = Proxy::parse("http://sys:80").unwrap();
        assert_eq!(dotted.host(), plain.host());
        let routes = Resolver::builder()
            .environment([("ALL_PROXY", "http://sys.:80")])
            .login(Proxy::parse("http://u:p@sys:80").unwrap())
            .unwrap()
            .build()
            .lookup(&Target::parse("https://example.test/").unwrap())
            .unwrap();
        assert!(matches!(&routes[0], Route::Proxy(p) if p.has_credentials()));
    }

    #[test]
    fn system_settings_come_after_the_environment() {
        let mut s = SystemSettings::new(Origin::Application);
        s.proxies.https = ProxySlot::from(Proxy::parse("http://sys:1").unwrap());
        let build = |vars: &[(&str, &str)]| {
            Resolver::builder()
                .environment(vars.iter().copied())
                .settings(s.clone())
                .login(Proxy::parse("http://u:p@sys:1").unwrap())
                .unwrap()
                .login(Proxy::parse("https://u:p@p:1").unwrap())
                .unwrap()
                .build()
        };
        let target = Target::parse("https://a.x/").unwrap();
        let routes = build(&[]).lookup(&target).unwrap();
        assert!(matches!(&routes[0], Route::Proxy(p) if p.has_credentials()));
        // NO_PROXY covers the system's proxies too.
        let r = build(&[("NO_PROXY", "a.x,10.0.0.0/33")]);
        assert_eq!(r.skipped_bypass_entries(), ["10.0.0.0/33"]);
        assert_eq!(r.skipped_bypass_source(), Some("NO_PROXY"));
        assert_eq!(show(r.lookup(&target)), "direct");
        // Any proxy variable makes the environment decide alone.
        let r = build(&[("HTTP_PROXY", "p:1")]);
        assert_eq!(show(r.lookup(&target)), "direct");
        let r = build(&[("ALL_PROXY", "p:1")]);
        let routes = r.lookup(&target).unwrap();
        assert!(matches!(&routes[0], Route::Proxy(p) if !p.has_credentials()));
    }
    /// Only a search that found nothing goes on to the named script, the manual
    /// proxies and a direct route. One that failed reaches none of them,
    /// whatever is to happen when the named script cannot be reached.
    #[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
    #[test]
    fn a_failed_discovery_has_no_successor() {
        use crate::{PacDiscovery, PacFailureCause, WpadFailure};
        const TEXT: &str = "function FindProxyForURL(u, h) { return 'PROXY named:1'; }";
        let target = Target::parse("https://a.x/").unwrap();
        for policy in [PacFailure::NextSource, PacFailure::Error] {
            for (named, manual, next) in [
                (true, true, "http://named:1"),
                (false, true, "http://manual:1"),
                (false, false, "direct"),
            ] {
                let mut s = SystemSettings::new(Origin::Application);
                s.auto_detect = true;
                s.pac = named.then(|| PacSource::Text(TEXT.into()));
                if manual {
                    s.proxies.https = ProxySlot::from(Proxy::parse("manual:1").unwrap());
                }
                for failed in [false, true] {
                    let failure = failed.then(|| {
                        let why = crate::SettingsProgramFailure::InvalidUtf8;
                        PacFailureCause::Discovery(WpadFailure::Lease(why))
                    });
                    let resolver = Resolver::builder()
                        .environment([("", ""); 0])
                        .settings(s.clone())
                        .pac_failure(policy)
                        .build();
                    resolver.0.engine.searched(failure);
                    let routes = resolver.lookup(&target);
                    if failed {
                        assert!(matches!(
                            routes,
                            Err(Error::PacLookup { discovery: PacDiscovery::Wpad(None), cause })
                                if matches!(
                                    *cause,
                                    PacFailureCause::Discovery(WpadFailure::Lease(_))
                                )
                        ));
                    } else {
                        assert_eq!(show(routes), next);
                    }
                }
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos"), not(feature = "pac")))]
    #[test]
    fn a_script_without_an_engine() {
        let mut s = SystemSettings::new(Origin::Application);
        s.auto_detect = true;
        let target = Target::parse("https://a.x/").unwrap();
        let ask = |s: &SystemSettings| {
            Resolver::builder()
                .environment([("", ""); 0])
                .settings(s.clone())
                .build()
                .lookup(&target)
        };
        assert_eq!(show(ask(&s)), "direct");
        s.pac = Some(PacSource::Location("http://pac.x/p".into()));
        assert!(matches!(ask(&s), Err(Error::MissingEngine)));
    }
}
