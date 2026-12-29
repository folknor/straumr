//! Which routes a target takes.
use crate::{
    Bypass, Dialect, Error, ManualProxies, PacSource, Proxy, ProxySlot, Result, Route, RouteSlot,
    SystemSettings, Target,
    auth::ConfiguredLogins,
    pac::{Backend, Engine, Pac, ScriptKind, Source},
    secret::SecretText,
    system::HelperEnvironment,
    work::{Allowance, Flight, Runner},
};
use futures_lite::future::block_on;
use std::{ffi::OsString, fmt, sync::Arc, time::Duration};
use straumr_crypto::Zeroizing;
use straumr_diagnostics::ProxyBypassList;
use straumr_time::Cutoff;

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
    pub field: RouteSlot,
    /// What is wrong with it, without its text.
    pub source: Error,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ProxyConfig.{} names no usable proxy",
            if self.field == RouteSlot::Fallback {
                "all"
            } else {
                self.field.field()
            }
        )
    }
}

impl std::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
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

#[derive(Default, PartialEq, Eq)]
enum TableOrigin {
    Explicit,
    #[default]
    Environment,
}
#[derive(Default)]
struct Table {
    origin: TableOrigin,
    proxies: ManualProxies,
    bypass: Bypass,
}

/// A configured script is checked when its settings arrive. Report its fault
/// only when discovery and bypass have actually selected this stage.
#[derive(Clone, Debug)]
enum Named {
    Location(Option<Source>),
    Text(Option<Source>),
}
impl Named {
    fn location(raw: &str) -> Self {
        Self::Location(
            crate::pac::location(raw, ScriptKind::Location.backend())
                .map(|_| Source::Location(raw.into())),
        )
    }
    fn text(raw: &str) -> Self {
        Self::Text(
            (ScriptKind::Text.backend() != Backend::Portable || crate::pac::inline_fits(raw))
                .then(|| Source::Text(raw.into())),
        )
    }
    fn checked(&self) -> Result<&Source> {
        match self {
            Self::Text(Some(s)) | Self::Location(Some(s)) => Ok(s),
            Self::Text(None) => Err(crate::PacDiscovery::Inline.failure(
                crate::PacFailureCause::Evaluate(crate::ScriptFailure::TooLong),
            )),
            Self::Location(None) => match ScriptKind::Location.backend() {
                Backend::Missing => Err(Error::MissingEngine),
                Backend::Portable => Err(crate::PacDiscovery::Named.failure(
                    crate::PacFailureCause::Fetch(crate::PacFetchFailure::Location),
                )),
                Backend::CfNetwork | Backend::WinHttp => Err(crate::PacDiscovery::Named.failure(
                    crate::PacFailureCause::Native(crate::NativePacFailure::ScriptLocation),
                )),
            },
        }
    }
}
#[derive(Clone)]
struct Snapshot {
    generation: crate::pac::Generation,
    settings: SystemSettings,
    named: Option<std::result::Result<Named, crate::Origin>>,
}
impl Snapshot {
    fn new(settings: SystemSettings) -> Self {
        let named = settings.pac.as_ref().map(|source| match source {
            PacSource::Location(url) => Ok(Named::location(url)),
            PacSource::Text(text) => Ok(Named::text(text)),
            PacSource::Unreadable => Err(settings.origin),
        });
        Self {
            settings,
            named,
            generation: Default::default(),
        }
    }
}
enum Kind {
    Fixed(std::result::Result<Vec<Route>, crate::InvalidInput>),
    Table(Box<Table>),
    /// Given by the application, so a failure is never papered over.
    Pac(Named),
    System(Box<System>),
}
type SettingsReader = dyn Fn(&Cutoff) -> Result<Option<SystemSettings>> + Send + Sync;
type SettingsRead = Flight<Reading>;

use crate::work::{Budget, Retention};
struct Reading {
    retention: Retention,
    result: std::result::Result<Option<Snapshot>, Arc<Error>>,
    ttl: Option<Duration>,
}

fn cache_settings_error(error: &Error, budget: Budget) -> Retention {
    match error {
        Error::SettingsProgram { cause, .. } => cause.says().retention(budget),
        Error::KdeSettings { cause, .. } => cause.says().retention(budget),
        Error::MacOsSettings(cause) | Error::WinHttpSettings(cause) => {
            cause.says().retention(budget)
        }
        Error::SystemRead(inner) => cache_settings_error(inner, budget),
        // A custom reader can return any other error.
        _ => Retention::Keep,
    }
}

struct System {
    /// `NO_PROXY` holds for the system's proxies too.
    bypass: Bypass,
    source: Settings,
}

enum Settings {
    Fixed(Box<Snapshot>),
    Live {
        reader: Arc<SettingsReader>,
        read: crate::locks::SettingsLock<Arc<SettingsRead>>,
        news: Arc<News>,
    },
}
impl System {
    fn given(&self) -> Option<&SystemSettings> {
        match &self.source {
            Settings::Fixed(s) => Some(&s.settings),
            Settings::Live { .. } => None,
        }
    }
}

// The union of the scripts a selection can reach. Live settings may name
// different kinds at each refresh and must never be sampled for pooling.
#[derive(Default)]
struct Scripts {
    runs: bool,
    missing: bool,
    portable: bool,
    web: bool,
    helpers: bool,
    auto_logon: bool,
    fallback: bool,
}
impl Scripts {
    fn add(&mut self, kind: ScriptKind, web: bool, system: bool) {
        let backend = kind.backend();
        self.missing |= backend == Backend::Missing;
        self.runs |= backend != Backend::Missing;
        self.portable |= backend == Backend::Portable;
        self.web |= backend == Backend::Portable && web;
        self.helpers |= backend == Backend::Portable && kind == ScriptKind::Detect;
        self.auto_logon |= backend == Backend::WinHttp;
        self.fallback |= system
            && kind == ScriptKind::Location
            && match backend {
                Backend::Missing => false,
                Backend::Portable => web,
                Backend::WinHttp | Backend::CfNetwork => true,
            };
    }
    fn location(&mut self, url: &str, system: bool) {
        let web = crate::pac::location(url, ScriptKind::Location.backend())
            .is_some_and(|url| matches!(url.scheme(), "http" | "https"));
        self.add(ScriptKind::Location, web, system);
    }
    fn settings(settings: &SystemSettings) -> Self {
        let mut plan = Self::default();
        if settings.auto_detect {
            plan.add(ScriptKind::Detect, true, true);
        }
        match &settings.pac {
            Some(PacSource::Location(url)) => plan.location(url, true),
            Some(PacSource::Text(_)) => plan.add(ScriptKind::Text, false, true),
            Some(PacSource::Unreadable) | None => {}
        }
        plan
    }
    fn for_kind(kind: &Kind) -> Self {
        let mut plan = Self::default();
        match kind {
            Kind::Fixed(_) | Kind::Table(_) => {}
            Kind::Pac(Named::Location(location)) => {
                let web=location.as_ref().is_some_and(|s| matches!(s,Source::Location(url) if crate::pac::location(url,ScriptKind::Location.backend()).is_some_and(|u|matches!(u.scheme(),"http"|"https"))));
                plan.add(ScriptKind::Location, web, false);
            }
            Kind::Pac(Named::Text(_)) => plan.add(ScriptKind::Text, false, false),
            Kind::System(system) => {
                if let Some(settings) = system.given() {
                    return Self::settings(settings);
                }
                for kind in [ScriptKind::Location, ScriptKind::Detect, ScriptKind::Text] {
                    plan.add(kind, kind != ScriptKind::Text, true);
                }
                // No specific script has been requested yet.
                plan.missing = false;
            }
        }
        plan
    }
}
mod inspection;
mod news;

impl Error {
    /// Safe classification used by the live settings observer. An application
    /// reader's unrecognized errors are reported as Other.
    pub fn settings_summary(
        &self,
    ) -> (
        straumr_diagnostics::ProxySettingsOrigin,
        straumr_diagnostics::ProxySettingsFailure,
    ) {
        news::failure(self)
    }
}
pub use inspection::{ConfigIssue, ConfigOption};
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
    /// Of the caches, which outlive every lookup and are filled on threads
    /// of their own.
    clock: Arc<dyn straumr_time::Clock>,
    options: Options,
    kind: Kind,
    scripts: Scripts,
    callers: crate::work::Callers,
    apart: Runner,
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
    pub(crate) fn clock(&self) -> &Arc<dyn straumr_time::Clock> {
        &self.0.clock
    }
    pub(crate) fn given_clock(&self) -> Option<&Arc<dyn straumr_time::Clock>> {
        self.0.options.clock.as_ref()
    }

    fn plain(kind: Kind) -> Self {
        Options::default().build(kind)
    }
    /// Forget portable scripts, their DNS results, failed loads and negative
    /// discovery answers across clones, including entries with infinite TTL.
    /// Call on a network change. Existing callers can finish on their old
    /// flights. Native engines and desktop settings have independent caches.
    #[cfg(all(feature = "pac", not(target_os = "macos")))]
    pub fn invalidate_network(&self) {
        self.0.engine.invalidate();
    }

    pub fn direct() -> Self {
        Self::routes(vec![Route::Direct])
    }
    /// The same routes for every target. An empty plan fails closed at lookup
    /// and is reported by [`Self::validate`] before any connection is needed.
    pub fn routes(routes: Vec<Route>) -> Self {
        Self::plain(Kind::Fixed(
            (!routes.is_empty())
                .then_some(routes)
                .ok_or(crate::InvalidInput::EmptyRouteList),
        ))
    }
    /// Reports the first malformed proxy field in http, https, all order.
    pub fn explicit(config: &ProxyConfig) -> std::result::Result<Self, ConfigError> {
        let mut table = Table {
            origin: TableOrigin::Explicit,
            ..Table::default()
        };
        for &key in RouteSlot::ALL {
            let Some((_, value)) = key.explicit(config) else {
                continue;
            };
            let proxy =
                parse_proxy_setting(value).map_err(|source| ConfigError { field: key, source })?;
            table.proxies.set(key, proxy);
        }
        table.bypass = Bypass::parse(&config.no_proxy, Dialect::NoProxy);
        table.bypass.report_skipped(ProxyBypassList::Config);
        Ok(Self::plain(Kind::Table(Box::new(table))))
    }
    /// Ask the PAC script at an `http`, `https` or `file` URL.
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
        let engine = if selection.scripts.web {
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
    /// If a connector has begun one, this thread waits for it. That work has a
    /// thread of its own and is never queued in a pool of the application.
    pub fn lookup(&self, target: &Target) -> Result<Vec<Route>> {
        block_on(self.lookup_with(target, &Runner::Caller))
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
            && self.0.scripts.runs
            && Target::of_origin(url).is_ok_and(|target| self.0.may_ask_script(&target))
    }

    /// Whether a proxy with TLS is configured here. One that the system's settings or a
    /// script name is not known before a lookup.
    pub(crate) fn names_https_proxy(&self) -> bool {
        let secure = |proxy: &Proxy| proxy.scheme().secure();
        let manual = |proxies: &ManualProxies| {
            RouteSlot::ALL.iter().map(|&key| proxies.get(key)).any(
                |slot| matches!(slot, ProxySlot::Set(list) if list.as_slice().iter().any(secure)),
            )
        };
        match &self.0.kind {
            Kind::Fixed(routes) => routes
                .iter()
                .flatten()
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
            Kind::Fixed(routes) => routes.clone().map_err(Error::Invalid)?,
            Kind::Table(table) => table.proxies.routes(
                &table.bypass,
                if table.origin == TableOrigin::Explicit {
                    crate::bypass::Context::Explicit
                } else {
                    crate::bypass::Context::Standalone
                },
                target,
                |_, failure| match failure {
                    crate::SlotFailure::Variable(problem) => Error::InvalidEnvironment(problem),
                    _ => Error::Internal(crate::Invariant::TableOrigin),
                },
            )?,
            Kind::Pac(named) => inner
                .named(named, target, runner, &mut time)
                .await?
                .map_err(|(source, why, _)| {
                    source.failure(crate::PacFailureCause::Unreachable(why))
                })?,
            Kind::System(s) if s.bypass.matches(target) => vec![Route::Direct],
            Kind::System(_) => match self.settings_with(runner, &mut time).await? {
                Some(s) => {
                    let failure = inner.options.failure.unwrap_or_default();
                    inner.system(s, target, failure, runner, &mut time).await?
                }
                None => vec![Route::Direct],
            },
        };
        debug_assert!(!routes.is_empty());
        Ok(routes)
    }
    /// Proxy variables with invalid values, in HTTP, HTTPS, and ALL order.
    /// Reports only the selected variable for each slot, according to
    /// the same precedence as lookup. Values are never returned.
    pub fn invalid_environment_variables(&self) -> impl Iterator<Item = ProxyVariable> + '_ {
        self.variable_problems().map(|p| p.variable)
    }
    fn variable_problems(&self) -> impl Iterator<Item = crate::VariableProblem> + '_ {
        RouteSlot::ALL.iter().filter_map(|&slot| {
            let Kind::Table(table) = &self.0.kind else {
                return None;
            };
            match table.proxies.get(slot) {
                ProxySlot::Invalid(crate::SlotFailure::Variable(problem)) => Some(*problem),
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
        match &self.0.kind {
            Kind::Table(table) if table.origin == TableOrigin::Explicit => {
                Some(ProxyBypassList::Config)
            }
            _ => Some(ProxyBypassList::Environment),
        }
    }

    /// Entries ignored while parsing the explicit or environment bypass list.
    /// The entries may contain private host names.
    pub fn skipped_bypass_entries(&self) -> &[crate::SkippedBypass] {
        match &self.0.kind {
            Kind::Table(table) => table.bypass.skipped(),
            Kind::System(system) => system.bypass.skipped(),
            Kind::Fixed(_) | Kind::Pac(_) => &[],
        }
    }

    /// The system settings in use, read again once they are old enough.
    pub fn settings(&self) -> Result<Option<SystemSettings>> {
        let _caller = self.0.callers.enter()?;
        block_on(self.settings_with(&Runner::Caller, &mut self.allowance()))
            .map(|s| s.map(|s| s.settings))
    }

    async fn settings_with(
        &self,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Option<Snapshot>> {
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
            let now = straumr_time::now(self.0.clock.as_ref());
            let mut read = read.lock();
            if read.done().is_some_and(|(at, reading)| {
                reading.retention == Retention::Retry
                    || reading
                        .ttl
                        .is_some_and(|ttl| now.saturating_duration_since(at) >= ttl)
            }) {
                expired = Some(std::mem::take(&mut *read));
            }
            Arc::clone(&read)
        };
        drop(expired);
        let budget = time.available();
        let refresh = self.0.options.refresh();
        let failure_ttl = self.0.options.failure_ttl();
        let (seen, told) = (Arc::clone(news), Arc::clone(news));
        let work = move |end: &Cutoff| {
            let (result, events) = straumr_diagnostics::gather(|| {
                reader(end).map(|s| s.map(Snapshot::new)).map_err(Arc::new)
            });
            let (retention, ttl) = match &result {
                Ok(_) => (Retention::Keep, straumr_time::limit(refresh)),
                Err(error) => (
                    cache_settings_error(error, budget),
                    Some(refresh.min(failure_ttl)),
                ),
            };
            (
                Reading {
                    result,
                    retention,
                    ttl,
                },
                events,
            )
        };
        // They go out in the order of the reads, with what there is to say of the result.
        let keep = move |reading: &Reading, events| {
            let result = reading.result.as_ref();
            seen.read(
                events,
                result
                    .map(|s| s.as_ref().map(|s| &s.settings))
                    .map_err(|e| &**e),
            )
        };
        let read = entry.join_then(runner, time, work, keep, move |read| told.deliver(read));
        match &read
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::QuotaExceeded {
                    Error::LookupCapacity
                } else {
                    Error::SettingsThread(e)
                }
            })?
            .result
        {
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
            Kind::System(system) => !system.bypass.matches(target),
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
        debug_assert!(
            source.kind().backend() == Backend::Missing
                || (self.scripts.runs && self.may_ask_script(target)),
            "{target:?}"
        );
        self.engine.evaluate(source, target, runner, time).await
    }
    /// The routes of a script that somebody named, or why there is no way to it.
    async fn named(
        &self,
        named: &Named,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<
        std::result::Result<
            Vec<Route>,
            (
                crate::PacDiscovery,
                crate::PacUnreachable,
                crate::pac::Generation,
            ),
        >,
    > {
        let source = named.checked()?;
        match self.ask(source, target, runner, time).await? {
            Pac::Routes(routes) => Ok(Ok(routes)),
            Pac::Unreachable(why, generation) => Ok(Err((source.discovery(), why, generation))),
            #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
            Pac::Absent(_) => Err(Error::Internal(crate::Invariant::NamedSearch)),
        }
    }
    /// Preserve why the network supplied no routes until the fallback is known.
    async fn detected(
        &self,
        settings: &SystemSettings,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        #[cfg(target_os = "macos")]
        let source = match &settings.apple_discovery {
            None => Source::Detect,
            Some(Ok(url)) => Source::Apple(url.clone()),
            Some(Err(())) => {
                return Err(Source::Detect.native_failure(crate::NativePacFailure::ScriptLocation));
            }
        };
        #[cfg(not(target_os = "macos"))]
        let source = {
            let _ = settings;
            Source::Detect
        };
        self.ask(&source, target, runner, time).await
    }
    async fn system(
        &self,
        Snapshot {
            settings: s,
            named,
            generation,
        }: Snapshot,
        target: &Target,
        failure: PacFailure,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Vec<Route>> {
        use straumr_diagnostics::{
            DiscoveryAction as Action, DiscoveryCause as Why, DiscoveryStage as Stage,
        };
        let origin = Some(s.origin.into());
        if s.auto_detect {
            let action = if named.is_some() {
                Action::TryNamed
            } else {
                Action::UseManualSettings
            };
            match self.detected(&s, target, runner, time).await {
                Ok(Pac::Routes(routes)) => return Ok(routes),
                Err(Error::MissingEngine) => {
                    generation.tell(origin, Stage::Automatic, None, Why::MissingEngine, action)
                }
                Ok(Pac::Unreachable(why, load)) => load.tell(
                    origin,
                    Stage::Automatic,
                    None,
                    crate::pac::unreachable_cause(&why),
                    action,
                ),
                #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
                Ok(Pac::Absent(load)) => match load.missed {
                    Some((stage, index)) => {
                        load.tell(origin, stage, Some(index), Why::Unreachable, action)
                    }
                    None => load.tell(origin, Stage::Automatic, None, Why::Empty, action),
                },
                Err(e) => return Err(e),
            }
        }
        if let Some(named) = named {
            let named = named.map_err(|origin| {
                Error::InvalidSystemSettings(crate::SystemProblem::new(
                    origin,
                    crate::SettingField::Pac,
                ))
            })?;
            match self.named(&named, target, runner, time).await? {
                Ok(routes) => return Ok(routes),
                Err((source, why, _)) if failure == PacFailure::Error => {
                    return Err(source.failure(crate::PacFailureCause::Unreachable(why)));
                }
                Err((_, why, load)) => load.tell(
                    origin,
                    Stage::Named,
                    None,
                    crate::pac::unreachable_cause(&why),
                    Action::UseManualSettings,
                ),
            }
        }
        // The environment bypass was already applied, including its
        // loopback policy. Only explicit system exceptions remain.
        s.manual_in(target, crate::bypass::Context::AlreadyApplied)
    }
}

#[derive(Default)]
struct Options {
    desktop_issues: Vec<crate::DesktopIssue>,
    requested_source: Option<SourceKind>,
    refresh: Option<Duration>,
    failure_ttl: Option<Duration>,
    failure: Option<PacFailure>,
    clock: Option<Arc<dyn straumr_time::Clock>>,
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
    fn refresh(&self) -> Duration {
        self.refresh.unwrap_or(crate::tuning::SETTINGS_REFRESH)
    }
    fn failure_ttl(&self) -> Duration {
        self.failure_ttl
            .unwrap_or(crate::tuning::SETTINGS_FAILURE_TTL)
    }
    fn build(mut self, kind: Kind) -> Resolver {
        let scripts = Scripts::for_kind(&kind);
        let desktop = self.requested_source.unwrap_or(SourceKind::Desktop) == SourceKind::Desktop
            && matches!(&kind, Kind::System(system) if system.given().is_none());
        if !(desktop || scripts.helpers) {
            self.helpers.discard();
        }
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
                scripts,
                kind,
                callers: Default::default(),
                apart: Runner::apart(),
                clock,
                options: self,
            }),
        }))
    }
    fn engine(
        &self,
        #[cfg(feature = "pac")] clock: Arc<dyn straumr_time::Clock>,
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
/// Effective times for settings and script discovery.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct DiscoveryTimes {
    pub lookup_timeout: Duration,
    pub refresh: Duration,
    pub failure_ttl: Duration,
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
    /// block the thread that asked, so a clock whose timers need that thread
    /// will not do.
    pub fn clock(mut self, clock: Arc<dyn straumr_time::Clock>) -> Self {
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
        self.source = source.into();
        self.options.requested_source = Some(self.source.kind());
        self
    }

    /// How long successful settings reads are kept, one minute by default.
    /// [`Duration::MAX`] keeps the first successful reading. Failed reads are
    /// retried after at most 30 seconds by default.
    pub fn refresh(mut self, refresh: Duration) -> Self {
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
    /// Use only this script, with the selected clock, login defaults and budgets.
    /// Environment bypass and system fallback do not apply.
    pub fn pac_url(self, url: &str) -> Resolver {
        self.options.build(Kind::Pac(Named::location(url.trim())))
    }

    /// Use only this inline script with the selected runtime options.
    pub fn pac_script(self, text: &str) -> Resolver {
        self.options.build(Kind::Pac(Named::text(text)))
    }

    /// Nothing is read from the system until the first lookup.
    pub fn build(mut self) -> Resolver {
        let session = EnvironmentSnapshot::process();
        #[cfg(all(unix, not(target_os = "macos")))]
        if !self.options.helpers.is_pinned() {
            self.options.helpers = HelperEnvironment::session(&session);
        }
        let vars = self.environment.map_or(session, |vars| {
            EnvironmentSnapshot::new(vars, cfg!(windows))
        });
        let table = environment(&vars);
        table.bypass.report_skipped(ProxyBypassList::Environment);
        let kind = if !table.proxies.is_empty() || matches!(self.source, SettingsSource::Disabled) {
            Kind::Table(Box::new(table))
        } else {
            let live = |reader| Settings::Live {
                reader,
                read: crate::locks::SettingsLock::default(),
                news: Arc::default(),
            };
            let source = match self.source {
                SettingsSource::Disabled => unreachable!("handled with the environment"),
                SettingsSource::Fixed(s) => {
                    let list = ProxyBypassList::System(s.origin.into());
                    s.bypass.report_skipped(list);
                    Settings::Fixed(Box::new(Snapshot::new(*s)))
                }
                SettingsSource::Reader(reader) => live(reader),
                SettingsSource::Desktop => {
                    #[cfg(all(unix, not(target_os = "macos")))]
                    {
                        let desktop = crate::system::DesktopEnvironment::from_snapshot(vars);
                        self.options.desktop_issues = desktop.issues.clone();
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

    fn proxy(&self, name: &str) -> Option<&(OsString, Zeroizing<Vec<u8>>)> {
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

fn environment(vars: &EnvironmentSnapshot) -> Table {
    let get = |name: &str| vars.proxy(name);
    let mut table = Table::default();
    for &slot in RouteSlot::ALL {
        let Some(variable) = slot.variable() else {
            continue;
        };
        if let Some((key, value)) = get(variable) {
            let proxy = std::str::from_utf8(value)
                .map_err(|_| crate::SettingCause::Encoding)
                .and_then(|value| parse_proxy_setting(value).map_err(Into::into))
                .unwrap_or_else(|cause| {
                    let name = key.to_str().expect("matched ASCII key");
                    let variable =
                        ProxyVariable::matched(slot, name).expect("matched environment variable");
                    ProxySlot::Invalid(crate::SlotFailure::Variable(crate::VariableProblem {
                        variable,
                        slot,
                        cause,
                    }))
                });
            table.proxies.set(slot, proxy);
        }
    }
    let list = get("NO_PROXY").map(|(_, v)| String::from_utf8_lossy(v));
    table.bypass = Bypass::parse(&list.unwrap_or_default(), Dialect::NoProxy);
    table
}

#[cfg(test)]
mod tests;
