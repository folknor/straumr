//! Which routes a target takes.
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::model::ProxyBypassList;
use crate::network_change::NetworkChanges;
use crate::pac::Engine;
use crate::proxy::{Proxy, Route};
use crate::routing::{ProxySlot, ProxyVariable, RouteSlot};
use crate::system::SystemSettings;
use crate::target::Target;
use crate::work::{Allowance, Runner};
use futures_lite::future::block_on;
use std::sync::{Arc, Weak};

mod builder;
mod changes;
mod config;
mod inspection;
mod issue;
mod logins;
mod news;
mod plan;
mod snapshot;
mod store;

pub use builder::{DiscoveryTimes, ResolverBuilder, SettingsSource};
pub use config::{ConfigError, ProxyConfig};
pub use issue::{ConfigIssue, ConfigOption};
pub use snapshot::PacFailure;

use builder::Options;
use config::Table;
use plan::Plan;

/// What the selected route plan knows of the system settings.
#[derive(Clone, Debug)]
pub enum SettingsSnapshot {
    /// The plan does not consult the system, including when proxy variables win.
    Unused,
    /// The selected reader found no settings.
    Absent,
    /// Fixed or read settings, including evidence of an unreadable source.
    Present(Arc<SystemSettings>),
}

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
    clock: straumr_base::Shared<dyn straumr_base::time::Clock>,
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
        ResolverBuilder::default()
    }
    pub(crate) fn clock(&self) -> &straumr_base::Shared<dyn straumr_base::time::Clock> {
        &self.0.clock
    }
    pub(crate) fn given_clock(
        &self,
    ) -> Option<&straumr_base::Shared<dyn straumr_base::time::Clock>> {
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

    /// The application decides which notifications matter. Even a change on an
    /// unrelated interface would otherwise evict scripts and remembered routes
    /// for every clone, and the OS cannot observe a custom settings reader.
    ///
    /// Say that the network is another one, as when a VPN goes up or a laptop has moved. Nothing
    /// here watches for that, so without this call what was found out holds until it is too old,
    /// and for good where a lifetime is [`Timeout::Off`](straumr_base::time::Timeout::Off).
    ///
    /// From then on the settings of the system are read again, scripts are searched for, fetched
    /// and loaded again and ask for their names again, failures of all this are forgotten, and so
    /// is which proxies did not answer. An HTTP client with an
    /// `HttpConnector` of this resolver looks up each path again of which it remembers the route, and
    /// its later requests share no dial from before this.
    /// On Windows WinHTTP gets a new session, without what it had kept in this process. This is for every clone, for what
    /// `with_pac_tls` makes, and for each [`ProxyConnector`](crate::ProxyConnector) with one of
    /// them. It is there on every platform and with any features, and does nothing where nothing
    /// is kept. Nothing is read before the next lookup.
    ///
    /// A lookup under way can finish with settings or a script that it already had, and what it
    /// does after that can be on the new network. Work of the resolver that began before the call is
    /// for those who had joined it, and is not kept. So a [`SettingsSource::reader`] can be called while an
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
                .ok_or(crate::error::InvalidInput::EmptyRouteList),
        ))
    }
    /// Reports the first malformed proxy field in http, https, all order.
    pub fn explicit(config: &ProxyConfig) -> std::result::Result<Self, ConfigError> {
        let table = Table::explicit(config)?;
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
    /// [`TlsPolicy::default`](straumr_dial::TlsPolicy) has it, by the roots that are compiled in,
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
    /// [`TlsPolicy::custom`](straumr_dial::TlsPolicy::custom) is told the name of the server and the
    /// protocols to offer, and nothing of how the server was found. What its own errors say is
    /// passed on.
    ///
    /// The result has the settings in common with this resolver, also those that were read
    /// already. If it can come to fetch a script it begins without any, so make it once.
    ///
    /// Windows and macOS fetch scripts themselves and trust what the machine trusts.
    /// [`Self::validate`] tells where the policy is not used.
    #[cfg(feature = "pac")]
    pub fn with_pac_tls(&self, policy: straumr_dial::TlsPolicy) -> Self {
        self.fetching_by(policy, true)
    }

    /// The same, where the application did not ask for it by name, so that it is not told that
    /// this is of no use.
    #[cfg(all(feature = "pac", feature = "system-trust"))]
    pub(crate) fn trusting(&self, policy: straumr_dial::TlsPolicy) -> Self {
        self.fetching_by(policy, self.0.pac_tls)
    }

    /// Where no script is ever fetched the engine stays, with what it knows of those that it
    /// runs.
    #[cfg(feature = "pac")]
    fn fetching_by(&self, policy: straumr_dial::TlsPolicy, pac_tls: bool) -> Self {
        let selection = Arc::clone(&self.0.selection);
        let engine = if selection.plan.web() {
            let clock = selection.clock.clone();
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
        Allowance::new(self.0.clock.clone(), self.0.options.lookup_timeout())
    }

    /// False if all paths of this URL's origin get the same routes. Only a PAC
    /// script can tell them apart, so this asks whether its engine is given the
    /// path. That CFNetwork keeps it from the script is not relied on: each path is
    /// looked up all the same. The answer never changes for a resolver and an origin.
    ///
    /// The fixed script plan is consulted before constructing a target.
    #[cfg(feature = "http-connector")]
    pub(crate) fn path_dependent(
        &self,
        origin: impl FnOnce() -> crate::error::LookupResult<Target>,
    ) -> bool {
        self.0.plan.runs()
            && origin().is_ok_and(|target| {
                target.shows_path() && self.0.plan.for_target(&target).is_some()
            })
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
        let engine = self.0.engine.as_deref();
        match plan {
            Plan::Fixed(routes) => routes.clone().map_err(Error::Invalid),
            Plan::Table(table) => table
                .proxies
                .routes(&table.bypass, table.context, target)
                .map_err(|(_, p)| Error::InvalidEnvironment(p)),
            Plan::Pac(stage) => {
                let stages = std::slice::from_ref(stage);
                snapshot::run(engine, stages, None, target, runner, &mut time).await
            }
            Plan::System(system) => match self.settings_with(system, runner, &mut time).await? {
                None => Ok(vec![Route::Direct]),
                Some(snapshot) if snapshot.excepts(target) => Ok(vec![Route::Direct]),
                Some(snapshot) => {
                    let settings = Some(&*snapshot.settings);
                    snapshot::run(
                        engine,
                        &snapshot.stages,
                        settings,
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
    fn variable_problems(&self) -> impl Iterator<Item = crate::routing::VariableProblem> + '_ {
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
    pub fn skipped_bypass_entries(&self) -> &[crate::bypass::SkippedBypass] {
        match &self.0.plan {
            Plan::Table(table) => table.bypass.skipped(),
            Plan::System(system) => system.bypass.skipped(),
            Plan::Fixed(_) | Plan::Pac(_) => &[],
        }
    }

    /// The system settings in use, read again once they are old enough.
    pub fn settings(&self) -> Result<SettingsSnapshot> {
        let Plan::System(system) = &self.0.plan else {
            return Ok(SettingsSnapshot::Unused);
        };
        self.check_blocking()?;
        let _caller = self.0.callers.enter()?;
        block_on(self.settings_with(system, &Runner::Caller, &mut self.allowance())).map(|s| {
            s.map_or(SettingsSnapshot::Absent, |s| {
                SettingsSnapshot::Present(Arc::clone(&s.settings))
            })
        })
    }
}

#[cfg(test)]
mod tests;
