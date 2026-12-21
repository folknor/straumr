//! Which routes a target takes.
use crate::{
    Bypass, Dialect, Error, Proxy, ProxyVariable, Result, Route, SystemSettings, Target,
    pac::{Engine, Pac, Source},
};
use std::{
    collections::HashMap,
    ffi::OsString,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Explicit routing that replaces the environment and the system. The values
/// have the syntax of `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
/// `NO_PROXY`. With every field empty all connections are direct. Loopback
/// is not special here: list it in `no_proxy` to keep it direct.
#[derive(Clone, Default)]
pub struct ProxyConfig {
    /// For http and ws.
    pub http: String,
    /// For https and wss.
    pub https: String,
    /// For every scheme without its own proxy.
    pub all: String,
    pub no_proxy: String,
}
impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyConfig(..)")
    }
}

/// What happens when a PAC script named by the system cannot be reached.
/// A script that runs and fails is an error either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacFailure {
    /// Use the manual proxies, or go direct, as browsers do. The usual cause
    /// is a laptop away from the network it was set up for.
    #[default]
    NextSource,
    /// Fail. Choose this where going around the proxy must not happen.
    /// CFNetwork and WinHTTP do not report every reason for a failure.
    Error,
}

/// Proxies by scheme. A value that cannot be read is kept as None so that
/// its targets fail instead of going direct.
#[derive(Default)]
struct Table {
    proxies: HashMap<ProxyVariable, Option<Proxy>>,
    bypass: Bypass,
}
impl Table {
    fn routes(&self, target: &Target) -> Result<Vec<Route>> {
        if self.bypass.matches(target) {
            return Ok(vec![Route::Direct]);
        }
        let selected = self
            .proxies
            .get_key_value(&target.slot())
            .or_else(|| self.proxies.get_key_value(&ProxyVariable::All));
        match selected {
            None => Ok(vec![Route::Direct]),
            Some((_, Some(proxy))) => Ok(vec![Route::Proxy(proxy.clone())]),
            Some((variable, None)) => Err(Error::InvalidEnvironment(*variable)),
        }
    }
}

enum Kind {
    Fixed(Vec<Route>),
    Table(Table),
    /// Given by the application, so a failure is never papered over.
    Pac(Source),
    System(Box<System>),
}
struct System {
    /// `NO_PROXY` holds for the system's proxies too.
    bypass: Bypass,
    given: Option<SystemSettings>,
    #[cfg(all(unix, not(target_os = "macos")))]
    desktop: crate::system::DesktopEnvironment,
    refresh: Option<Duration>,
    read: Mutex<Option<(Instant, Option<SystemSettings>)>>,
    failure: PacFailure,
}
struct Inner {
    clock: Arc<dyn straumr_http::Clock>,
    kind: Kind,
    engine: Engine,
    timeout: Duration,
    logins: Vec<Proxy>,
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
impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Resolver(..)")
    }
}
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
            system: true,
            settings: None,
            refresh: Some(Duration::from_secs(60)),
            failure: PacFailure::default(),
            options: Options::default(),
        }
    }
    pub(crate) fn clock(&self) -> &Arc<dyn straumr_http::Clock> {
        &self.0.clock
    }

    fn plain(kind: Kind) -> Self {
        Options::default().build(kind)
    }
    pub fn direct() -> Self {
        Self::routes(vec![Route::Direct])
    }
    /// The same routes for every target.
    pub fn routes(routes: Vec<Route>) -> Self {
        Self::plain(Kind::Fixed(routes))
    }
    /// Fails when a value cannot be read.
    pub fn explicit(config: &ProxyConfig) -> Result<Self> {
        let mut table = Table::default();
        for (key, value) in [
            (ProxyVariable::Http, &config.http),
            (ProxyVariable::Https, &config.https),
            (ProxyVariable::All, &config.all),
        ] {
            if let Some(proxy) = parse_proxy_setting(Some(value)) {
                table.proxies.insert(key, Some(proxy?));
            }
        }
        table.bypass = Bypass::parse(&config.no_proxy, Dialect::NoProxy);
        table.bypass.loopback = false;
        Ok(Self::plain(Kind::Table(table)))
    }
    /// Ask the PAC script at an `http`, `https` or `file` URL.
    pub fn pac_url(url: &str) -> Self {
        Self::plain(Kind::Pac(Source::Location(url.trim().into())))
    }
    /// Ask this script. It needs the `pac` feature on every system.
    pub fn pac_script(text: &str) -> Self {
        Self::plain(Kind::Pac(Source::Text(text.into())))
    }

    /// The routes to try for a target, in order and never empty.
    ///
    /// This can run programs, fetch a script and resolve names. Keep it off
    /// an async executor. `ProxyConnector` does.
    pub fn lookup(&self, target: &Target) -> Result<Vec<Route>> {
        let inner = &*self.0;
        let mut routes = match &inner.kind {
            Kind::Fixed(routes) => routes.clone(),
            Kind::Table(table) => table.routes(target)?,
            Kind::Pac(source) => match inner.engine.evaluate(source, target)? {
                Pac::Routes(routes) => routes,
                Pac::Unreachable => return Err(Error::Pac("the script cannot be reached")),
            },
            Kind::System(s) if s.bypass.matches(target) => vec![Route::Direct],
            Kind::System(system) => match self.settings()? {
                Some(s) => inner.system(&s, target, system.failure)?,
                None => vec![Route::Direct],
            },
        };
        if routes.is_empty() {
            return Err(Error::Invalid("empty route list"));
        }
        for route in &mut routes {
            if let Route::Proxy(p) = route
                && p.credentials.is_none()
                && let Some(login) = inner
                    .logins
                    .iter()
                    .find(|l| (l.scheme, &l.host, l.port) == (p.scheme, &p.host, p.port))
            {
                p.credentials.clone_from(&login.credentials);
            }
        }
        Ok(routes)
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
        let Kind::System(system) = &self.0.kind else {
            return Ok(None);
        };
        if system.given.is_some() {
            return Ok(system.given.clone());
        }
        let refresh = system.refresh;
        let mut read = system
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*read {
            Some((at, s))
                if refresh
                    .is_none_or(|r| self.0.clock.now().saturating_duration_since(*at) < r) =>
            {
                Ok(s.clone())
            }
            _ => {
                #[cfg(all(unix, not(target_os = "macos")))]
                let s = crate::system::read_posix(self.0.timeout, &system.desktop)?;
                #[cfg(not(all(unix, not(target_os = "macos"))))]
                let s = SystemSettings::read(self.0.timeout)?;
                *read = Some((self.0.clock.now(), s.clone()));
                Ok(s)
            }
        }
    }
}
impl Inner {
    fn system(
        &self,
        s: &SystemSettings,
        target: &Target,
        failure: PacFailure,
    ) -> Result<Vec<Route>> {
        if s.auto_detect {
            // Without an engine there is no discovery, which is the same as
            // finding nothing.
            match self.engine.evaluate(&Source::Detect, target) {
                Ok(Pac::Routes(routes)) => return Ok(routes),
                Ok(Pac::Unreachable) | Err(Error::MissingEngine) => {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::ProxyDiscoveryUnavailable,
                    );
                }
                Err(e) => return Err(e),
            }
        }
        let named = s
            .pac_url
            .clone()
            .map(Source::Location)
            .or(s.pac_script.clone().map(Source::Text));
        if let Some(source) = named {
            match self.engine.evaluate(&source, target)? {
                Pac::Routes(routes) => return Ok(routes),
                Pac::Unreachable if failure == PacFailure::Error => {
                    return Err(Error::Pac("the script cannot be reached"));
                }
                Pac::Unreachable => {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPacFallback);
                }
            }
        }
        s.manual(target)
    }
}

struct Options {
    clock: Arc<dyn straumr_http::Clock>,
    pac_timeout: Duration,
    auto_logon: bool,
    logins: Vec<Proxy>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            clock: Arc::new(straumr_http::SystemClock),
            pac_timeout: Duration::from_secs(3),
            auto_logon: false,
            logins: Vec::new(),
        }
    }
}
impl Options {
    fn build(self, kind: Kind) -> Resolver {
        Resolver(Arc::new(Inner {
            kind,
            clock: self.clock,
            engine: Engine::new(self.pac_timeout, self.auto_logon),
            timeout: self.pac_timeout,
            logins: self.logins,
        }))
    }
}

#[must_use]
pub struct ResolverBuilder {
    environment: Option<Vec<(OsString, OsString)>>,
    system: bool,
    settings: Option<SystemSettings>,
    refresh: Option<Duration>,
    failure: PacFailure,
    options: Options,
}
impl ResolverBuilder {
    /// Supplies the clock for cached system settings.
    pub fn clock(mut self, clock: Arc<dyn straumr_http::Clock>) -> Self {
        self.options.clock = clock;
        self
    }

    /// Use these variables for proxy discovery and desktop selection.
    /// System helper processes inherit the application's environment.
    pub fn environment<K: Into<OsString>, V: Into<OsString>>(
        mut self,
        vars: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        self.environment = Some(
            vars.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        );
        self
    }
    /// Whether to ask the system at all. On by default.
    pub fn system(mut self, system: bool) -> Self {
        self.system = system;
        self
    }
    /// Use these settings where the system's would be read.
    pub fn settings(mut self, settings: SystemSettings) -> Self {
        self.settings = Some(settings);
        self
    }
    /// How long system settings are kept, one minute by default. None keeps
    /// the first reading for good.
    pub fn refresh(mut self, refresh: Option<Duration>) -> Self {
        self.refresh = refresh;
        self
    }
    pub fn pac_failure(mut self, failure: PacFailure) -> Self {
        self.failure = failure;
        self
    }
    /// For each step of getting settings or a script, 3 seconds by default.
    pub fn pac_timeout(mut self, timeout: Duration) -> Self {
        self.options.pac_timeout = timeout;
        self
    }
    /// Let Windows log in as the user to fetch a PAC script. Off by default,
    /// since whoever answers the discovery gets to ask for the login.
    pub fn pac_auto_logon(mut self, allow: bool) -> Self {
        self.options.auto_logon = allow;
        self
    }
    /// The login for a discovered proxy that comes without one. It is used
    /// only where scheme, host and port are those of this proxy.
    pub fn login(mut self, proxy: Proxy) -> Self {
        self.options.logins.push(proxy);
        self
    }
    /// Nothing is read from the system until the first lookup.
    pub fn build(self) -> Resolver {
        let vars = self
            .environment
            .unwrap_or_else(|| std::env::vars_os().collect());
        let table = environment(&vars, cfg!(windows));
        let kind = if !table.proxies.is_empty() || !self.system && self.settings.is_none() {
            Kind::Table(table)
        } else {
            Kind::System(Box::new(System {
                bypass: table.bypass,
                given: self.settings,
                #[cfg(all(unix, not(target_os = "macos")))]
                desktop: crate::system::DesktopEnvironment::from_vars(&vars),
                refresh: self.refresh,
                read: Mutex::new(None),
                failure: self.failure,
            }))
        };
        self.options.build(kind)
    }
}

fn parse_proxy_setting(value: Option<&str>) -> Option<Result<Proxy>> {
    value
        .filter(|value| !value.trim().is_empty())
        .map(Proxy::parse)
}

fn environment(vars: &[(OsString, OsString)], ignore_case: bool) -> Table {
    let get = |name: &str| {
        // An empty variable counts as unset.
        let find = |name: &str| {
            vars.iter()
                .find(|(k, v)| {
                    !v.is_empty()
                        && k.to_str().is_some_and(|k| {
                            k == name || ignore_case && k.eq_ignore_ascii_case(name)
                        })
                })
                .map(|(_, v)| v)
        };
        // A CGI server sets HTTP_PROXY from a Proxy header of the request.
        let cgi = name == "HTTP_PROXY" && vars.iter().any(|(k, _)| k == "REQUEST_METHOD");
        if cgi {
            if ignore_case {
                return None;
            }
            return find("http_proxy");
        }
        find(name).or_else(|| find(&name.to_ascii_lowercase()))
    };
    let mut table = Table::default();
    for (key, name) in [
        (ProxyVariable::Http, "HTTP_PROXY"),
        (ProxyVariable::Https, "HTTPS_PROXY"),
        (ProxyVariable::All, "ALL_PROXY"),
    ] {
        if let Some(value) = get(name) {
            match parse_proxy_setting(value.to_str()) {
                Some(proxy) => {
                    table.proxies.insert(key, proxy.ok());
                }
                None if value.to_str().is_none() => {
                    table.proxies.insert(key, None);
                }
                None => {}
            }
        }
    }
    let list = get("NO_PROXY").map(|v| v.to_string_lossy());
    table.bypass = Bypass::parse(&list.unwrap_or_default(), Dialect::NoProxy);
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, Scheme};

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
            .system(false)
            .build();
        show(r.lookup(&Target::parse(url).unwrap()))
    }
    const BAD: &str = "invalid proxy environment variable HTTPS_PROXY";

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
            // Uppercase first, and an empty value is no value.
            (
                &[("http_proxy", "low:1"), ("HTTP_PROXY", "up:1")],
                "http://a.x/",
                "http://up:1",
            ),
            (
                &[("http_proxy", "low:1"), ("HTTP_PROXY", "")],
                "http://a.x/",
                "http://low:1",
            ),
            (&[("HTTP_PROXY", "  ")], "http://a.x/", "direct"),
            // A request header cannot choose the proxy of a CGI program.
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
                "http://ok:1",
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
        assert!(environment(&windows, true).proxies[&ProxyVariable::Http].is_some());
        assert!(environment(&windows, false).proxies.is_empty());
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
        assert!(Resolver::explicit(&bad).is_err());
    }
    #[test]
    fn system_settings_come_after_the_environment() {
        let mut s = SystemSettings::new(Origin::Application);
        s.set_at("https", "sys", "1", Scheme::Http);
        let build = |vars: &[(&str, &str)]| {
            Resolver::builder()
                .environment(vars.iter().copied())
                .settings(s.clone())
                .login(Proxy::parse("http://u:p@sys:1").unwrap())
                .login(Proxy::parse("https://u:p@p:1").unwrap())
                .build()
        };
        let target = Target::parse("https://a.x/").unwrap();
        let routes = build(&[]).lookup(&target).unwrap();
        assert!(matches!(&routes[0], Route::Proxy(p) if p.has_credentials()));
        // NO_PROXY covers the system's proxies too.
        let r = build(&[("NO_PROXY", "a.x,10.0.0.0/33")]);
        assert_eq!(r.skipped_bypass_entries(), ["10.0.0.0/33"]);
        assert_eq!(show(r.lookup(&target)), "direct");
        // Any proxy variable makes the environment decide alone.
        let r = build(&[("HTTP_PROXY", "p:1")]);
        assert_eq!(show(r.lookup(&target)), "direct");
        let r = build(&[("ALL_PROXY", "p:1")]);
        let routes = r.lookup(&target).unwrap();
        assert!(matches!(&routes[0], Route::Proxy(p) if !p.has_credentials()));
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
        s.pac_url = Some("http://pac.x/p".into());
        assert!(matches!(ask(&s), Err(Error::MissingEngine)));
    }
}
