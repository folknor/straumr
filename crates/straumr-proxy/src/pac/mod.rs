//! PAC scripts. Windows and macOS find, fetch and run them natively, macOS also
//! one that is given as text. Everything else needs the `pac` feature.
use crate::proxy::Vocabulary;
use crate::{
    Error, PacFailureCause, Proxy, Result, Route, Scheme, Target,
    system::HelperEnvironment,
    work::{Allowance, Runner},
};
use std::{sync::Arc, time::Duration};

#[cfg(feature = "pac")]
mod script;
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
mod wpad;
#[cfg(feature = "pac")]
pub use script::{PacInputs, PacNameFailure, PacScript};

use straumr_diagnostics::{DiscoveryAction, DiscoveryCause, DiscoveryStage, ProxySettingsOrigin};

/// Clones of the same cache result share one notice. Never hold a lock
/// across delivery, since a listener may repeat this lookup.
#[derive(Clone, Debug, Default)]
pub(crate) struct Generation {
    told: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
    pub(crate) missed: Option<(DiscoveryStage, usize)>,
}
impl Generation {
    /// Native engines evaluate per target and supply no shared cache entry.
    /// Use the settings snapshot's notice for this stage. Portable loads
    /// can expire independently of settings and own their notice.
    pub(crate) fn for_failure<'a>(
        &'a self,
        why: &crate::PacUnreachable,
        load: &'a Self,
    ) -> &'a Self {
        match why {
            #[cfg(feature = "pac")]
            crate::PacUnreachable::Http(_) => load,
            crate::PacUnreachable::WinHttp(_) | crate::PacUnreachable::CfNetwork { .. } => {
                let _ = load;
                self
            }
        }
    }

    pub(crate) fn tell(
        &self,
        origin: Option<ProxySettingsOrigin>,
        stage: DiscoveryStage,
        candidate: Option<usize>,
        cause: DiscoveryCause,
        action: DiscoveryAction,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST: AtomicU64 = AtomicU64::new(0);
        if !self.told.swap(true, Ordering::Relaxed) {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyDiscovery {
                generation: straumr_diagnostics::allocate(&LAST),
                origin,
                stage,
                candidate,
                cause,
                action
            });
        }
    }
}

pub(crate) fn unreachable_cause(
    why: &crate::PacUnreachable,
    stage: DiscoveryStage,
) -> DiscoveryCause {
    match why {
        #[cfg(feature = "pac")]
        crate::PacUnreachable::Http(_) => DiscoveryCause::Unreachable,
        // ERROR_WINHTTP_AUTODETECTION_FAILED identifies an empty search.
        // A download failure can also mean a named server answered with 404.
        crate::PacUnreachable::WinHttp(12180) if stage == DiscoveryStage::Automatic => {
            DiscoveryCause::Empty
        }
        crate::PacUnreachable::WinHttp(_) => DiscoveryCause::WinHttp,
        crate::PacUnreachable::CfNetwork { .. } => DiscoveryCause::CfNetwork,
    }
}

#[test]
fn native_notices_follow_the_snapshot_and_stage() {
    let why = crate::PacUnreachable::WinHttp(12180);
    let automatic = DiscoveryStage::Automatic;
    let named = DiscoveryStage::Named;
    assert_eq!(unreachable_cause(&why, automatic), DiscoveryCause::Empty);
    assert_eq!(unreachable_cause(&why, named), DiscoveryCause::WinHttp);
    let first = Generation::default();
    let script = Generation::default();
    let (_, events) = straumr_diagnostics::gather(|| {
        for (notice, stage) in [(&first, automatic), (&script, named), (&first, automatic)] {
            notice.for_failure(&why, &Generation::default()).tell(
                None,
                stage,
                None,
                unreachable_cause(&why, stage),
                DiscoveryAction::UseManualSettings,
            );
        }
    });
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].level(), straumr_diagnostics::Level::Debug);
    assert_eq!(events[1].level(), straumr_diagnostics::Level::Warn);
}

#[test]
fn a_cached_search_reports_once_and_a_fresh_one_again() {
    use straumr_diagnostics::{Level, gather};
    let first = Generation::default();
    let (_, events) = gather(|| {
        for (generation, why) in [
            (first.clone(), DiscoveryCause::Empty),
            (first, DiscoveryCause::Empty),
            (Generation::default(), DiscoveryCause::MissingEngine),
        ] {
            generation.tell(
                Some(ProxySettingsOrigin::Application),
                DiscoveryStage::Automatic,
                None,
                why,
                DiscoveryAction::UseManualSettings,
            );
        }
    });
    let events = events.to_vec();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].level(), Level::Debug);
    assert_eq!(events[1].level(), Level::Warn);
}

/// What came of asking a script.
#[derive(Debug)]
#[cfg_attr(
    not(any(test, windows, target_os = "macos", feature = "pac")),
    expect(
        dead_code,
        reason = "No PAC backend constructs these outcomes on this target"
    )
)]
pub(crate) enum Pac {
    Routes(Vec<Route>),
    /// A search of this crate's own that came to no script.
    #[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
    Absent(Generation),
    /// There is no way to the server of the script. Where the engine of the system
    /// searches, that is also how it says that there is none on this network.
    Unreachable(crate::PacUnreachable, Generation),
}

/// Read what `FindProxyForURL` returned. An empty answer means direct. Entries
/// that cannot be used are passed over, but an answer is an error when nothing
/// is left or when passing over them would make it start with a direct route.
/// Only the first 32 usable routes share the connection budget.
pub fn parse_pac_result(text: &str) -> Result<Vec<Route>> {
    decode_pac_result(text).map(PacAnswer::into_routes)
}

/// A rejected entry without the script's text or endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacRejection {
    Unsupported,
    Endpoint,
    Port,
}

/// A successful answer always has routes. Counts and zero-based positions
/// cover the inspected prefix only. One lookahead determines truncation.
#[derive(Debug)]
pub struct PacAnswer {
    routes: Vec<Route>,
    pub skipped: usize,
    pub first_rejected: Option<(usize, PacRejection)>,
    pub truncated: bool,
}
impl PacAnswer {
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }
    pub fn into_routes(self) -> Vec<Route> {
        self.routes
    }
}

pub fn decode_pac_result(text: &str) -> Result<PacAnswer> {
    if text.trim().is_empty() {
        return collect([Ok(Route::Direct)]);
    }
    collect(
        text.split(';')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(parse_entry),
    )
}

pub(crate) type Entry = std::result::Result<Route, PacRejection>;
pub(crate) fn collect(entries: impl IntoIterator<Item = Entry>) -> Result<PacAnswer> {
    const UNUSABLE: Error = Error::Script(crate::ScriptFailure::UnusableAnswer);
    let mut answer = PacAnswer {
        routes: Vec::new(),
        skipped: 0,
        first_rejected: None,
        truncated: false,
    };
    let mut entries = entries.into_iter().enumerate();
    while let Some((index, entry)) = entries.next() {
        match entry {
            Err(why) => {
                answer.skipped += 1;
                answer.first_rejected.get_or_insert((index, why));
            }
            Ok(Route::Direct) if answer.skipped != 0 && answer.routes.is_empty() => {
                return Err(UNUSABLE);
            }
            Ok(route) => {
                answer.routes.push(route);
                if answer.routes.len() == crate::tuning::PAC_ROUTES {
                    answer.truncated = entries.next().is_some();
                    break;
                }
            }
        }
    }
    if answer.routes.is_empty() {
        return Err(UNUSABLE);
    }
    Ok(answer)
}

pub(crate) fn endpoint(scheme: Scheme, host: &str, port: Option<u16>) -> Entry {
    Proxy::new(scheme, host, port.unwrap_or_else(|| scheme.default_port()))
        .map(Route::Proxy)
        .map_err(|_| PacRejection::Endpoint)
}
fn parse_entry(entry: &str) -> Entry {
    let (word, place) = entry
        .split_once(char::is_whitespace)
        .map_or((entry, ""), |(w, p)| (w, p.trim()));
    if word.eq_ignore_ascii_case("direct") {
        return place
            .is_empty()
            .then_some(Route::Direct)
            .ok_or(PacRejection::Endpoint);
    }
    let scheme = Scheme::from_vocabulary(word, Vocabulary::Pac).ok_or(PacRejection::Unsupported)?;
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']');
    if place.len() > crate::tuning::PAC_PLACE_BYTES || !place.chars().all(allowed) {
        return Err(PacRejection::Endpoint);
    }
    let (host, port) = crate::host::split_port(place).ok_or(PacRejection::Port)?;
    endpoint(scheme, host, port)
}

#[test]
fn skipped_answers_preserve_order_and_stop_at_capacity() {
    let answer = decode_pac_result(&format!(
        "PROXY a;PROXY b:0;bad;{}",
        "DIRECT;".repeat(crate::tuning::PAC_ROUTES)
    ))
    .unwrap();
    assert_eq!(answer.skipped, 2);
    assert_eq!(answer.first_rejected, Some((1, PacRejection::Port)));
    assert!(answer.truncated);
    assert_eq!(
        answer.routes()[0],
        Route::Proxy(Proxy::new(Scheme::Http, "a", 80).unwrap())
    );
    assert!(decode_pac_result(" ; ").is_err());
    assert!(decode_pac_result("PROXY b:0; DIRECT").is_err());
    assert!(endpoint(Scheme::Http, "a", Some(0)).is_err());
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptKind {
    Text,
    Location,
    Detect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    Missing,
    Portable,
    WinHttp,
    CfNetwork,
}
impl ScriptKind {
    pub fn backend(self) -> Backend {
        self.select(
            cfg!(target_os = "macos"),
            cfg!(windows),
            cfg!(feature = "pac"),
        )
    }

    pub(crate) fn select(self, apple: bool, windows: bool, portable: bool) -> Backend {
        match self {
            _ if apple => Backend::CfNetwork,
            Self::Location | Self::Detect if windows => Backend::WinHttp,
            _ if portable => Backend::Portable,
            _ => Backend::Missing,
        }
    }
}

/// Whether a URL parser reads the text as it stands. It drops blanks and controls at the ends,
/// and tabs and line breaks anywhere, while WinHTTP and CFNetwork receive the original string.
fn clean_location(raw: &str) -> bool {
    !raw.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// The URL of a script, by one rule for every platform and any set of features. A login in it is
/// refused everywhere, though WinHTTP and CFNetwork are not known to refuse one: the portable
/// engine sends none, and a setting must not come to mean something else with a feature that
/// another crate turns on.
pub(crate) fn location(raw: &str, backend: Backend) -> Option<url::Url> {
    if !clean_location(raw) {
        return None;
    }
    let url = url::Url::parse(raw).ok()?;
    let native = matches!(backend, Backend::WinHttp | Backend::CfNetwork);
    match url.scheme() {
        "file" if native || url.to_file_path().is_ok() => Some(url),
        "http" | "https" if url.has_host() => {
            if !url.username().is_empty() || url.password().is_some() {
                return None;
            }
            #[cfg(feature = "http-connector")]
            if !native {
                straumr_http::OriginHost::from_url(url.clone()).ok()?;
            }
            Some(url)
        }
        _ => None,
    }
}

pub(crate) fn inline_fits(text: &str) -> bool {
    #[cfg(feature = "pac")]
    {
        text.len() <= crate::tuning::pac::SCRIPT_BYTES
    }
    #[cfg(not(feature = "pac"))]
    {
        let _ = text;
        true
    }
}

/// A place to get a script from.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    #[cfg(target_os = "macos")]
    Apple(String),
    Detect,
    Location(String),
    Text(String),
}

/// As [`PacSource`](crate::PacSource) has it: a location can hold a login.
impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            #[cfg(target_os = "macos")]
            Self::Apple(_) => "Apple(..)",
            Self::Detect => "Detect",
            Self::Location(_) => "Location(..)",
            Self::Text(_) => "Text(..)",
        })
    }
}

impl Source {
    pub fn kind(&self) -> ScriptKind {
        match self {
            Self::Text(_) => ScriptKind::Text,
            Self::Location(_) => ScriptKind::Location,
            #[cfg(target_os = "macos")]
            Self::Apple(_) => ScriptKind::Detect,
            Self::Detect => ScriptKind::Detect,
        }
    }

    pub(crate) fn failure(&self, cause: impl Into<Arc<PacFailureCause>>) -> Error {
        self.discovery().failure(cause)
    }

    pub(crate) fn discovery(&self) -> crate::PacDiscovery {
        match self {
            Self::Location(_) => crate::PacDiscovery::Named,
            Self::Text(_) => crate::PacDiscovery::Inline,
            #[cfg(target_os = "macos")]
            Self::Apple(_) => crate::PacDiscovery::Wpad(None),
            Self::Detect => crate::PacDiscovery::Wpad(None),
        }
    }
}
impl crate::PacDiscovery {
    pub(crate) fn failure(self, cause: impl Into<Arc<PacFailureCause>>) -> Error {
        Error::PacLookup {
            discovery: self,
            cause: cause.into(),
        }
    }
}
impl Source {
    #[cfg(any(windows, target_os = "macos", test))]
    pub(crate) fn native_failure(&self, why: crate::NativePacFailure) -> Error {
        self.failure(crate::PacFailureCause::Native(why))
    }

    /// The engine of the system was not asked, for want of a thread.
    #[cfg(any(windows, target_os = "macos"))]
    fn no_thread(&self, error: std::io::Error) -> Error {
        let why = crate::WorkerFailure::Start(error);
        self.native_failure(crate::NativePacFailure::Worker(why))
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn native_error(&self, error: Error) -> Error {
        match error {
            // The native engine ran the script; its answer was unusable.
            Error::Script(why) => self.failure(crate::PacFailureCause::Evaluate(why)),
            other => other,
        }
    }
}

pub(crate) struct Engine {
    #[cfg(windows)]
    session: std::sync::OnceLock<crate::system::winhttp::Session>,
    #[cfg(windows)]
    timeout: Duration,
    #[cfg(windows)]
    auto_logon: bool,
    #[cfg(all(feature = "pac", not(target_os = "macos")))]
    scripts: script::cache::Cache,
}
impl Engine {
    pub fn new(
        timeout: Duration,
        auto_logon: bool,
        #[cfg(feature = "pac")] clock: std::sync::Arc<dyn straumr_time::Clock>,
        #[cfg(feature = "pac")] tuning: crate::PacTuning,
        #[cfg(feature = "pac")] tls: crate::TlsPolicy,
        helpers: &HelperEnvironment,
    ) -> Self {
        let _ = (timeout, auto_logon, helpers);
        #[cfg(all(feature = "pac", target_os = "macos"))]
        let _ = (clock, tuning, tls);
        Self {
            #[cfg(windows)]
            session: std::sync::OnceLock::new(),
            #[cfg(windows)]
            timeout,
            #[cfg(windows)]
            auto_logon,
            #[cfg(all(feature = "pac", not(target_os = "macos")))]
            scripts: script::cache::Cache::new(clock, tuning, helpers.clone(), tls),
        }
    }
    #[cfg(all(test, feature = "pac", not(any(windows, target_os = "macos"))))]
    pub fn searched(&self, failure: Option<crate::PacFailureCause>) {
        self.scripts.searched(failure);
    }
    #[cfg(all(feature = "pac", not(target_os = "macos")))]
    pub(crate) fn invalidate(&self) {
        self.scripts.invalidate();
    }

    pub async fn evaluate(
        self: &Arc<Self>,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        let backend = source.kind().backend();
        if backend == Backend::Missing {
            return Err(Error::MissingEngine);
        }
        if matches!(backend, Backend::CfNetwork | Backend::WinHttp)
            && let Source::Location(url) = source
            && location(url, backend).is_none()
        {
            return Err(source.failure(PacFailureCause::Native(
                crate::NativePacFailure::ScriptLocation,
            )));
        }
        // Time that was spent before says nothing about a script, so nobody is
        // asked for one, and this is not a network without one either.
        #[cfg(any(windows, target_os = "macos"))]
        if backend != Backend::Portable && time.is_spent() {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::BudgetSpent,
            )));
        }
        // Native auto-detection returns one result for the whole search.
        // Only the script engine sees the individual WPAD candidates.
        #[cfg(windows)]
        if backend == Backend::WinHttp {
            let asked = source.clone();
            let (this, target) = (Arc::clone(self), target.clone());
            let ask = move |_: &mut (), budget: &straumr_time::Cutoff| {
                let session = match this.session.get() {
                    Some(session) => session,
                    None => {
                        // Only success is kept. Of several first callers one
                        // session wins, and the others are closed here.
                        let opened = crate::system::winhttp::Session::new(this.timeout, &asked)?;
                        this.session.get_or_init(|| opened)
                    }
                };
                session.evaluate(&asked, &target, this.auto_logon, budget)
            };
            return time
                .admit(runner, runner.claim())
                .await
                .map_err(|_| Error::LookupCapacity)?
                .run(time, ask)
                .await
                .unwrap_or_else(|error| Err(source.no_thread(error)))
                .map_err(|error| source.native_error(error));
        }
        // Every script, and with the `pac` feature too: that some other crate
        // turned it on must not change who runs a script and what it sees.
        #[cfg(target_os = "macos")]
        {
            let (asked, target) = (source.clone(), target.clone());
            time.admit(runner, runner.claim())
                .await
                .map_err(|_| Error::LookupCapacity)?
                .run(time, move |_, budget| {
                    crate::system::cfnetwork::evaluate(&asked, &target, budget)
                })
                .await
                .unwrap_or_else(|error| Err(source.no_thread(error)))
                .map_err(|error| source.native_error(error))
        }
        #[cfg(all(feature = "pac", not(target_os = "macos")))]
        return self.scripts.evaluate(source, target, runner, time).await;
        #[cfg(not(any(feature = "pac", target_os = "macos")))]
        {
            let _ = (source, target, runner, time);
            Err(Error::MissingEngine)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_locations_use_the_original_spelling_on_every_backend() {
        for backend in [Backend::WinHttp, Backend::CfNetwork, Backend::Portable] {
            assert!(location("https://w.test/p%20x", backend).is_some());
            for raw in [
                "http://u:p@w.test/x",
                "http://w.test/p\nac",
                " http://w.test/p",
                "http://w.test/p\0",
            ] {
                assert!(location(raw, backend).is_none(), "{raw:?}");
            }
        }
    }

    #[test]
    fn discovery_pac_proxy_names_fit_dns() {
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(parse_pac_result(&format!("PROXY {max}.:80")).is_ok());
        for invalid in [
            format!("{max}b"),
            format!("{label}a.test"),
            "a..test".into(),
        ] {
            assert!(parse_pac_result(&format!("PROXY {invalid}:80; DIRECT")).is_err());
        }
    }

    #[test]
    fn long_answers_keep_the_first_usable_routes() {
        let text = format!("{}DIRECT", "bad; PROXY p.test:80;".repeat(500));
        let routes = parse_pac_result(&text).unwrap();
        assert_eq!(routes.len(), 32);
        assert!(routes.iter().all(|route| matches!(route, Route::Proxy(_))));
    }

    #[test]
    fn answers() {
        let shown = |text| -> Vec<String> {
            parse_pac_result(text)
                .unwrap()
                .iter()
                .map(|r| match r {
                    Route::Direct => "direct".into(),
                    Route::Proxy(p) => p.to_string(),
                })
                .collect()
        };
        assert_eq!(
            shown("PROXY a:1; bogus b:2;socks5 c:3 ; HTTPS d;SOCKS e; direct"),
            [
                "http://a:1",
                "socks5h://c:3",
                "https://d:443",
                "socks4://e:1080",
                "direct"
            ]
        );
        assert_eq!(shown(""), ["direct"]);
        assert_eq!(
            shown("PROXY [2001:db8::1]:3128"),
            ["http://[2001:db8::1]:3128"]
        );
        for bad in [
            "bogus a:1",
            "PROXY",
            "PROXY a:99999",
            "PROXY u:p@a:1",
            ";",
            "PROXY a/b",
            "PROXY a:bad; DIRECT",
        ] {
            assert!(
                matches!(
                    parse_pac_result(bad),
                    Err(Error::Script(crate::ScriptFailure::UnusableAnswer))
                ),
                "{bad}"
            );
        }
    }
    proptest::proptest! {
        #[test]
        fn any_answer_parses(text in ".{0,300}") {
            drop(parse_pac_result(&text));
        }
    }
}
