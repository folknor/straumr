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
pub use script::PacScript;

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
    Absent,
    /// There is no way to the server of the script. Where the engine of the system
    /// searches, that is also how it says that there is none on this network.
    Unreachable(Arc<PacFailureCause>),
}

/// Read what `FindProxyForURL` returned. An empty answer means direct. Entries
/// that cannot be used are passed over, but an answer is an error when nothing
/// is left or when passing over them would make it start with a direct route.
/// Only the first 32 usable routes share the connection budget.
pub fn parse_pac_result(text: &str) -> Result<Vec<Route>> {
    if text.trim().is_empty() {
        return Ok(vec![Route::Direct]);
    }
    let entries = text.split(';').map(str::trim).filter(|e| !e.is_empty());
    collect(entries.map(parse_entry))
}
/// None stands for an entry that cannot be used.
pub(crate) fn collect(entries: impl IntoIterator<Item = Option<Route>>) -> Result<Vec<Route>> {
    const UNUSABLE: Error = Error::Script(crate::ScriptFailure::UnusableAnswer);
    let mut skipped = false;
    let mut routes = Vec::new();
    for entry in entries {
        match entry {
            None => skipped = true,
            Some(Route::Direct) if skipped && routes.is_empty() => return Err(UNUSABLE),
            Some(route) => {
                routes.push(route);
                if routes.len() == crate::tuning::PAC_ROUTES {
                    break;
                }
            }
        }
    }
    if routes.is_empty() {
        return Err(UNUSABLE);
    }
    Ok(routes)
}
fn parse_entry(entry: &str) -> Option<Route> {
    let (word, place) = entry
        .split_once(char::is_whitespace)
        .map_or((entry, ""), |(w, p)| (w, p.trim()));
    if word.eq_ignore_ascii_case("direct") {
        return place.is_empty().then_some(Route::Direct);
    }
    let scheme = Scheme::from_vocabulary(word, Vocabulary::Pac)?;
    // A host, an address literal and a port, nothing else: a second address,
    // a login, a path, a query or a fragment would make `Proxy::parse` read
    // something the script did not plainly name. The length only spares the
    // parser what cannot be a host: whether DNS can have the name it decides.
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']');
    if place.len() > crate::tuning::PAC_PLACE_BYTES || !place.chars().all(allowed) {
        return None;
    }
    Proxy::parse(&format!("{}://{place}", scheme.as_str()))
        .ok()
        .map(Route::Proxy)
}

/// A place to get a script from.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    Detect,
    Location(String),
    Text(String),
}

/// As [`PacSource`](crate::PacSource) has it: a location can hold a login.
impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Detect => "Detect",
            Self::Location(_) => "Location(..)",
            Self::Text(_) => "Text(..)",
        })
    }
}

impl Source {
    pub(crate) fn failure(&self, cause: impl Into<Arc<PacFailureCause>>) -> Error {
        self.failure_at(None, cause)
    }

    /// With the candidate at which a search ended.
    pub(crate) fn failure_at(
        &self,
        candidate: Option<crate::WpadCandidate>,
        cause: impl Into<Arc<PacFailureCause>>,
    ) -> Error {
        let discovery = match self {
            Self::Location(_) => crate::PacDiscovery::Named,
            Self::Text(_) => crate::PacDiscovery::Inline,
            Self::Detect => crate::PacDiscovery::Wpad(candidate),
        };
        Error::PacLookup {
            discovery,
            cause: cause.into(),
        }
    }

    #[cfg(any(windows, target_os = "macos", test))]
    pub(crate) fn native_failure(&self, why: crate::NativePacFailure) -> Error {
        self.failure(crate::PacFailureCause::Native(why))
    }

    /// The engine of the system says that there is no way to the script.
    #[cfg(any(windows, target_os = "macos", test))]
    pub(crate) fn native_unreachable(why: crate::NativePacFailure) -> Pac {
        let why = crate::PacUnreachable::Native(why);
        Pac::Unreachable(Arc::new(PacFailureCause::Unreachable(why)))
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
    /// Without one, [`Self::evaluate`] is [`Error::MissingEngine`] for every
    /// source and target. The one of Windows does not take a script given as
    /// text, which needs the `pac` feature there too.
    #[cfg(feature = "http-connector")]
    pub const AVAILABLE: bool = cfg!(any(windows, target_os = "macos", feature = "pac"));

    pub fn new(
        timeout: Duration,
        auto_logon: bool,
        #[cfg(feature = "pac")] clock: std::sync::Arc<dyn straumr_http::Clock>,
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
    pub async fn evaluate(
        self: &Arc<Self>,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        // Time that was spent before says nothing about a script, so nobody is
        // asked for one, and this is not a network without one either.
        #[cfg(any(windows, target_os = "macos"))]
        if (cfg!(target_os = "macos") || !matches!(source, Source::Text(_))) && time.is_spent() {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::BudgetSpent,
            )));
        }
        // Native auto-detection returns one result for the whole search.
        // Only the script engine sees the individual WPAD candidates.
        #[cfg(windows)]
        if !matches!(source, Source::Text(_)) {
            let asked = source.clone();
            let (this, target) = (Arc::clone(self), target.clone());
            let ask = move |_: &mut (), budget: &straumr_http::Cutoff| {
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
            return runner
                .claim()
                .await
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
            runner
                .claim()
                .await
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
