//! PAC scripts. Windows and macOS find, fetch and run them natively. Other
//! systems need the `pac` feature.
use crate::{Error, Proxy, Result, Route, Scheme, Target};
use std::time::Duration;

#[cfg(feature = "pac")]
mod script;
#[cfg(feature = "pac")]
mod wpad;
#[cfg(feature = "pac")]
pub use script::PacScript;

/// What came of asking a script.
#[derive(Debug)]
#[cfg_attr(
    not(any(windows, target_os = "macos", feature = "pac")),
    expect(
        dead_code,
        reason = "No PAC backend constructs these outcomes on this target"
    )
)]
pub(crate) enum Pac {
    Routes(Vec<Route>),
    /// There is no script on this network, or no way to its server.
    Unreachable,
}

/// Read what `FindProxyForURL` returned. An empty answer means direct. Entries
/// that cannot be used are passed over, but an answer is an error when nothing
/// is left or when passing over them would make it start with a direct route.
pub fn parse_pac_result(text: &str) -> Result<Vec<Route>> {
    if text.trim().is_empty() {
        return Ok(vec![Route::Direct]);
    }
    let entries = text.split(';').map(str::trim).filter(|e| !e.is_empty());
    collect(entries.map(parse_entry))
}
/// None stands for an entry that cannot be used.
pub(crate) fn collect(entries: impl IntoIterator<Item = Option<Route>>) -> Result<Vec<Route>> {
    const UNUSABLE: Error = Error::Pac("no usable proxy in the answer");
    let mut skipped = false;
    let mut routes = Vec::new();
    for entry in entries {
        match entry {
            None => skipped = true,
            Some(Route::Direct) if skipped && routes.is_empty() => return Err(UNUSABLE),
            Some(route) => routes.push(route),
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
    // As browsers read them: version 4 is resolved here, 5 there.
    let scheme = match word.to_ascii_uppercase().as_str() {
        "DIRECT" => return place.is_empty().then_some(Route::Direct),
        "PROXY" | "HTTP" => Scheme::Http,
        "HTTPS" => Scheme::Https,
        "SOCKS" | "SOCKS4" => Scheme::Socks4,
        "SOCKS5" => Scheme::Socks5h,
        _ => return None,
    };
    // A host, an address literal and a port, nothing else: a second address,
    // a login, a path, a query or a fragment would make `Proxy::parse` read
    // something the script did not plainly name, and a name longer than DNS
    // allows is no host.
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']');
    if place.len() > 300 || !place.chars().all(allowed) {
        return None;
    }
    Proxy::parse(&format!("{}://{place}", scheme.as_str()))
        .ok()
        .map(Route::Proxy)
}

/// A place to get a script from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    Detect,
    Location(String),
    Text(String),
}

pub(crate) struct Engine {
    #[cfg(windows)]
    session: Option<crate::system::winhttp::Session>,
    #[cfg(windows)]
    auto_logon: bool,
    #[cfg_attr(
        not(any(target_os = "macos", feature = "pac")),
        expect(
            dead_code,
            reason = "Only the macOS and script backends read this timeout"
        )
    )]
    timeout: Duration,
    #[cfg(feature = "pac")]
    scripts: script::Cache,
}
impl Engine {
    pub fn new(timeout: Duration, auto_logon: bool) -> Self {
        let _ = auto_logon;
        Self {
            #[cfg(windows)]
            session: crate::system::winhttp::Session::new(timeout),
            #[cfg(windows)]
            auto_logon,
            timeout,
            #[cfg(feature = "pac")]
            scripts: script::Cache::default(),
        }
    }
    /// This blocks, for up to a few times the timeout.
    pub fn evaluate(&self, source: &Source, target: &Target) -> Result<Pac> {
        #[cfg(windows)]
        if !matches!(source, Source::Text(_)) {
            let url = match source {
                Source::Location(url) => Some(url.as_str()),
                _ => None,
            };
            return self
                .session
                .as_ref()
                .ok_or(Error::Pac("WinHTTP did not start"))?
                .evaluate(url, target, self.auto_logon);
        }
        #[cfg(target_os = "macos")]
        if !matches!(source, Source::Text(_)) {
            let url = match source {
                Source::Location(url) => Some(url.as_str()),
                _ => None,
            };
            return crate::system::cfnetwork::evaluate(url, target, self.timeout);
        }
        #[cfg(feature = "pac")]
        return self.scripts.evaluate(source, target, self.timeout);
        #[cfg(not(feature = "pac"))]
        {
            let _ = (source, target);
            Err(Error::MissingEngine)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert!(matches!(parse_pac_result(bad), Err(Error::Pac(_))), "{bad}");
        }
    }
    proptest::proptest! {
        #[test]
        fn any_answer_parses(text in ".{0,300}") {
            drop(parse_pac_result(&text));
        }
    }
}
