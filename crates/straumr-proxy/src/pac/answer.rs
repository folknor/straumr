//! What a script answers, read the same way whichever engine ran it.
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::proxy::{Proxy, Route, Scheme, Vocabulary};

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
    skipped: usize,
    first_rejected: Option<(crate::model::PacEntryIndex, PacRejection)>,
    pub truncated: bool,
}
impl PacAnswer {
    pub fn skipped(&self) -> usize {
        self.skipped
    }
    pub fn first_rejected(&self) -> Option<(crate::model::PacEntryIndex, PacRejection)> {
        self.first_rejected
    }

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
    const UNUSABLE: Error = Error::Script(crate::error::ScriptFailure::UnusableAnswer);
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
                answer
                    .first_rejected
                    .get_or_insert((crate::model::PacEntryIndex::new(index), why));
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

#[cfg(test)]
mod tests {
    #[test]
    fn skipped_answers_preserve_order_and_stop_at_capacity() {
        let answer = decode_pac_result(&format!(
            "PROXY a;PROXY b:0;bad;{}",
            "DIRECT;".repeat(crate::tuning::PAC_ROUTES)
        ))
        .unwrap();
        assert_eq!(answer.skipped, 2);
        assert_eq!(
            answer.first_rejected,
            Some((crate::model::PacEntryIndex::new(1), PacRejection::Port))
        );
        assert!(answer.truncated);
        assert_eq!(
            answer.routes()[0],
            Route::Proxy(Proxy::new(Scheme::Http, "a", 80).unwrap())
        );
        assert!(decode_pac_result(" ; ").is_err());
        assert!(decode_pac_result("PROXY b:0; DIRECT").is_err());
        assert!(endpoint(Scheme::Http, "a", Some(0)).is_err());
    }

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
