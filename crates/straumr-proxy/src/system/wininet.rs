//! Windows Internet Options, as text.
use super::{Origin, PacSource, SystemSettings};
use crate::{Bypass, Proxy, ProxySlot, RouteSlot, Scheme, SecretText, proxy::Vocabulary};

/// Reject unpaired surrogates. A replacement character could change a
/// destination or a password. Wipe even the prefix on a decoding failure.
pub(super) fn decoded(units: &[u16]) -> crate::LookupResult<SecretText> {
    let mut text = straumr_base::wipe::Zeroizing::new(String::with_capacity(units.len() * 3));
    for c in char::decode_utf16(units.iter().copied()) {
        text.push(c.map_err(|_| {
            crate::LookupError::InvalidSystemSettings(crate::SystemProblem {
                origin: Origin::Windows,
                field: crate::SettingField::Source,
                cause: crate::SettingCause::Encoding,
                index: None,
            })
        })?);
    }
    Ok(std::mem::take(&mut *text).into())
}

#[test]
fn native_strings_require_complete_surrogate_pairs() {
    assert!(decoded(&[65, 0xd800]).is_err());
    assert!(decoded(&[0xdc00]).is_err());
    assert_eq!(&*decoded(&[0xd83d, 0xde00]).unwrap(), "\u{1f600}");
}

// No Debug: any of these can hold a login.
#[derive(Default)]
pub(crate) struct InternetOptions {
    pub auto_detect: bool,
    pub pac_url: Option<SecretText>,
    pub proxy: Option<SecretText>,
    pub bypass: Option<SecretText>,
}

/// The protocols that Internet Options has a field for, or had.
const PROTOCOLS: [&str; 5] = ["http", "https", "socks", "ftp", "gopher"];

/// Each server with its protocol, which is empty for one that is for all.
fn entries(list: &str) -> impl Iterator<Item = (&'static str, &str)> {
    list.split(|c: char| c == ';' || c.is_ascii_whitespace())
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            if let Some((name, server)) = e.split_once('=') {
                if let Some(&known) = PROTOCOLS.iter().find(|p| p.eq_ignore_ascii_case(name)) {
                    return Some((known, server));
                }
                // An entry for a protocol nobody knows is passed over. With a
                // login in it, it can as well be `us=er:password@proxy`, and
                // then the traffic would go past the proxy.
                if crate::target::valid_scheme(name) && !server.contains('@') {
                    return None;
                }
            }
            // The `=` is one of a login, or the entry cannot be read.
            Some(("", e))
        })
}

/// The proxy is `host:port` for every scheme, or entries such as
/// `http=a:80;socks=b:1080`, where socks means version 4. WinINet takes the
/// server of `ftp=` for an HTTP proxy too, unless `ftp://` before it says that
/// it is a gateway that speaks FTP. Such a gateway cannot be used.
pub(crate) fn settings(options: &InternetOptions) -> SystemSettings {
    let mut s = crate::SystemRules::new(Origin::Windows);
    s.discovery = if options.auto_detect {
        crate::Discovery::Search
    } else {
        crate::Discovery::Off
    };
    s.pac = options.pac_url.as_deref().and_then(PacSource::location);
    s.bypass = Bypass::parse(
        options.bypass.as_deref().unwrap_or_default(),
        s.origin.dialect(),
    );
    for (key, server) in entries(options.proxy.as_deref().unwrap_or_default()) {
        // WinINet uses bare servers for protocols with no specific entry.
        // They share the fallback list with SOCKS but speak HTTP by default.
        let key = match key {
            "" => None,
            "socks" => Some(RouteSlot::Fallback),
            "http" => Some(RouteSlot::Http),
            "https" => Some(RouteSlot::Https),
            "ftp" => Some(RouteSlot::Ftp),
            _ => continue,
        };
        let default = key.map_or(Scheme::Http, |slot| s.origin.default_scheme(slot));
        let slot = s.proxies.get_mut(key.unwrap_or(RouteSlot::Fallback));
        if server.is_empty() {
            continue;
        }
        // Chromium also accepts comma lists within one assignment. A comma
        // in a login must never turn part of the login into a server.
        let plain = !server.contains('@');
        for entry in server.split(|c| plain && c == ',') {
            // Repeated assignments append to the same failover list.
            // Bare servers and socks= also share one fallback slot.
            let index = match slot {
                ProxySlot::Unset => 0,
                ProxySlot::Set(list) => list.as_slice().len(),
                ProxySlot::Invalid(_) => break,
            };
            match Proxy::parse_endpoint(entry, default, Vocabulary::System(s.origin), None) {
                Ok(proxy) => slot.push(proxy),
                Err(e) => {
                    *slot = ProxySlot::Invalid(crate::SlotFailure::Endpoint {
                        cause: e.into(),
                        index: Some(crate::EndpointIndex(index)),
                    });
                }
            }
        }
    }
    s.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Route, Target};

    fn read(proxy: &str, bypass: &str) -> SystemSettings {
        settings(&InternetOptions {
            proxy: Some(proxy.into()),
            bypass: Some(bypass.into()),
            ..Default::default()
        })
    }
    fn via(s: &SystemSettings, url: &str) -> String {
        match &s.manual(&Target::parse(url).unwrap()).unwrap()[0] {
            Route::Direct => "direct".into(),
            Route::Proxy(p) => p.to_string(),
        }
    }
    #[test]
    fn positions_follow_the_slot_across_assignments() {
        for (list, index) in [
            ("http=a;http=b:bad", 1),
            ("http=a,b;https=c;http=d:bad,e", 2),
            ("a;socks=b:bad", 1),
            ("http=u:pa,ss@a;http=b:bad", 1),
        ] {
            assert!(
                matches!(
                    read(list, "").manual(&Target::parse("http://a.x/").unwrap()),
                    Err(crate::LookupError::InvalidSystemSettings(crate::SystemProblem {
                        index: Some(actual),
                        ..
                    })) if actual.0 == index
                ),
                "{list}"
            );
        }
    }

    #[test]
    fn discovery_windows_proxy_lists() {
        let routes = |list, url| read(list, "").manual(&Target::parse(url).unwrap()).unwrap();
        let proxy = |p| Route::Proxy(crate::Proxy::parse(p).unwrap());
        for list in [
            "a:80;b:81",
            "a:80 b:81",
            "http=a:80;HTTP=b:81",
            "http=a:80,b:81",
        ] {
            assert_eq!(
                routes(list, "ws://a.x/"),
                [proxy("a"), proxy("b:81")],
                "{list}"
            );
        }
        for list in ["https=x;one;https=y;two", "one;https=x;two;https=y"] {
            assert_eq!(routes(list, "wss://a.x/"), [proxy("x"), proxy("y")]);
            for url in ["http://a.x/", "imap://a.x:143"] {
                assert_eq!(routes(list, url), [proxy("one"), proxy("two")]);
            }
        }
        assert_eq!(
            routes("socks=a;socks=b:1081", "https://a.x/"),
            [proxy("socks4://a"), proxy("socks4://b:1081")]
        );
        assert_eq!(
            routes("socks=a;plain;http=specific;socks=b", "https://a.x/"),
            [proxy("socks4://a"), proxy("plain"), proxy("socks4://b")]
        );
        assert_eq!(
            routes("plain:bad;https=good", "https://a.x/"),
            [proxy("good")]
        );
        assert_eq!(
            routes("http=u:pa,ss@a;http=b", "http://a.x/"),
            [proxy("u:pa,ss@a"), proxy("b")]
        );
        for list in [
            "http=a:bad;http=b",
            "http=a;http=b:bad",
            "a:bad;b",
            "http=a:bad;b",
        ] {
            let s = read(list, "*.local");
            assert!(matches!(
                s.manual(&Target::parse("http://a.x/").unwrap()),
                Err(crate::LookupError::InvalidSystemSettings(
                    crate::SystemProblem {
                        origin: Origin::Windows,
                        ..
                    }
                ))
            ));
            assert_eq!(via(&s, "http://a.local/"), "direct");
        }
    }

    /// An FTP entry counts for FTP alone, and a gateway that speaks FTP is not
    /// passed over for the next proxy.
    #[test]
    fn a_proxy_for_ftp() {
        const FTP: &str = "ftp://a.x/";
        for (list, ftp, other) in [
            ("ftp=c:21", "http://c:21", "direct"),
            ("FTP=c;socks=d", "http://c:80", "socks4://d:1080"),
            ("one:81;ftp=https://c", "https://c:443", "http://one:81"),
            ("ftp=;socks=d", "socks4://d:1080", "socks4://d:1080"),
            ("one:81", "http://one:81", "http://one:81"),
        ] {
            let s = read(list, "");
            assert_eq!(via(&s, FTP), ftp, "{list}");
            for url in ["http://a.x/", "https://a.x/", "imap://a.x:143"] {
                assert_eq!(via(&s, url), other, "{list} {url}");
            }
        }
        for list in [
            "ftp=ftp://c:21;socks=d",
            "ftp=c:80;ftp=ftp://c:21;socks=d",
            "ftp=c:80,ftp://c:21;socks=d",
            "ftp=,;socks=d",
        ] {
            let s = read(list, "*.local");
            assert!(
                matches!(
                    s.manual(&Target::parse(FTP).unwrap()),
                    Err(crate::LookupError::InvalidSystemSettings(
                        crate::SystemProblem {
                            origin: Origin::Windows,
                            ..
                        }
                    ))
                ),
                "{list}"
            );
            assert_eq!(via(&s, "ftp://a.local/"), "direct");
            assert_eq!(via(&s, "https://a.x/"), "socks4://d:1080");
        }
    }

    #[test]
    fn malformed_specific_proxy_blocks_fallback_for_its_targets() {
        let s = read("http=a:bad;socks=d:1080", "");
        for url in ["http://a.x/", "ws://a.x/"] {
            assert!(matches!(
                s.manual(&Target::parse(url).unwrap()),
                Err(crate::LookupError::InvalidSystemSettings(
                    crate::SystemProblem {
                        origin: Origin::Windows,
                        ..
                    }
                ))
            ));
        }
        assert_eq!(via(&s, "https://a.x/"), "socks4://d:1080");
        let no_fallback = read("https=a:bad", "");
        assert_eq!(via(&no_fallback, "http://a.x/"), "direct");
    }

    #[test]
    fn discovery_unqualified_proxy_applies_to_every_scheme() {
        let s = read("proxy.corp:8080", "");
        assert_eq!(via(&s, "imap://mail.example:143"), "http://proxy.corp:8080");
        let s = read("proxy.corp:bad", "");
        assert!(
            s.manual(&Target::new("imap", "mail.example", 143).unwrap())
                .is_err()
        );
    }

    /// What stands before a `=` is a protocol only if it can be one.
    #[test]
    fn an_equals_sign_does_not_hide_a_proxy() {
        let s = read("http://user:pa=ss@proxy.corp:8080", "");
        assert_eq!(via(&s, "https://a.x/"), "http://proxy.corp:8080");
        assert_eq!(
            s.rules()
                .unwrap()
                .proxies
                .fallback
                .expect_proxy()
                .http_password()
                .cloned(),
            Some(crate::Credentials::new("user", "pa=ss"))
        );
        let s = read("https=user:pa=ss@proxy.corp:8080", "");
        assert_eq!(via(&s, "https://a.x/"), "http://proxy.corp:8080");
        assert_eq!(via(&s, "http://a.x/"), "direct");
        let s = read("us=er:pw@proxy.corp:8080", "");
        assert_eq!(via(&s, "https://a.x/"), "http://proxy.corp:8080");
        assert_eq!(
            s.rules()
                .unwrap()
                .proxies
                .fallback
                .expect_proxy()
                .http_password()
                .cloned(),
            Some(crate::Credentials::new("us=er", "pw"))
        );
        let s = read("proxy:80=x", "");
        assert!(s.manual(&Target::parse("http://a.x/").unwrap()).is_err());
        // Protocols that say nothing of this target, known and unknown.
        for other in ["ftp=u:p@c:21", "gopher=c:70", "news=c:119"] {
            assert_eq!(via(&read(other, ""), "http://a.x/"), "direct", "{other}");
        }
    }

    #[test]
    fn internet_options() {
        let s = read("proxy.corp:8080", "*.corp;<local>;192.168.*");
        assert_eq!(via(&s, "https://a.x/"), "http://proxy.corp:8080");
        assert_eq!(via(&s, "http://a.x/"), "http://proxy.corp:8080");
        for direct in ["http://a.corp/", "https://intranet/", "http://192.168.3.4/"] {
            assert_eq!(via(&s, direct), "direct");
        }
        let s = read("http=a:80;https=b:443;ftp=c:21;socks=d:1080", "");
        assert_eq!(via(&s, "wss://a.x/"), "http://b:443");
        assert_eq!(
            s.rules()
                .unwrap()
                .proxies
                .fallback
                .expect_proxy()
                .to_string(),
            "socks4://d:1080"
        );
        assert_eq!(
            via(&read("https=https://b", ""), "https://a.x/"),
            "https://b:443"
        );
        assert_eq!(via(&read("http=a:80", ""), "https://a.x/"), "direct");
        assert!(
            !settings(&InternetOptions::default())
                .rules()
                .unwrap()
                .covers_more_than_ftp()
        );
        let s = settings(&InternetOptions {
            auto_detect: true,
            pac_url: Some("  http://pac.corp/p.pac ".into()),
            ..Default::default()
        });
        assert!(s.rules().unwrap().uses_pac() && s.rules().unwrap().auto_detect());
        assert_eq!(s.rules().unwrap().pac, Some(PacSource::InvalidLocation));
    }
}
