//! Windows Internet Options, as text.
use super::{Origin, PacSource, SystemSettings};
use crate::target::RouteSlot;
use crate::{Bypass, Dialect, proxy::Vocabulary};

#[derive(Debug, Default)]
pub(crate) struct InternetOptions {
    pub auto_detect: bool,
    pub pac_url: Option<String>,
    pub proxy: Option<String>,
    pub bypass: Option<String>,
}

fn entries(list: &str) -> impl Iterator<Item = (String, &str)> {
    list.split([';', ' ', '\t'])
        .filter(|e| !e.is_empty())
        .map(|e| match e.split_once('=') {
            Some((scheme, server)) if crate::target::valid_scheme(scheme) => {
                (scheme.to_ascii_lowercase(), server)
            }
            // The `=` is one of a login, or the entry cannot be read. Taken for
            // a protocol nobody knows it would be passed over.
            _ => (String::new(), e),
        })
}

/// The proxy is `host:port` for every scheme, or entries such as
/// `http=a:80;socks=b:1080`, where socks means version 4.
pub(crate) fn settings(options: InternetOptions) -> SystemSettings {
    let mut s = SystemSettings::new(Origin::Windows);
    s.auto_detect = options.auto_detect;
    s.pac = options
        .pac_url
        .filter(|u| !u.trim().is_empty())
        .map(PacSource::Location);
    s.bypass = Bypass::parse(
        options.bypass.as_deref().unwrap_or_default(),
        Dialect::WinInet,
    );
    for (key, server) in entries(options.proxy.as_deref().unwrap_or_default()) {
        match key.as_str() {
            "" => {
                s.set(RouteSlot::Http, server, Vocabulary::WinInet);
                s.set(RouteSlot::Https, server, Vocabulary::WinInet);
                // An unqualified server speaks HTTP even for the fallback slot.
                s.proxies.fallback.clone_from(&s.proxies.http);
            }
            "http" => s.set(RouteSlot::Http, server, Vocabulary::WinInet),
            "https" => s.set(RouteSlot::Https, server, Vocabulary::WinInet),
            "socks" => s.set(RouteSlot::Fallback, server, Vocabulary::WinInet),
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Route, Target};

    fn read(proxy: &str, bypass: &str) -> SystemSettings {
        settings(InternetOptions {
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
    fn malformed_specific_proxy_blocks_fallback_for_its_targets() {
        let s = read("http=a:bad;socks=d:1080", "");
        for url in ["http://a.x/", "ws://a.x/"] {
            assert!(matches!(
                s.manual(&Target::parse(url).unwrap()),
                Err(crate::Error::InvalidSystemSettings(Origin::Windows))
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
            s.proxies.https.expect_proxy().credentials,
            Some(crate::Credentials::new("user", "pa=ss"))
        );
        let s = read("https=user:pa=ss@proxy.corp:8080", "");
        assert_eq!(via(&s, "https://a.x/"), "http://proxy.corp:8080");
        assert_eq!(via(&s, "http://a.x/"), "direct");
        let s = read("proxy:80=x", "");
        assert!(s.manual(&Target::parse("http://a.x/").unwrap()).is_err());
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
            s.proxies.fallback.expect_proxy().to_string(),
            "socks4://d:1080"
        );
        assert_eq!(
            via(&read("https=https://b", ""), "https://a.x/"),
            "https://b:443"
        );
        assert_eq!(via(&read("http=a:80", ""), "https://a.x/"), "direct");
        assert!(!settings(InternetOptions::default()).configured());
        let s = settings(InternetOptions {
            auto_detect: true,
            pac_url: Some("http://pac.corp/p.pac".into()),
            ..Default::default()
        });
        assert!(s.uses_pac() && s.auto_detect);
        assert_eq!(
            s.pac,
            Some(PacSource::Location("http://pac.corp/p.pac".into()))
        );
    }
}
