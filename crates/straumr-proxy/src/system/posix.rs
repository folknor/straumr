//! GNOME, MATE, KDE and NetworkManager settings.
use super::{Origin, PacSource, SystemSettings};
use crate::target::RouteSlot;
use crate::{Bypass, Dialect, Result, proxy::Vocabulary};
use std::collections::BTreeMap;
use straumr_tls::Zeroizing;

type Values = BTreeMap<(String, String), Zeroizing<String>>;

/// `gsettings list-recursively`: a schema, a key and a value on each line.
fn parse_gsettings(output: &str) -> Values {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(3, ' ');
            let name = (parts.next()?.to_string(), parts.next()?.to_string());
            Some((name, Zeroizing::new(parts.next()?.trim().to_string())))
        })
        .collect()
}
/// The strings of a GVariant value: one, or an array such as `['a', 'b']`.
fn strings(value: &str) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\'' && c != '"' {
            continue;
        }
        // Escaping only shortens the output. Count the raw bytes up to the
        // closing quote so decoding never reallocates a password.
        let mut end = chars.clone();
        while let Some(d) = end.next() {
            if d == c {
                break;
            }
            if d == '\\' {
                end.next();
            }
        }
        let mut text = String::with_capacity(chars.as_str().len() - end.as_str().len());
        while let Some(d) = chars.next() {
            match d {
                '\\' => text.extend(chars.next()),
                d if d == c => break,
                d => text.push(d),
            }
        }
        out.push(Zeroizing::new(text));
    }
    out
}
/// None when the schema is missing.
fn gsettings(values: &Values, schema: &str, origin: Origin) -> Option<SystemSettings> {
    let raw = |schema: &str, key: &str| {
        values
            .get(&(schema.to_string(), key.to_string()))
            .map_or("", |value| value.as_str())
    };
    let text = |schema: &str, key: &str| strings(raw(schema, key)).pop().unwrap_or_default();
    let mut s = SystemSettings::new(origin);
    match text(schema, "mode").as_str() {
        "none" => {}
        "auto" => {
            let url = text(schema, "autoconfig-url");
            s.pac = (!url.trim().is_empty()).then(|| PacSource::Location(url.trim().into()));
            s.auto_detect = s.pac.is_none();
        }
        "manual" => {
            for (key, slot) in [
                ("http", RouteSlot::Http),
                ("https", RouteSlot::Https),
                ("socks", RouteSlot::Fallback),
            ] {
                let child = format!("{schema}.{key}");
                let host = text(&child, "host");
                // GNOME can supply a default port for an unset host.
                let endpoint =
                    (!host.trim().is_empty()).then(|| (host.as_str(), raw(&child, "port")));
                s.set_at(slot, endpoint, Vocabulary::GSettings);
            }
            let http = format!("{schema}.http");
            if raw(&http, "use-authentication") == "true"
                && let crate::ProxySlot::Set(proxy) = &s.proxies.http
            {
                let user = text(&http, "authentication-user");
                let password = text(&http, "authentication-password");
                // A login the endpoint cannot carry makes the entry unusable,
                // as an endpoint Proxy::parse refuses is.
                s.store(
                    RouteSlot::Http,
                    proxy.clone().with_credentials(crate::Credentials::new(
                        user.as_bytes(),
                        password.as_bytes(),
                    )),
                );
            }
            let ignored = strings(raw(schema, "ignore-hosts"));
            s.bypass = Bypass::from_entries(
                ignored.iter().map(|value| value.as_str()),
                Dialect::GSettings,
            );
        }
        _ => return None,
    }
    Some(s)
}

/// The `[Proxy Settings]` section of `kioslaverc`.
fn kde(text: &str) -> Option<SystemSettings> {
    let mut inside = false;
    let mut found = false;
    let mut values = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == "[Proxy Settings]";
            found |= inside;
        } else if inside && let Some((key, value)) = line.split_once('=') {
            // A key may carry flags, such as `ProxyType[$e]`.
            let key = key.split('[').next().unwrap_or(key).trim();
            values.insert(key.to_ascii_lowercase(), value.trim().to_string());
        }
    }
    if !found {
        return None;
    }
    let get = |key: &str| values.get(key).map_or("", String::as_str);
    let mut s = SystemSettings::new(Origin::Kde);
    match get("proxytype") {
        "" | "0" => {}
        "1" => {
            for (name, key) in [
                ("httpproxy", RouteSlot::Http),
                ("httpsproxy", RouteSlot::Https),
                ("socksproxy", RouteSlot::Fallback),
            ] {
                // `http://host 3128`, with the port after a space.
                let mut parts = get(name).split_whitespace();
                let endpoint = parts
                    .next()
                    .map(|host| (host, parts.next().unwrap_or_default()));
                s.set_at(key, endpoint, Vocabulary::Kde);
            }
            let dialect = if get("reversedexception").eq_ignore_ascii_case("true") {
                Dialect::KdeReversed
            } else {
                Dialect::Kde
            };
            s.bypass = Bypass::parse(get("noproxyfor"), dialect);
        }
        "2" => {
            let url = get("proxy config script");
            s.pac = Some(if url.is_empty() {
                PacSource::Unreadable
            } else {
                PacSource::Location(url.into())
            });
        }
        "3" => s.auto_detect = true,
        // 4 is the environment, which was read before this.
        _ => return None,
    }
    Some(s)
}

/// The three lines of `nmcli -g proxy.method,proxy.pac-url,proxy.pac-script`.
/// Only `auto` is a choice. `none` is what every connection starts with.
fn network_manager(output: &str) -> Option<SystemSettings> {
    let mut lines = output.splitn(3, '\n');
    if lines.next()?.trim() != "auto" {
        return None;
    }
    // Terse output escapes colons and backslashes.
    let mut unescape = || -> Option<String> {
        let mut text = String::new();
        let mut chars = lines.next()?.trim().chars();
        while let Some(c) = chars.next() {
            text.extend(if c == '\\' { chars.next() } else { Some(c) });
        }
        (!text.is_empty() && text != "--").then_some(text)
    };
    let mut s = SystemSettings::new(Origin::NetworkManager);
    // NetworkManager can report both. Its URL takes precedence.
    s.pac = unescape().map(PacSource::Location).or_else(|| {
        unescape()
            .filter(|t| t.contains("FindProxyForURL"))
            .map(PacSource::Text)
    });
    s.auto_detect = s.pac.is_none();
    Some(s)
}

#[cfg(all(unix, not(target_os = "macos")))]
#[derive(Default)]
pub(crate) struct DesktopEnvironment {
    desktop: String,
    config_dir: Option<std::path::PathBuf>,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl DesktopEnvironment {
    pub(crate) fn from_vars(vars: &[(std::ffi::OsString, std::ffi::OsString)]) -> Self {
        use std::path::PathBuf;
        let get = |key| {
            vars.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        };
        Self {
            desktop: get("XDG_CURRENT_DESKTOP")
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_owned(),
            config_dir: get("XDG_CONFIG_HOME")
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from)
                .or_else(|| get("HOME").map(|home| PathBuf::from(home).join(".config"))),
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn read(
    timeout: std::time::Duration,
    env: &DesktopEnvironment,
) -> Result<Option<SystemSettings>> {
    use super::process::run;
    let budget =
        crate::tuning::Budget::new(std::sync::Arc::new(straumr_http::SystemClock), timeout);
    let gnome = |schema: &str, origin| {
        let output = run(
            "gsettings",
            &["list-recursively", schema],
            budget.remaining(),
        )?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out), schema, origin)))
    };
    let kioslaverc = || {
        let Some(dir) = &env.config_dir else {
            return Ok(None);
        };
        match std::fs::read_to_string(dir.join("kioslaverc")) {
            Ok(text) => Ok(kde(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(crate::Error::KdeSettings(error)),
        }
    };
    let network = || {
        let active = ["-g", "UUID", "connection", "show", "--active"];
        let Some(uuids) = run("nmcli", &active, budget.remaining())? else {
            return Ok(None);
        };
        // A VPN often carries the proxy, so every connection is asked.
        for uuid in uuids.lines().map(str::trim).filter(|u| !u.is_empty()) {
            let fields = "proxy.method,proxy.pac-url,proxy.pac-script";
            let args = ["-g", fields, "connection", "show", uuid];
            let found = run("nmcli", &args, budget.remaining())?;
            if let Some(settings) = found.and_then(|out| network_manager(&out)) {
                return Ok(Some(settings));
            }
        }
        Ok(None)
    };
    choose(
        &env.desktop,
        &|| gnome("org.gnome.system.proxy", Origin::Gnome),
        &|| gnome("org.mate.system.proxy", Origin::Mate),
        &kioslaverc,
        &network,
    )
}

type Reader<'a> = &'a dyn Fn() -> Result<Option<SystemSettings>>;
/// The settings of the running desktop. Those of another desktop are often
/// left over and never consulted. With no desktop named, the first one that
/// configures a proxy wins.
fn choose(
    desktop: &str,
    gnome: Reader<'_>,
    mate: Reader<'_>,
    kde: Reader<'_>,
    network: Reader<'_>,
) -> Result<Option<SystemSettings>> {
    let names = |name: &str| desktop.split(':').any(|d| d.eq_ignore_ascii_case(name));
    let readers: &[Reader<'_>] = if names("KDE") {
        &[kde, network]
    } else if names("MATE") {
        &[mate, network]
    } else if desktop.is_empty() {
        &[gnome, mate, kde, network]
    } else {
        &[gnome, network]
    };
    let mut first = None;
    for read in readers {
        match read()? {
            Some(s) if s.configured() => return Ok(Some(s)),
            s => first = first.or(s),
        }
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Route, Target};

    fn direct(s: &SystemSettings, url: &str) -> bool {
        s.manual(&Target::parse(url).unwrap()).unwrap() == [Route::Direct]
    }
    const SCHEMA: &str = "org.gnome.system.proxy";
    fn gnome(text: &str) -> Option<SystemSettings> {
        gsettings(&parse_gsettings(text), SCHEMA, Origin::Gnome)
    }
    #[test]
    fn gnome_settings() {
        let s = gnome(
            "org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy ignore-hosts ['localhost', '*.internal', '10.0.0.0/8', '::1']
org.gnome.system.proxy autoconfig-url 'http://stale/p.pac'
org.gnome.system.proxy.http host 'proxy.corp'
org.gnome.system.proxy.http port 3128
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'al\\'ice'
org.gnome.system.proxy.http authentication-password 's3cret'
org.gnome.system.proxy.https host 'proxy.corp'
org.gnome.system.proxy.https port 3129
org.gnome.system.proxy.socks host ''
org.gnome.system.proxy.socks port 0
",
        )
        .unwrap();
        assert!(!s.uses_pac());
        let http = s.proxies.http.expect_proxy().clone();
        assert_eq!(http.to_string(), "http://proxy.corp:3128");
        assert_eq!(
            http.credentials,
            Some(crate::Credentials::new("al'ice", "s3cret"))
        );
        assert!(!format!("{s:?}").contains("s3cret"));
        assert_eq!(s.proxies.https.expect_proxy().port(), 3129);
        assert_eq!(s.proxies.fallback, crate::ProxySlot::Unset);
        assert!(direct(&s, "http://a.internal/") && direct(&s, "http://10.9.9.9/"));
        assert!(!direct(&s, "http://a.x/"));

        // A password the endpoint cannot carry is not dropped: the entry
        // is unusable, and an HTTP target is refused rather than sent direct.
        let s = gnome(
            "org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy.http host 'socks4://proxy.corp'
org.gnome.system.proxy.http port 1080
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'alice'
org.gnome.system.proxy.http authentication-password 's3cret'
",
        )
        .unwrap();
        assert_eq!(s.proxies.http, crate::ProxySlot::Unreadable);
        assert!(s.manual(&Target::parse("http://a.x/").unwrap()).is_err());

        let s = gnome("org.gnome.system.proxy mode 'auto'").unwrap();
        assert!(s.auto_detect);
        let s = gnome(
            "org.gnome.system.proxy mode 'auto'\norg.gnome.system.proxy autoconfig-url 'http://p/x'",
        )
        .unwrap();
        assert!(!s.auto_detect);
        assert_eq!(s.pac, Some(PacSource::Location("http://p/x".into())));
        let s = gnome("org.gnome.system.proxy mode 'none'").unwrap();
        assert!(!s.configured());
        assert!(gnome("").is_none());
        assert!(strings("@as []").is_empty());
    }
    #[test]
    fn kde_settings() {
        let text = "[General]\nProxyType=3\n[Proxy Settings]\nProxyType[$e]=1\n\
            httpProxy=http://proxy.corp 3128\nsocksProxy=socks://s.corp 1081\n\
            NoProxyFor=corp.example,10.0.0.0/8\nReversedException=false\n";
        let s = kde(text).unwrap();
        assert_eq!(
            s.proxies.http.expect_proxy().to_string(),
            "http://proxy.corp:3128"
        );
        assert_eq!(
            s.proxies.fallback.expect_proxy().to_string(),
            "socks5h://s.corp:1081"
        );
        assert!(direct(&s, "http://a.corp.example/") && !direct(&s, "https://a.x/"));
        let s = kde(&text.replace("=false", "=true")).unwrap();
        assert!(!direct(&s, "http://a.corp.example/") && direct(&s, "http://a.x/"));
        let mode = |body: &str| kde(&format!("[Proxy Settings]\n{body}"));
        assert!(mode("ProxyType=4").is_none());
        assert!(mode("ProxyType=3").unwrap().auto_detect);
        assert!(!mode("ProxyType=0").unwrap().configured());
        let pac = mode("ProxyType=2\nProxy Config Script=http://p/x.pac").unwrap();
        assert_eq!(pac.pac, Some(PacSource::Location("http://p/x.pac".into())));
        assert_eq!(
            mode("ProxyType=2").unwrap().pac,
            Some(PacSource::Unreadable)
        );
        assert!(kde("[Other]\nProxyType=1").is_none());
        for host in ["::1", "http://::1", "http://[::1]"] {
            let ipv6 = mode(&format!("ProxyType=1\nhttpProxy={host} 3128")).unwrap();
            assert_eq!(
                ipv6.proxies.http.expect_proxy().to_string(),
                "http://[::1]:3128"
            );
        }
        let broken = mode("ProxyType=1\nhttpsProxy=http://p notaport").unwrap();
        let target = Target::parse("https://a.x/").unwrap();
        assert!(broken.manual(&target).is_err());
    }
    #[test]
    fn manual_endpoint_validation_agrees_across_readers() {
        let target = Target::parse("http://website.example/").unwrap();
        for (host, port, invalid) in [
            ("proxy.example", "80", false),
            ("proxy.example", "99999", true),
            ("/", "80", true),
        ] {
            let linux = gnome(&format!(
                "{SCHEMA} mode 'manual'\n{SCHEMA}.http host '{host}'\n{SCHEMA}.http port {port}"
            ));
            let kde = kde(&format!(
                "[Proxy Settings]\nProxyType=1\nhttpProxy={host} {port}"
            ));
            let mac = super::super::macos::settings(&format!(
                "<dictionary> {{\n HTTPEnable : 1\n HTTPProxy : {host}\n HTTPPort : {port}\n}}"
            ));
            for settings in [linux, kde, mac] {
                assert_eq!(settings.unwrap().manual(&target).is_err(), invalid);
            }
        }
    }

    #[test]
    fn network_manager_settings() {
        assert!(network_manager("none\n\n\n").is_none());
        assert!(network_manager("auto\n\n\n").unwrap().auto_detect);
        let s = network_manager("auto\nhttp\\://p/x.pac\n\n").unwrap();
        assert_eq!(s.pac, Some(PacSource::Location("http://p/x.pac".into())));
        let s = network_manager("auto\n\nfunction FindProxyForURL(u, h) {}\n").unwrap();
        assert!(matches!(s.pac, Some(PacSource::Text(_))) && !s.auto_detect);
        let both =
            network_manager("auto\nhttp\\://p/x.pac\nfunction FindProxyForURL(u, h) {}\n").unwrap();
        assert_eq!(both.pac, Some(PacSource::Location("http://p/x.pac".into())));
    }
    #[test]
    fn the_running_desktop_decides() {
        let of = |origin, on| {
            move || {
                let mut s = SystemSettings::new(origin);
                s.auto_detect = on;
                Ok(Some(s))
            }
        };
        let pick = |desktop: &str, gnome_on, kde_on, net: bool| {
            choose(
                desktop,
                &of(Origin::Gnome, gnome_on),
                &of(Origin::Mate, false),
                &of(Origin::Kde, kde_on),
                &|| match net {
                    true => of(Origin::NetworkManager, true)(),
                    false => Ok(None),
                },
            )
            .unwrap()
            .unwrap()
            .origin
        };
        assert_eq!(pick("KDE", true, false, false), Origin::Kde);
        assert_eq!(pick("ubuntu:GNOME", false, true, false), Origin::Gnome);
        assert_eq!(pick("", false, true, false), Origin::Kde);
        assert_eq!(pick("KDE", false, false, true), Origin::NetworkManager);
        assert_eq!(pick("MATE", true, true, false), Origin::Mate);
    }
}
