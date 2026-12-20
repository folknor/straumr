//! GNOME, MATE, KDE and NetworkManager settings.
use super::{Origin, SystemSettings};
use crate::{Bypass, Dialect, Result, Scheme};
use std::collections::BTreeMap;

type Values = BTreeMap<(String, String), String>;

/// `gsettings list-recursively`: a schema, a key and a value on each line.
fn parse_gsettings(output: &str) -> Values {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(3, ' ');
            let name = (parts.next()?.to_string(), parts.next()?.to_string());
            Some((name, parts.next()?.trim().to_string()))
        })
        .collect()
}
/// The strings of a GVariant value: one, or an array such as `['a', 'b']`.
fn strings(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\'' && c != '"' {
            continue;
        }
        let mut text = String::new();
        while let Some(d) = chars.next() {
            match d {
                '\\' => text.extend(chars.next()),
                d if d == c => break,
                d => text.push(d),
            }
        }
        out.push(text);
    }
    out
}
/// None when the schema is missing.
fn gsettings(values: &Values, schema: &str, origin: Origin) -> Option<SystemSettings> {
    let raw = |schema: &str, key: &str| {
        values
            .get(&(schema.to_string(), key.to_string()))
            .map_or("", String::as_str)
    };
    let text = |schema: &str, key: &str| strings(raw(schema, key)).pop().unwrap_or_default();
    let mut s = SystemSettings::new(origin);
    match text(schema, "mode").as_str() {
        "none" => {}
        "auto" => {
            s.pac_url = Some(text(schema, "autoconfig-url")).filter(|u| !u.trim().is_empty());
            s.auto_detect = s.pac_url.is_none();
        }
        "manual" => {
            for (key, scheme) in [
                ("http", Scheme::Http),
                ("https", Scheme::Http),
                ("socks", Scheme::Socks5h),
            ] {
                let child = format!("{schema}.{key}");
                s.set_at(key, &text(&child, "host"), raw(&child, "port"), scheme);
            }
            let http = format!("{schema}.http");
            if raw(&http, "use-authentication") == "true"
                && let Some(proxy) = s.http.take()
            {
                s.http = Some(proxy.with_credentials(crate::Credentials::new(
                    text(&http, "authentication-user"),
                    text(&http, "authentication-password"),
                )));
            }
            let ignored = strings(raw(schema, "ignore-hosts"));
            s.bypass = Bypass::from_entries(ignored.iter().map(String::as_str), Dialect::GSettings);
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
            for (name, key, scheme) in [
                ("httpproxy", "http", Scheme::Http),
                ("httpsproxy", "https", Scheme::Http),
                ("socksproxy", "socks", Scheme::Socks5h),
            ] {
                // `http://host 3128`, with the port after a space.
                let mut parts = get(name).split_whitespace();
                let host = parts.next().unwrap_or_default().trim_end_matches('/');
                match parts.next() {
                    Some(port) if port != "0" => s.set(key, &format!("{host}:{port}"), scheme),
                    _ => s.set(key, host, scheme),
                }
            }
            let dialect = if get("reversedexception").eq_ignore_ascii_case("true") {
                Dialect::KdeReversed
            } else {
                Dialect::Kde
            };
            s.bypass = Bypass::parse(get("noproxyfor"), dialect);
        }
        "2" => {
            s.pac_url = Some(get("proxy config script").to_string()).filter(|u| !u.is_empty());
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
    s.pac_url = unescape();
    s.pac_script = unescape().filter(|t| t.contains("FindProxyForURL"));
    s.auto_detect = s.pac_url.is_none() && s.pac_script.is_none();
    Some(s)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn read(timeout: std::time::Duration) -> Result<Option<SystemSettings>> {
    use super::process::run;
    use std::{env, path::PathBuf};
    let gnome = |schema: &str, origin| {
        let output = run("gsettings", &["list-recursively", schema], timeout)?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out), schema, origin)))
    };
    let kioslaverc = || {
        let dir = env::var_os("XDG_CONFIG_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(env::var_os("HOME")?).join(".config")));
        let Some(dir) = dir else { return Ok(None) };
        match std::fs::read_to_string(dir.join("kioslaverc")) {
            Ok(text) => Ok(kde(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(crate::Error::KdeSettings(error)),
        }
    };
    let network = || {
        let active = ["-g", "UUID", "connection", "show", "--active"];
        let uuids = run("nmcli", &active, timeout)?.unwrap_or_default();
        // A VPN often carries the proxy, so every connection is asked.
        for uuid in uuids.lines().map(str::trim).filter(|u| !u.is_empty()) {
            let fields = "proxy.method,proxy.pac-url,proxy.pac-script";
            let args = ["-g", fields, "connection", "show", uuid];
            let found = run("nmcli", &args, timeout)?;
            if let Some(settings) = found.and_then(|out| network_manager(&out)) {
                return Ok(Some(settings));
            }
        }
        Ok(None)
    };
    let desktop = env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    choose(
        &desktop,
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
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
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
        let http = s.http.clone().unwrap();
        assert_eq!(http.to_string(), "http://proxy.corp:3128");
        assert_eq!(
            http.credentials,
            Some(crate::Credentials::new("al'ice", "s3cret"))
        );
        assert!(!format!("{s:?}").contains("s3cret"));
        assert_eq!(s.https.as_ref().unwrap().port(), 3129);
        assert!(s.socks.is_none());
        assert!(direct(&s, "http://a.internal/") && direct(&s, "http://10.9.9.9/"));
        assert!(!direct(&s, "http://a.x/"));

        let s = gnome("org.gnome.system.proxy mode 'auto'").unwrap();
        assert!(s.auto_detect);
        let s = gnome(
            "org.gnome.system.proxy mode 'auto'\norg.gnome.system.proxy autoconfig-url 'http://p/x'",
        )
        .unwrap();
        assert!(!s.auto_detect && s.pac_url.as_deref() == Some("http://p/x"));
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
            s.http.as_ref().unwrap().to_string(),
            "http://proxy.corp:3128"
        );
        assert_eq!(
            s.socks.as_ref().unwrap().to_string(),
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
        assert_eq!(pac.pac_url.as_deref(), Some("http://p/x.pac"));
        assert!(kde("[Other]\nProxyType=1").is_none());
        let broken = mode("ProxyType=1\nhttpsProxy=http://p notaport").unwrap();
        let target = Target::parse("https://a.x/").unwrap();
        assert!(broken.manual(&target).is_err());
    }
    #[test]
    fn network_manager_settings() {
        assert!(network_manager("none\n\n\n").is_none());
        assert!(network_manager("auto\n\n\n").unwrap().auto_detect);
        let s = network_manager("auto\nhttp\\://p/x.pac\n\n").unwrap();
        assert_eq!(s.pac_url.as_deref(), Some("http://p/x.pac"));
        let s = network_manager("auto\n\nfunction FindProxyForURL(u, h) {}\n").unwrap();
        assert!(s.pac_script.is_some() && !s.auto_detect);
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
