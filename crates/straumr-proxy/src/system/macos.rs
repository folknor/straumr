//! macOS System Configuration, as `scutil --proxy` prints it.
use super::{Origin, PacSource, SystemSettings};
use crate::target::RouteSlot;
use crate::{Bypass, Dialect, proxy::Vocabulary};
use std::collections::BTreeMap;

/// Plain values, and the items of the arrays at the top level. No Debug: a
/// value can hold a login.
#[derive(Default)]
struct Dump {
    values: BTreeMap<String, String>,
    arrays: BTreeMap<String, Vec<String>>,
}
fn parse(output: &str) -> Dump {
    let mut dump = Dump::default();
    // Nested dictionaries hold per-interface settings, which do not count.
    let mut open: Vec<Option<String>> = Vec::new();
    for line in output.lines().map(str::trim) {
        if line == "}" {
            open.pop();
        } else if line.ends_with('{') {
            let array = line
                .strip_suffix("<array> {")
                .map(|s| s.trim().trim_end_matches(':').trim().to_string());
            open.push(array.filter(|_| open.len() == 1));
        } else if let Some((key, value)) = line.split_once(" : ") {
            match open.as_slice() {
                [_] => {
                    dump.values.insert(key.into(), value.into());
                }
                [_, Some(array)] => dump
                    .arrays
                    .entry(array.clone())
                    .or_default()
                    .push(value.into()),
                _ => {}
            }
        }
    }
    dump
}

pub(crate) fn settings(output: &str) -> Option<SystemSettings> {
    let dump = parse(output);
    if dump.values.is_empty() {
        return None;
    }
    let text = |key: &str| dump.values.get(key).map_or("", String::as_str);
    // As System Configuration reads its flags.
    let on = |key: &str| text(key).parse::<i64>().is_ok_and(|n| n != 0);
    let mut s = SystemSettings::new(Origin::MacOs);
    for (name, key) in [
        ("HTTP", RouteSlot::Http),
        ("HTTPS", RouteSlot::Https),
        ("FTP", RouteSlot::Ftp),
        ("SOCKS", RouteSlot::Fallback),
    ] {
        s.set_at(
            key,
            on(&format!("{name}Enable"))
                .then(|| (text(&format!("{name}Proxy")), text(&format!("{name}Port")))),
            Vocabulary::MacOs,
        );
    }
    s.auto_detect = on("ProxyAutoDiscoveryEnable");
    // While discovery is on configd publishes the script it found as if it
    // were configured, and it turns discovery off when one is configured. So
    // this location is discovery's, whose evaluation reads it afresh. Taken
    // for a configured one it would fail every connection of a network
    // without a script under `PacFailure::Error`, and outlive the network.
    if on("ProxyAutoConfigEnable") && !s.auto_detect {
        let url = text("ProxyAutoConfigURLString").trim();
        s.pac = Some(if url.is_empty() {
            PacSource::Unreadable
        } else {
            PacSource::Location(url.into())
        });
    }
    let exceptions = dump.arrays.get("ExceptionsList").into_iter().flatten();
    s.bypass = Bypass::from_entries(
        exceptions
            .map(String::as_str)
            .chain(on("ExcludeSimpleHostnames").then_some("<local>")),
        Dialect::MacOs,
    );
    Some(s)
}

#[cfg(target_os = "macos")]
pub(super) fn read(end: &straumr_http::Cutoff) -> crate::Result<Option<SystemSettings>> {
    let dump = super::process::run(crate::SettingsHelper::Scutil, &["--proxy"], end)?.ok_or(
        crate::Error::SettingsProgram {
            program: crate::SettingsHelper::Scutil,
            cause: crate::SettingsProgramFailure::Unavailable,
        },
    )?;
    Ok(settings(&dump))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Route, Target};

    const DUMP: &str = "<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  ExcludeSimpleHostnames : 1
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 3128
  HTTPProxy : proxy.corp
  HTTPSEnable : 1
  HTTPSPort : 3129
  HTTPSProxy : proxy.corp
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://pac.corp/proxy.pac
  SOCKSEnable : 0
  SOCKSPort : 1080
  SOCKSProxy : socks.corp
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPProxy : other.corp
      ExceptionsList : <array> {
        0 : everything.example
      }
    }
  }
}
";
    #[test]
    fn scutil_dump() {
        let s = settings(DUMP).unwrap();
        assert_eq!(
            s.proxies.http.expect_proxy().to_string(),
            "http://proxy.corp:3128"
        );
        assert_eq!(
            s.proxies.https.expect_proxy().to_string(),
            "http://proxy.corp:3129"
        );
        assert!(s.proxies.fallback.is_unset());
        assert_eq!(
            s.pac,
            Some(PacSource::Location("http://pac.corp/proxy.pac".into()))
        );
        for (url, direct) in [
            ("http://printer.local/", true),
            ("http://169.254.1.1/", true),
            ("http://intranet/", true),
            ("http://everything.example/", false),
        ] {
            let routes = s.manual(&Target::parse(url).unwrap()).unwrap();
            assert_eq!(routes == [Route::Direct], direct, "{url}");
        }
        assert!(settings("").is_none());
        assert!(settings("No proxy configuration available\n").is_none());
        let off = settings("<dictionary> {\n  HTTPEnable : 0\n}\n").unwrap();
        assert!(!off.covers_more_than_ftp());
        // `FTPPassive` in the dump above is not about proxies.
        assert!(s.proxies.ftp.is_unset());
        let ftp = |on: u8, host: &str| {
            let text = format!(
                "<dictionary> {{\n  FTPEnable : {on}\n  FTPPort : 8021\n  FTPProxy : {host}\n  \
                 SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : socks.corp\n}}\n"
            );
            settings(&text).unwrap()
        };
        let target = Target::parse("ftp://a.x/").unwrap();
        for (settings, expected) in [
            (ftp(1, "files.corp"), "http://files.corp:8021"),
            (ftp(0, "files.corp"), "socks5h://socks.corp:1080"),
        ] {
            let proxy = Route::Proxy(crate::Proxy::parse(expected).unwrap());
            assert_eq!(settings.manual(&target).unwrap(), [proxy]);
        }
        assert!(ftp(1, "ftp://files.corp").manual(&target).is_err());
        // An unreadable slot fails closed only for targets that select it.
        let lost = settings("<dictionary> {\n  HTTPSEnable : 1\n}\n").unwrap();
        assert!(
            lost.manual(&Target::parse("https://a.x/").unwrap())
                .is_err()
        );
        assert_eq!(
            lost.manual(&Target::parse("http://a.x/").unwrap()).unwrap(),
            [Route::Direct]
        );
        // The resolver handles an enabled script with a missing URL.
        let lost = settings("<dictionary> {\n  ProxyAutoConfigEnable : 1\n}\n").unwrap();
        assert_eq!(lost.pac, Some(PacSource::Unreadable));
        assert!(lost.covers_more_than_ftp());
        // What discovery found is not a script that somebody named.
        let found = settings(
            "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  \
             ProxyAutoConfigURLString : http://wpad/wpad.dat\n  \
             ProxyAutoDiscoveryEnable : 1\n}\n",
        )
        .unwrap();
        assert!(found.auto_detect);
        assert_eq!(found.pac, None);
        // Unbalanced output is read without a panic.
        let _ = settings("}\n}\na : <array> {\n x : y");
    }
}
