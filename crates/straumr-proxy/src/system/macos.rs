//! macOS System Configuration, as `scutil --proxy` prints it.
use super::{Origin, SystemSettings};
use crate::{Bypass, Dialect, Scheme};
use std::collections::BTreeMap;

/// Plain values, and the items of the arrays at the top level.
#[derive(Debug, Default)]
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
    let on = |key: &str| text(key) == "1";
    let mut s = SystemSettings::new(Origin::MacOs);
    for (name, key, scheme) in [
        ("HTTP", "http", Scheme::Http),
        ("HTTPS", "https", Scheme::Http),
        ("SOCKS", "socks", Scheme::Socks5h),
    ] {
        if on(&format!("{name}Enable")) {
            let host = text(&format!("{name}Proxy"));
            // Switched on with nowhere to go.
            s.unreadable |= host.trim().is_empty();
            s.set_at(key, host, text(&format!("{name}Port")), scheme);
        }
    }
    s.auto_detect = on("ProxyAutoDiscoveryEnable");
    if on("ProxyAutoConfigEnable") {
        s.unreadable |= text("ProxyAutoConfigURLString").is_empty();
        s.pac_url = Some(text("ProxyAutoConfigURLString").to_string()).filter(|u| !u.is_empty());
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
pub(super) fn read(timeout: std::time::Duration) -> crate::Result<Option<SystemSettings>> {
    let dump = super::process::run("/usr/sbin/scutil", &["--proxy"], timeout)?.ok_or(
        crate::Error::SettingsProgram {
            program: "scutil",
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
            s.http.as_ref().unwrap().to_string(),
            "http://proxy.corp:3128"
        );
        assert_eq!(
            s.https.as_ref().unwrap().to_string(),
            "http://proxy.corp:3129"
        );
        assert!(s.socks.is_none());
        assert_eq!(s.pac_url.as_deref(), Some("http://pac.corp/proxy.pac"));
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
        assert!(!off.configured());
        for key in ["HTTPSEnable", "ProxyAutoConfigEnable"] {
            let lost = settings(&format!("<dictionary> {{\n  {key} : 1\n}}\n")).unwrap();
            let target = Target::parse("https://a.x/").unwrap();
            assert!(lost.manual(&target).is_err());
        }
        // Unbalanced output is read without a panic.
        let _ = settings("}\n}\na : <array> {\n x : y");
    }
}
