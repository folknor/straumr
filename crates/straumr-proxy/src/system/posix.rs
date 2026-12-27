//! The settings that GNOME, MATE and others share, and those of KDE and
//! NetworkManager.
use super::{Origin, PacSource, SystemSettings};
use crate::target::RouteSlot;
use crate::{Bypass, Dialect, Result, proxy::Vocabulary};
use std::collections::BTreeMap;
use straumr_crypto::Zeroizing;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
use straumr_diagnostics::{Event, ProxyHelperQuery};

type Values = BTreeMap<(String, String), Zeroizing<String>>;

/// GNOME's schema. MATE's network settings write it too. Some programs set or
/// read an `org.mate.system.proxy`, but no such schema was found in MATE's own
/// sources or in Debian, so it is not read.
const SCHEMA: &str = "org.gnome.system.proxy";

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
/// A GVariant string escape after its backslash. Decode in place so
/// reading a password never creates an unwiped copy of it.
fn escape(chars: &mut std::str::Chars<'_>) -> Option<char> {
    Some(match chars.next()? {
        'a' => '\x07',
        'b' => '\x08',
        'f' => '\x0c',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\x0b',
        c @ ('u' | 'U') => {
            let count = if c == 'u' { 4 } else { 8 };
            let digits = chars.as_str().get(..count)?;
            let value = char::from_u32(u32::from_str_radix(digits, 16).ok()?)?;
            *chars = chars.as_str()[count..].chars();
            value
        }
        other => other,
    })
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
                '\\' => text.extend(escape(&mut chars)),
                d if d == c => break,
                d => text.push(d),
            }
        }
        out.push(Zeroizing::new(text));
    }
    out
}
/// None when the schema is missing. A mode that is not known is no choice to
/// go direct.
fn gsettings(values: &Values) -> Option<SystemSettings> {
    let raw = |schema: &str, key: &str| {
        values
            .get(&(schema.to_string(), key.to_string()))
            .map_or("", |value| value.as_str())
    };
    let text = |schema: &str, key: &str| strings(raw(schema, key)).pop().unwrap_or_default();
    if raw(SCHEMA, "mode").is_empty() {
        return None;
    }
    let mut s = SystemSettings::new(Origin::Gnome);
    match text(SCHEMA, "mode").as_str() {
        "none" => {}
        "auto" => {
            let url = text(SCHEMA, "autoconfig-url");
            s.pac = PacSource::location(&url);
            s.auto_detect = s.pac.is_none();
        }
        "manual" => {
            for (key, slot) in [
                ("http", RouteSlot::Http),
                ("https", RouteSlot::Https),
                ("ftp", RouteSlot::Ftp),
                ("socks", RouteSlot::Fallback),
            ] {
                let child = format!("{SCHEMA}.{key}");
                let host = text(&child, "host");
                // A zero port disables a slot even when it retains the
                // previous host.
                let port = raw(&child, "port");
                let enabled = !host.trim().is_empty() && port != "0";
                let endpoint = enabled.then_some((host.as_str(), port));
                s.set_at(slot, endpoint, Vocabulary::GSettings);
            }
            let http = format!("{SCHEMA}.http");
            if raw(&http, "use-authentication") == "true"
                && let crate::ProxySlot::Proxies(list) = &s.proxies.http
                && let [proxy] = list.as_slice()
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
            // HTTPS inherits the whole HTTP endpoint when it has none,
            // including its login or the fact that it was unreadable. Unless
            // the user turned that off, so do all other protocols when there
            // is no SOCKS proxy. FTP without its own is one of them. GLib also
            // takes the HTTP proxy when it cannot read the SOCKS one, which
            // would send the traffic to a proxy it was not meant for.
            if s.proxies.https.is_unset() {
                s.proxies.https.clone_from(&s.proxies.http);
            }
            // On by default, so also where the key is not listed.
            if s.proxies.fallback.is_unset() && raw(SCHEMA, "use-same-proxy") != "false" {
                s.proxies.fallback.clone_from(&s.proxies.http);
            }
            let ignored = strings(raw(SCHEMA, "ignore-hosts"));
            s.bypass = Bypass::from_entries(
                ignored.iter().map(|value| value.as_str()),
                Dialect::GSettings,
            );
        }
        _ => return Some(SystemSettings::unreadable(Origin::Gnome)),
    }
    Some(s)
}

/// Whether options such as `[$i]` or `[$ie]` have the one that locks a value
/// against the files that come later.
fn locks(options: &str) -> bool {
    options
        .split('[')
        .filter_map(|option| option.strip_prefix('$'))
        .any(|option| option.contains('i'))
}

// The file is read again on refresh and can then name different variables.
// Keep the resolver's snapshot, wiping the values when it is dropped.
type KdeEnvironment = BTreeMap<String, Zeroizing<Vec<u8>>>;

#[cfg(any(test, all(unix, not(target_os = "macos"))))]
fn kde_variables(vars: crate::resolver::EnvironmentSnapshot) -> KdeEnvironment {
    vars.into_vars()
        .into_iter()
        .filter_map(|(key, value)| {
            Some((
                key.into_string().ok()?,
                Zeroizing::new(value.into_encoded_bytes()),
            ))
        })
        .collect()
}

/// By key in lower case, each with whether it is locked. One can hold a login.
type KdeValues = BTreeMap<String, (Zeroizing<String>, bool)>;

/// The `[Proxy Settings]` section of every `kioslaverc`, merged as KConfig
/// does it. The least important file is the first. Those before the user's
/// own are the administrator's, who can lock a key, the section or the file.
///
/// None without such a section. No file is asked for once nothing in it could
/// count, so a home that cannot be read does not matter behind a lock.
fn merge_kde<E>(
    files: impl IntoIterator<Item = std::result::Result<Zeroizing<String>, E>>,
) -> std::result::Result<Option<KdeValues>, E> {
    let mut found = false;
    let mut values = KdeValues::new();
    for file in files {
        let file = file?;
        let mut inside = false;
        let mut lock_section = false;
        let mut lock_file = false;
        for line in file.lines().map(str::trim) {
            if line == "[$i]" {
                lock_file = true;
            } else if let Some(rest) = line.strip_prefix("[Proxy Settings]") {
                // Options can follow. A name would be a section inside this one.
                inside = rest.is_empty() || rest.starts_with("[$");
                found |= inside;
                lock_section |= inside && locks(rest);
            } else if line.starts_with('[') {
                inside = false;
            } else if inside && let Some((key, value)) = line.split_once('=') {
                // A key may carry options too, such as `ProxyType[$e]`.
                let (key, options) = key.split_once('[').unwrap_or((key, ""));
                let key = key.trim().to_ascii_lowercase();
                if values.get(&key).is_none_or(|(_, locked)| !locked) {
                    let value = Zeroizing::new(value.trim().to_string());
                    values.insert(key, (value, locks(options)));
                }
            }
        }
        if lock_section || lock_file {
            break;
        }
    }
    Ok(found.then_some(values))
}

fn kde(values: &KdeValues, env: &KdeEnvironment) -> Option<SystemSettings> {
    let get = |key: &str| values.get(key).map_or("", |(value, _)| value.as_str());
    let mut s = SystemSettings::new(Origin::Kde);
    match get("proxytype") {
        "" | "0" => {}
        mode @ ("1" | "4") => {
            // Plasma saves the variable name, including after Auto-Detect.
            // Resolve it only after merging all files and applying locks.
            let indirect = mode == "4";
            let lookup = |name: &str| {
                std::str::from_utf8(env.get(name)?)
                    .ok()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
            };
            for (name, key) in [
                ("httpproxy", RouteSlot::Http),
                ("httpsproxy", RouteSlot::Https),
                // The settings page before August 2026 put `ftp://` before a
                // host without a scheme. KIO took that for a gateway that
                // speaks FTP, so it is not read as an HTTP proxy here.
                ("ftpproxy", RouteSlot::Ftp),
                ("socksproxy", RouteSlot::Fallback),
            ] {
                let value = get(name);
                if value.is_empty() {
                    continue;
                }
                if indirect {
                    match lookup(value) {
                        Some(url) => s.set_endpoint(key, url, None, Vocabulary::Kde),
                        None => s.proxies.set(key, crate::ProxySlot::Unreadable),
                    }
                } else {
                    // `http://host 3128`, with the port after a space.
                    let endpoint = value.split_once(char::is_whitespace).unwrap_or((value, ""));
                    s.set_at(key, Some(endpoint), Vocabulary::Kde);
                }
            }
            let exceptions = get("noproxyfor");
            if indirect {
                if s.proxies.is_empty() {
                    return None;
                }
                // Only manual proxies can have a reversed list: the settings
                // page offers it for no other mode, and KIO ignored it in
                // this one. The key stays in the file when the mode changes,
                // and would send every host but the exceptions past the proxy.
                if !exceptions.is_empty()
                    && let Some(list) = lookup(exceptions)
                {
                    s.bypass = Bypass::parse(list, Dialect::Kde);
                }
            } else {
                // KConfig takes for true whatever does not say false. The wrong
                // way round, the list would send its hosts past the proxy.
                let reversed = get("reversedexception").to_ascii_lowercase();
                let dialect = match reversed.as_str() {
                    "" | "false" | "no" | "off" | "0" => Dialect::Kde,
                    _ => Dialect::KdeReversed,
                };
                s.bypass = Bypass::parse(exceptions, dialect);
            }
        }
        "2" => {
            let url = get("proxy config script");
            s.pac = Some(PacSource::location(url).unwrap_or(PacSource::Unreadable));
        }
        "3" => s.auto_detect = true,
        _ => return Some(SystemSettings::unreadable(Origin::Kde)),
    }
    Some(s)
}

fn first_proxy<'a>(ids: &[&'a str], methods: &str) -> Option<&'a str> {
    ids.iter()
        .copied()
        .zip(methods.lines().step_by(2))
        .find_map(|(id, method)| (!matches!(method.trim(), "" | "--" | "none")).then_some(id))
}

/// The three lines of `nmcli -g proxy.method,proxy.pac-url,proxy.pac-script`.
/// Only `auto` is a choice. `none` is what every connection starts with.
fn network_manager(output: &str) -> Option<SystemSettings> {
    let mut lines = output.splitn(3, '\n');
    match lines.next()?.trim() {
        "auto" => {}
        // A connection that is part of another one has no proxy settings.
        "" | "--" | "none" => return None,
        _ => return Some(SystemSettings::unreadable(Origin::NetworkManager)),
    }
    let unescape = |value: &str| {
        let text = super::nmcli::unescape(value.trim());
        (!text.is_empty() && text != "--").then_some(text)
    };
    let mut s = SystemSettings::new(Origin::NetworkManager);
    // NetworkManager can report both. Its URL takes precedence.
    // Only two explicitly empty fields request discovery. Let the
    // engine decide whether a configured script defines the entry point.
    s.pac = match lines.next().and_then(unescape) {
        Some(url) => Some(PacSource::location(&url).unwrap_or(PacSource::Unreadable)),
        None => match lines.next() {
            Some(script) => unescape(script).map(PacSource::Text),
            None => Some(PacSource::Unreadable),
        },
    };
    s.auto_detect = s.pac.is_none();
    Some(s)
}

#[cfg(all(unix, not(target_os = "macos")))]
#[derive(Default)]
pub(crate) struct DesktopEnvironment {
    desktop: String,
    variables: KdeEnvironment,
    /// Where KDE keeps its files, the least important directory first.
    config_dirs: Vec<std::path::PathBuf>,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl DesktopEnvironment {
    pub(crate) fn from_vars(vars: Vec<(std::ffi::OsString, std::ffi::OsString)>) -> Self {
        let vars = crate::resolver::EnvironmentSnapshot::new(vars, false);
        Self::from_snapshot(vars)
    }

    pub(crate) fn from_snapshot(vars: crate::resolver::EnvironmentSnapshot) -> Self {
        use std::{
            ffi::{OsStr, OsString},
            path::PathBuf,
        };
        let get = |key| vars.get(key);
        let shared = get("XDG_CONFIG_DIRS")
            .filter(|dirs| !dirs.is_empty())
            .map_or(OsStr::new("/etc/xdg"), OsString::as_os_str);
        // The variable has the most important one first.
        let mut config_dirs: Vec<_> = std::env::split_paths(shared)
            .filter(|dir| dir.is_absolute())
            .collect();
        config_dirs.reverse();
        // Relative roots would let the working directory supply proxy settings.
        let absolute = |key| get(key).map(PathBuf::from).filter(|dir| dir.is_absolute());
        config_dirs.extend(
            absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|h| h.join(".config"))),
        );
        let desktop = get("XDG_CURRENT_DESKTOP")
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_owned();
        let variables = if desktop.is_empty() || names_kde(&desktop) {
            kde_variables(vars)
        } else {
            KdeEnvironment::new()
        };
        Self {
            desktop,
            config_dirs,
            variables,
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
static KDE_READS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::files::READERS);

/// Every `kioslaverc` in these directories. They are read on a thread that may be
/// left behind, since nothing interrupts the read of a file whose server is gone.
#[cfg(all(unix, not(target_os = "macos")))]
fn read_kde(
    dirs: &[std::path::PathBuf],
    end: &straumr_http::Cutoff,
) -> std::result::Result<Option<KdeValues>, crate::FileFailure> {
    use crate::{
        FileFailure as Failure,
        aside::{aside, bounded::read_within},
    };
    if dirs.is_empty() {
        return Ok(None);
    }
    if end.expired() {
        return Err(Failure::Deadline);
    }
    let (dirs, until) = (dirs.to_vec(), end.clone());
    aside(end, &KDE_READS, move |_slot| {
        let mut left = crate::tuning::files::BYTES;
        let mut text = |dir: &std::path::PathBuf| {
            // The file before can have taken any time.
            if until.expired() {
                return Err(Failure::Deadline);
            }
            let file = match std::fs::File::open(dir.join("kioslaverc")) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(Failure::Open(error)),
            };
            let bytes = read_within(file, left, &until)?;
            left -= bytes.len();
            let text = std::str::from_utf8(&bytes).map_err(|_| Failure::InvalidUtf8)?;
            Ok(Some(Zeroizing::new(text.to_owned())))
        };
        merge_kde(dirs.iter().filter_map(|dir| text(dir).transpose()))
    })
    .unwrap_or_else(|why| Err(why.into()))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn read(
    end: &straumr_http::Cutoff,
    env: &DesktopEnvironment,
    helpers: &super::HelperEnvironment,
    reports: &crate::work::Reports,
) -> Result<Option<SystemSettings>> {
    read_with(end, env, reports, |program, args, end| {
        super::process::execute(helpers, program, args, end)
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_with(
    end: &straumr_http::Cutoff,
    env: &DesktopEnvironment,
    reports: &crate::work::Reports,
    execute: impl Fn(crate::SettingsHelper, &[&str], &straumr_http::Cutoff) -> super::process::Output,
) -> Result<Option<SystemSettings>> {
    let run = |program, args: &[&str], nothing: fn(i32) -> bool| {
        let query = match program {
            crate::SettingsHelper::Gsettings => ProxyHelperQuery::GnomeSettings,
            crate::SettingsHelper::Nmcli => ProxyHelperQuery::NetworkManagerSettings,
        };
        super::process::classify(reports, query, execute(program, args, end), nothing)
            .map_err(|cause| crate::Error::SettingsProgram { program, cause })
    };
    let gnome = || {
        let args = ["list-recursively", SCHEMA];
        let output = run(crate::SettingsHelper::Gsettings, &args, |_| true)?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out))))
    };
    let kioslaverc = || {
        let values = read_kde(&env.config_dirs, end).map_err(crate::Error::KdeSettings)?;
        Ok(values.and_then(|values| kde(&values, &env.variables)))
    };
    let network = || {
        active_proxy(reports, |args| {
            run(crate::SettingsHelper::Nmcli, args, |code| code != 10)
        })
    };
    choose(&env.desktop, &gnome, &kioslaverc, &network)
}

// A vanished UUID makes nmcli exit unsuccessfully even when it printed
// earlier methods. Never associate a partial answer with a new list of IDs.
// Both attempts spend the same cutoff captured by the caller.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn active_proxy(
    reports: &crate::work::Reports,
    mut query: impl FnMut(&[&str]) -> Result<Option<Zeroizing<String>>>,
) -> Result<Option<SystemSettings>> {
    let mut lookup = || {
        let active = ["-g", "UUID", "connection", "show", "--active"];
        let Some(uuids) = query(&active)? else {
            return Ok(None);
        };
        // Ask for methods together, in active order. Fetch the winning
        // profile separately since an inline script can contain nmcli's
        // blank record separator.
        let ids: Vec<_> = uuids
            .lines()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .collect();
        let mut args = vec!["-g", "proxy.method", "connection", "show"];
        for &id in &ids {
            args.extend(["uuid", id]);
        }
        if ids.is_empty() {
            return Ok(None);
        }
        let Some(methods) = query(&args)? else {
            return Ok(None);
        };
        let Some(id) = first_proxy(&ids, &methods) else {
            return Ok(None);
        };
        let fields = "proxy.method,proxy.pac-url,proxy.pac-script";
        let args = ["-g", fields, "connection", "show", "uuid", id];
        Ok(query(&args)?.and_then(|out| network_manager(&out)))
    };
    for _ in 0..2 {
        match lookup() {
            Err(crate::Error::SettingsProgram {
                program: crate::SettingsHelper::Nmcli,
                cause: crate::SettingsProgramFailure::Exit(Some(10)),
            }) => {}
            result => return result,
        }
    }
    // The first time it was asked again. Now it counts as having nothing to read.
    reports.push(Event::ProxyHelperFailed {
        query: ProxyHelperQuery::NetworkManagerSettings,
        code: 10,
    });
    Ok(None)
}

fn names_kde(desktop: &str) -> bool {
    desktop
        .split(':')
        .any(|name| name.eq_ignore_ascii_case("KDE"))
}

type Reader<'a> = &'a dyn Fn() -> Result<Option<SystemSettings>>;
/// The settings of the running desktop. Those of another desktop are often
/// left over and never consulted. KDE has its own, and every other desktop,
/// MATE included, is taken to use GNOME's. With no desktop named, the first one
/// that configures a proxy wins.
///
/// A proxy for FTP alone wins only if nothing else is configured anywhere.
/// Otherwise it would keep the proxies and scripts of the sources after it from
/// every other target.
fn choose(
    desktop: &str,
    gnome: Reader<'_>,
    kde: Reader<'_>,
    network: Reader<'_>,
) -> Result<Option<SystemSettings>> {
    let readers: &[Reader<'_>] = if names_kde(desktop) {
        &[kde, network]
    } else if desktop.is_empty() {
        &[gnome, kde, network]
    } else {
        &[gnome, network]
    };
    let (mut ftp, mut first) = (None, None);
    for read in readers {
        match read()? {
            Some(s) if s.covers_more_than_ftp() => return Ok(Some(s)),
            Some(s) if !s.proxies.is_empty() => ftp = ftp.or(Some(s)),
            s => first = first.or(s),
        }
    }
    Ok(ftp.or(first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Route, Target};

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn desktop_helpers_share_one_cutoff_and_classify_exits_before_decoding() {
        use crate::SettingsHelper::{Gsettings, Nmcli};
        use std::{
            cell::RefCell, os::unix::process::ExitStatusExt, process::ExitStatus, sync::Arc,
            time::Duration,
        };
        let end = straumr_http::Cutoff::after(
            Arc::new(straumr_http::SystemClock),
            Duration::from_secs(5),
        );
        let env =
            DesktopEnvironment::from_vars(vec![("XDG_CURRENT_DESKTOP".into(), "GNOME".into())]);
        let gnome = ["list-recursively", SCHEMA];
        let active = ["-g", "UUID", "connection", "show", "--active"];
        let methods = [
            "-g",
            "proxy.method",
            "connection",
            "show",
            "uuid",
            "a",
            "uuid",
            "b",
        ];
        let profile = [
            "-g",
            "proxy.method,proxy.pac-url,proxy.pac-script",
            "connection",
            "show",
            "uuid",
            "b",
        ];
        let exit = |code: i32, bytes: &[u8]| {
            Some((
                Zeroizing::new(bytes.to_vec()),
                ExitStatus::from_raw(code << 8),
            ))
        };
        type Call<'a> = (
            crate::SettingsHelper,
            &'a [&'a str],
            Option<super::super::process::Ended>,
        );
        let query = |calls: Vec<Call<'_>>| {
            let queue = RefCell::new(calls.into_iter());
            let result = read_with(&end, &env, &Default::default(), |program, args, cutoff| {
                assert!(std::ptr::eq(cutoff, &end));
                let (expected, arguments, output) = queue.borrow_mut().next().unwrap();
                assert_eq!(program, expected);
                assert_eq!(args, arguments);
                Ok(output)
            });
            assert_eq!(queue.into_inner().len(), 0);
            result
        };
        let auto = format!("{SCHEMA} mode 'auto'\n{SCHEMA} autoconfig-url 'http://p/x'\n");
        let winner = query(vec![(Gsettings, &gnome, exit(0, auto.as_bytes()))])
            .unwrap()
            .unwrap();
        assert_eq!(winner.origin, Origin::Gnome);
        let winner = query(vec![
            (Gsettings, &gnome, None),
            (Nmcli, &active, exit(0, b"a\nb\n")),
            (Nmcli, &methods, exit(10, b"auto\n\xff")),
            (Nmcli, &active, exit(0, b"a\nb\n")),
            (Nmcli, &methods, exit(0, b"none\n\nauto\n")),
            (Nmcli, &profile, exit(0, b"auto\nhttp://p/x\n\n")),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(winner.origin, Origin::NetworkManager);
        assert_eq!(winner.pac, Some(PacSource::Location("http://p/x".into())));
        assert!(
            query(vec![
                (Gsettings, &gnome, exit(1, b"")),
                (Nmcli, &active, exit(8, b""))
            ])
            .unwrap()
            .is_none()
        );
        let signal = Some((Zeroizing::new(Vec::new()), ExitStatus::from_raw(9)));
        assert!(matches!(
            query(vec![(Gsettings, &gnome, signal)]),
            Err(crate::Error::SettingsProgram {
                program: Gsettings,
                cause: crate::SettingsProgramFailure::Exit(None)
            })
        ));
    }

    #[test]
    fn active_methods_follow_profile_order() {
        let ids = ["bridge", "vpn", "wifi"];
        assert_eq!(first_proxy(&ids, "none\n\nauto\n\nauto\n"), Some("vpn"));
        assert_eq!(first_proxy(&ids, "\n\n--\n\nnone\n"), None);
        assert_eq!(first_proxy(&ids, "new\n\nauto\n"), Some("bridge"));
    }

    #[test]
    fn vanished_profiles_restart_from_the_active_list_once() {
        for lost in [1, 2] {
            let mut calls = 0;
            let missing = || {
                Err(crate::Error::SettingsProgram {
                    program: crate::SettingsHelper::Nmcli,
                    cause: crate::SettingsProgramFailure::Exit(Some(10)),
                })
            };
            let settings = active_proxy(&Default::default(), |args| {
                let step = calls;
                calls += 1;
                let output = match step {
                    0 => {
                        assert_eq!(args.last(), Some(&"--active"));
                        "old\nvpn"
                    }
                    1 if lost == 1 => return missing(),
                    1 => "auto\n\nnone",
                    2 if lost == 2 => return missing(),
                    n if n == lost + 1 => {
                        assert_eq!(args.last(), Some(&"--active"));
                        "vpn"
                    }
                    n if n == lost + 2 => {
                        assert_eq!(&args[4..], &["uuid", "vpn"]);
                        "auto"
                    }
                    _ => {
                        assert_eq!(&args[4..], &["uuid", "vpn"]);
                        "auto\n--\n--"
                    }
                };
                Ok(Some(Zeroizing::new(output.to_owned())))
            })
            .unwrap()
            .unwrap();
            assert!(settings.auto_detect);
            assert_eq!(calls, lost + 4);
        }
    }

    #[test]
    fn missing_profiles_retry_once_and_other_exits_are_final() {
        for code in [1, 10] {
            let mut calls = 0;
            let result = active_proxy(&Default::default(), |args| {
                calls += 1;
                if args.last() == Some(&"--active") {
                    return Ok(Some(Zeroizing::new("vpn".to_owned())));
                }
                Err(crate::Error::SettingsProgram {
                    program: crate::SettingsHelper::Nmcli,
                    cause: crate::SettingsProgramFailure::Exit(Some(code)),
                })
            });
            if code == 10 {
                assert!(result.unwrap().is_none());
                assert_eq!(calls, 4);
            } else {
                assert!(result.is_err());
                assert_eq!(calls, 2);
            }
        }
    }

    fn direct(s: &SystemSettings, url: &str) -> bool {
        s.manual(&Target::parse(url).unwrap()).unwrap() == [Route::Direct]
    }
    fn gnome(text: &str) -> Option<SystemSettings> {
        gsettings(&parse_gsettings(text))
    }
    fn merged(files: &[&str], env: &KdeEnvironment) -> Option<SystemSettings> {
        let files = files.iter().map(|text| Ok(Zeroizing::new((*text).into())));
        let values = merge_kde::<std::convert::Infallible>(files).unwrap();
        values.and_then(|values| super::kde(&values, env))
    }
    fn kde(text: &str) -> Option<SystemSettings> {
        merged(&[text], &KdeEnvironment::new())
    }

    /// Behind a lock nothing is read, and so nothing can fail.
    #[test]
    fn a_locked_kde_file_ends_the_reading() {
        let own = |text: &str| {
            let first = Ok(Zeroizing::new(text.to_string()));
            merge_kde([first, Err("the home")]).map(|values| values.is_some())
        };
        assert_eq!(own("[$i]\n[Proxy Settings]\nProxyType=0"), Ok(true));
        assert_eq!(own("[Proxy Settings][$i]\nProxyType=0"), Ok(true));
        assert_eq!(own("[$i]\n[Other]\nProxyType=0"), Ok(false));
        assert_eq!(own("[Proxy Settings]\nProxyType[$i]=0"), Err("the home"));
    }

    /// Nothing interrupts the opening of a pipe that nobody writes to.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_kioslaverc_that_cannot_be_read_in_time_is_left_behind() {
        use crate::{Error, FileFailure as Failure, Resolver};
        use std::time::Duration;
        let scratch = straumr_test_support::Scratch::new("kde-pipe");
        let file = scratch.path().join("kioslaverc");
        assert!(
            straumr_test_support::require_peer("mkfifo")
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        // Lets go of whoever still waits for a writer. For reading as well, or
        // it would wait for a reader itself.
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            let _released = wait.recv_timeout(Duration::from_secs(10));
            let both = std::fs::File::options().read(true).write(true).open(file);
            drop(both.unwrap());
        });
        let resolver = Resolver::builder()
            .environment([
                ("XDG_CURRENT_DESKTOP".into(), "KDE".into()),
                ("XDG_CONFIG_DIRS".into(), "relative".into()),
                (
                    "XDG_CONFIG_HOME".into(),
                    scratch.path().as_os_str().to_owned(),
                ),
            ] as [(std::ffi::OsString, std::ffi::OsString); 3])
            .lookup_timeout(Duration::from_millis(50))
            .build();
        let Err(Error::SystemRead(why)) = resolver.lookup(&Target::parse("http://a.x/").unwrap())
        else {
            panic!("a pipe without a writer has no settings");
        };
        assert!(
            matches!(*why, Error::KdeSettings(Failure::Deadline)),
            "{why:?}"
        );
        drop(done);
        writer.join().unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn kde_files_share_one_limit() {
        use crate::{FileFailure as Failure, tuning::files};
        let scratch = straumr_test_support::Scratch::new("kde-limit");
        let dirs = ["a", "b", "missing"].map(|dir| scratch.path().join(dir));
        let end = straumr_http::Cutoff::after(
            std::sync::Arc::new(straumr_http::SystemClock),
            std::time::Duration::from_secs(10),
        );
        let write = |dir: usize, bytes: &[u8]| {
            std::fs::create_dir_all(&dirs[dir]).unwrap();
            std::fs::write(dirs[dir].join("kioslaverc"), bytes).unwrap();
        };
        let mut half = b"[Proxy Settings]\nProxyType=3\n".to_vec();
        half.resize(files::BYTES / 2, b' ');
        write(0, &half);
        write(1, &half);
        assert!(read_kde(&dirs, &end).unwrap().is_some());
        half.push(b' ');
        write(1, &half);
        assert!(matches!(read_kde(&dirs, &end), Err(Failure::TooLong)));
        write(1, b"\xff");
        assert!(matches!(read_kde(&dirs, &end), Err(Failure::InvalidUtf8)));
        std::fs::remove_file(dirs[1].join("kioslaverc")).unwrap();
        std::fs::create_dir(dirs[1].join("kioslaverc")).unwrap();
        assert!(matches!(read_kde(&dirs, &end), Err(Failure::Read(_))));
    }

    /// Only a mode that says so means that there is nothing here.
    #[test]
    fn an_unknown_mode_is_not_an_absent_one() {
        let target = Target::parse("https://a.x/").unwrap();
        for (settings, origin) in [
            (gnome(&format!("{SCHEMA} mode 'other'")), Origin::Gnome),
            (gnome(&format!("{SCHEMA} mode ''")), Origin::Gnome),
            (kde("[Proxy Settings]\nProxyType=5"), Origin::Kde),
            (kde("[Proxy Settings]\nProxyType=manual"), Origin::Kde),
            (network_manager("other\n\n\n"), Origin::NetworkManager),
        ] {
            let settings = settings.unwrap();
            assert!(settings.covers_more_than_ftp(), "{origin:?}");
            assert!(matches!(
                settings.manual(&target),
                Err(crate::Error::InvalidSystemSettings(of)) if of == origin
            ));
        }
        for absent in ["", "\n\n", "--\n--\n--\n", "none\n\n\n"] {
            assert!(network_manager(absent).is_none(), "{absent:?}");
        }
    }

    #[test]
    fn discovery_kde_looks_up_the_merged_names_once() {
        let mut vars = kde_variables(crate::resolver::EnvironmentSnapshot::new(
            vec![
                ("REQUEST_METHOD".into(), "".into()),
                ("HTTP_PROXY".into(), "header".into()),
                ("HTTP_SKIP".into(), "*".into()),
                ("EMPTY".into(), "  ".into()),
                ("Office".into(), " https://u:p@p.example ".into()),
                ("ONLY".into(), "inside.example".into()),
            ],
            false,
        ));
        vars.insert("INVALID".into(), Zeroizing::new(vec![0xff]));
        let admin = "[Proxy Settings]\nProxyType=4\nhttpProxy[$i]=Office\nReversedException=true";
        let settings = |name: &str| {
            let user = format!(
                "[Proxy Settings]\nhttpProxy=changed\nhttpsProxy={name}\nNoProxyFor={name}"
            );
            merged(&[admin, &user], &vars).unwrap()
        };
        for name in [
            "office",
            "HTTP_PROXY",
            "HTTP_SKIP",
            "EMPTY",
            "INVALID",
            "proxy:3128",
        ] {
            let s = settings(name);
            let proxy = s.proxies.http.expect_proxy();
            assert_eq!(proxy.to_string(), "https://p.example:443");
            assert!(proxy.has_credentials());
            assert!(!direct(&s, "http://outside.example/"));
            assert_eq!(s.proxies.https, crate::ProxySlot::Unreadable);
        }
        // ReversedException is left over from the manual mode, and is not
        // taken for a list of the only hosts that use the proxy.
        let s = settings("ONLY");
        assert!(direct(&s, "http://inside.example/"));
        assert!(!direct(&s, "http://outside.example/"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn only_possible_kde_readers_keep_named_variables() {
        for (desktop, kept) in [("GNOME", false), ("", true), ("other:kDe", true)] {
            let env = DesktopEnvironment::from_vars(vec![
                ("XDG_CURRENT_DESKTOP".into(), desktop.into()),
                ("Office".into(), "first".into()),
            ]);
            assert_eq!(env.variables.contains_key("Office"), kept);
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn the_first_of_two_variables_with_one_name_counts() {
        let env = DesktopEnvironment::from_vars(vec![
            ("Office".into(), "first".into()),
            ("Office".into(), "second".into()),
        ]);
        assert_eq!(env.variables["Office"].as_slice(), b"first");
    }

    #[test]
    fn kde_files_are_merged_and_can_be_locked() {
        let proxy = |files: &[&str]| {
            let s = merged(files, &KdeEnvironment::new()).unwrap();
            match &s.proxies.http {
                slot if slot.is_unset() => "Unset".into(),
                slot @ crate::ProxySlot::Proxies(_) => slot.expect_proxy().to_string(),
                other => format!("{other:?}"),
            }
        };
        const OWN: &str = "[Proxy Settings]\nProxyType=0\nhttpProxy=http://own 1\n";
        let shared = |section: &str, option: &str| {
            format!("{section}\nProxyType{option}=1\nhttpProxy{option}=http://shared 1\n")
        };
        for (section, option, both) in [
            ("[Proxy Settings]", "", "Unset"),
            ("[Proxy Settings]", "[$e]", "Unset"),
            ("[Proxy Settings]", "[$i]", "http://shared:1"),
            ("[Proxy Settings]", "[$ie]", "http://shared:1"),
            ("[Proxy Settings]", "[$e][$i]", "http://shared:1"),
            ("[Proxy Settings][$i]", "", "http://shared:1"),
            ("[$i]\n[Proxy Settings]", "", "http://shared:1"),
        ] {
            let shared = shared(section, option);
            assert_eq!(proxy(&[&shared]), "http://shared:1", "{shared}");
            assert_eq!(proxy(&[&shared, OWN]), both, "{shared}");
        }
        // The user's file wins key by key.
        let shared = shared("[Proxy Settings]", "");
        let host = "[Proxy Settings]\nhttpProxy=http://own 1\n";
        assert_eq!(proxy(&[&shared, host]), "http://own:1");
        assert_eq!(proxy(&[&shared, "[Other]\nhttpProxy=x"]), "http://shared:1");
        assert!(kde("[Proxy Settings][Inner]\nProxyType=1").is_none());
        assert!(merged(&[], &KdeEnvironment::new()).is_none());
    }

    /// The list means the opposite, so nothing else than a no may be one.
    #[test]
    fn a_reversed_kde_list_is_known_by_any_yes() {
        for (value, reversed) in [
            ("true", true),
            ("True", true),
            ("1", true),
            ("yes", true),
            ("on", true),
            ("false", false),
            ("No", false),
            ("off", false),
            ("0", false),
            ("", false),
        ] {
            let s = kde(&format!(
                "[Proxy Settings]\nProxyType=1\nhttpProxy=http://p 1\n\
                 NoProxyFor=a.x\nReversedException={value}\n"
            ))
            .unwrap();
            assert_eq!(direct(&s, "http://a.x/"), !reversed, "{value}");
            assert_eq!(direct(&s, "http://b.x/"), reversed, "{value}");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn kde_directories_end_with_the_users_own() {
        let dirs = |vars: &[(&str, &str)]| {
            let vars: Vec<(std::ffi::OsString, std::ffi::OsString)> =
                vars.iter().map(|(k, v)| (k.into(), v.into())).collect();
            let env = DesktopEnvironment::from_vars(vars);
            let shown = env.config_dirs.iter().map(|dir| dir.to_str().unwrap());
            shown.collect::<Vec<_>>().join(" ")
        };
        for (vars, expected) in [
            (&[][..], "/etc/xdg"),
            (&[("HOME", "")], "/etc/xdg"),
            (&[("HOME", "relative")], "/etc/xdg"),
            (
                &[("HOME", "/h"), ("XDG_CONFIG_HOME", "relative")],
                "/etc/xdg /h/.config",
            ),
            (&[("HOME", "/h")], "/etc/xdg /h/.config"),
            (&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c")], "/etc/xdg /c"),
            (
                &[("HOME", "/h"), ("XDG_CONFIG_DIRS", "/first:relative:/last")],
                "/last /first /h/.config",
            ),
            (&[("XDG_CONFIG_DIRS", "")], "/etc/xdg"),
        ] {
            assert_eq!(dirs(vars), expected);
        }
    }

    #[test]
    fn discovery_gsettings_preserves_escaped_values() {
        let values = strings(r#"['a\tb', 'c\\d', 'x\ny', 'a\u0007b']"#);
        let decoded: Vec<_> = values.iter().map(|v| v.as_str()).collect();
        assert_eq!(decoded, ["a\tb", "c\\d", "x\ny", "a\u{7}b"]);
    }

    #[test]
    fn discovery_gnome_enabled_slots_and_https_default() {
        let settings = |port, https| {
            gnome(&format!(
                "{SCHEMA} mode 'manual'\n{SCHEMA} use-same-proxy false\n\
                {SCHEMA}.http host 'p'\n{SCHEMA}.http port {port}\n\
                {SCHEMA}.http use-authentication true\n\
                {SCHEMA}.http authentication-user 'alice'\n\
                {SCHEMA}.https host 'q'\n{SCHEMA}.https port {https}"
            ))
            .unwrap()
        };
        let off = settings("0", "0");
        assert!(off.proxies.is_empty());
        let inherited = settings("3128", "0");
        assert!(inherited.proxies.http.expect_proxy().has_credentials());
        assert_eq!(inherited.proxies.https, inherited.proxies.http);
        assert_eq!(
            settings("bad", "0").proxies.https,
            crate::ProxySlot::Unreadable
        );
        let own = settings("3128", "3129");
        assert!(!own.proxies.https.expect_proxy().has_credentials());
        assert_eq!(own.proxies.https.expect_proxy().host(), "q");
        for s in [off, inherited, own, settings("bad", "0")] {
            assert!(s.proxies.fallback.is_unset());
        }
    }

    #[test]
    fn a_gnome_http_proxy_is_used_for_all_protocols() {
        const HTTP: &str = "http host 'p'|http port 1|http use-authentication true|\
                            http authentication-user 'u'";
        let read = |same: &str, slots: &str| {
            let mut text = format!("{SCHEMA} mode 'manual'\n{SCHEMA} ignore-hosts ['near.x']\n");
            if !same.is_empty() {
                text += &format!("{SCHEMA} use-same-proxy {same}\n");
            }
            for line in slots.split('|') {
                text += &format!("{SCHEMA}.{line}\n");
            }
            gnome(&text).unwrap()
        };
        for (same, slots, imap, ftp) in [
            ("true", HTTP, "http://p:1", "http://p:1"),
            ("", HTTP, "http://p:1", "http://p:1"),
            ("false", HTTP, "direct", "direct"),
            // Off, or not there.
            ("true", "http host 'p'|http port 0", "direct", "direct"),
            ("true", "https host 'p'|https port 1", "direct", "direct"),
            // What cannot be read is not taken for unset, in either slot.
            ("true", "http host 'p'|http port bad", "refused", "refused"),
            ("false", "http host 'p'|http port bad", "direct", "direct"),
            (
                "true",
                "http host 'p'|http port 1|socks host 's'|socks port bad",
                "refused",
                "refused",
            ),
            (
                "true",
                "http host 'p'|http port 1|socks host 's'|socks port 2",
                "socks5h://s:2",
                "socks5h://s:2",
            ),
            (
                "true",
                "http host 'p'|http port 1|socks host 's'|socks port 0",
                "http://p:1",
                "http://p:1",
            ),
            (
                "true",
                "http host 'p'|http port 1|ftp host 'f'|ftp port 2",
                "http://p:1",
                "http://f:2",
            ),
        ] {
            let s = read(same, slots);
            let found = [via(&s, "imap://mail.x:143"), via(&s, "ftp://a.x/")];
            assert_eq!(found, [imap, ftp], "{same:?} {slots}");
            assert_eq!(via(&s, "imap://near.x:143"), "direct");
        }
        let s = read("true", HTTP);
        assert!(s.proxies.fallback.expect_proxy().has_credentials());
    }

    #[test]
    fn gnome_settings() {
        let s = gnome(
            "org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy ignore-hosts ['localhost', 'pc?.office', 'blå.office', '*.internal', '10.0.0.0/8', '::1']
org.gnome.system.proxy autoconfig-url 'http://stale/p.pac'
org.gnome.system.proxy use-same-proxy true
org.gnome.system.proxy.http host 'proxy.corp'
org.gnome.system.proxy.http port 3128
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'al\\'ice'
org.gnome.system.proxy.http authentication-password 'sø?ret'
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
            Some(crate::Credentials::new("al'ice", "sø?ret"))
        );
        assert!(!format!("{s:?}").contains("sø?ret"));
        assert_eq!(s.proxies.https.expect_proxy().port(), 3129);
        assert_eq!(s.proxies.fallback, s.proxies.http);
        assert!(direct(&s, "http://a.internal/") && direct(&s, "http://10.9.9.9/"));
        assert!(direct(&s, "http://blå.office/"));
        assert!(direct(&s, "http://pc1.office/"));
        assert!(!direct(&s, "http://pc12.office/"));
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
        assert!(!s.covers_more_than_ftp() && s.proxies.is_empty());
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
        assert!(!mode("ProxyType=0").unwrap().covers_more_than_ftp());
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
        let logged_in = mode("ProxyType=1\nhttpProxy=http://u:p@::1 3128").unwrap();
        assert_eq!(
            logged_in.proxies.http.expect_proxy().to_string(),
            "http://[::1]:3128"
        );
        let extra = mode("ProxyType=1\nhttpProxy=http://p 3128 extra").unwrap();
        assert_eq!(extra.proxies.http, crate::ProxySlot::Unreadable);
        let broken = mode("ProxyType=1\nhttpsProxy=http://p notaport").unwrap();
        let target = Target::parse("https://a.x/").unwrap();
        assert!(broken.manual(&target).is_err());
    }

    fn via(s: &SystemSettings, url: &str) -> String {
        match s.manual(&Target::parse(url).unwrap()).as_deref() {
            Ok([Route::Direct]) => "direct".into(),
            Ok([Route::Proxy(proxy)]) => proxy.to_string(),
            Err(crate::Error::InvalidSystemSettings(_)) => "refused".into(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_gnome_proxy_for_ftp() {
        let read = |host: &str, port: &str, rest: &str| {
            gnome(&format!(
                "{SCHEMA} mode 'manual'\n{SCHEMA}.ftp host '{host}'\n{SCHEMA}.ftp port {port}\n{rest}"
            ))
            .unwrap()
        };
        let gnome = |host: &str, port: &str, rest: &str| {
            let s = read(host, port, rest);
            [via(&s, "ftp://a.x/"), via(&s, "https://a.x/")]
        };
        assert_eq!(gnome("p", "3128", ""), ["http://p:3128", "direct"]);
        assert_eq!(gnome("ftp://p", "21", ""), ["refused", "direct"]);
        // HTTPS always inherits the HTTP proxy, and FTP only as one of all the
        // protocols. A proxy of its own does not borrow the login.
        let http = format!(
            "{SCHEMA} use-same-proxy false\n{SCHEMA}.http host 'q'\n{SCHEMA}.http port 1\n\
             {SCHEMA}.http use-authentication true\n{SCHEMA}.http authentication-user 'u'\n"
        );
        assert_eq!(gnome("p", "0", &http), ["direct", "http://q:1"]);
        let s = read("p", "2", &http);
        assert!(s.proxies.http.expect_proxy().has_credentials());
        assert!(!s.proxies.ftp.expect_proxy().has_credentials());
        let socks = format!("{SCHEMA}.socks host 's'\n{SCHEMA}.socks port 3\n");
        assert_eq!(gnome("p", "0", &socks), ["socks5h://s:3", "socks5h://s:3"]);
    }

    #[test]
    fn a_kde_proxy_for_ftp() {
        let manual = |value: &str| {
            let s = kde(&format!(
                "[Proxy Settings]\nProxyType=1\nftpProxy={value}\nsocksProxy=socks://s 3\n\
                 NoProxyFor=near.x"
            ))
            .unwrap();
            assert_eq!(via(&s, "https://a.x/"), "socks5h://s:3");
            assert_eq!(via(&s, "ftp://near.x/"), "direct");
            via(&s, "ftp://a.x/")
        };
        assert_eq!(manual("p 3128"), "http://p:3128");
        assert_eq!(manual("http://p 3128"), "http://p:3128");
        assert_eq!(manual("socks://p 3128"), "socks5h://p:3128");
        assert_eq!(manual("ftp://p 3128"), "refused");
        assert_eq!(manual(""), "socks5h://s:3");

        // The usual name of the variable, which is not read by itself.
        let vars = |value: &str| {
            KdeEnvironment::from([("FTP_PROXY".into(), Zeroizing::new(value.into()))])
        };
        let named = |value: &str| {
            let text = "[Proxy Settings]\nProxyType=4\nftpProxy=FTP_PROXY";
            let s = merged(&[text], &vars(value)).expect("a proxy is named");
            assert_eq!(via(&s, "https://a.x/"), "direct");
            via(&s, "ftp://a.x/")
        };
        assert_eq!(named("p:3128"), "http://p:3128");
        assert_eq!(named("ftp://p:21"), "refused");
        assert_eq!(named(""), "refused");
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
            let mac = {
                use super::super::macos::{Value, settings, tests as macos};
                settings(&macos::of([
                    ("HTTPEnable", Value::Number(1)),
                    ("HTTPProxy", macos::text(host)),
                    ("HTTPPort", Value::Number(port.parse().unwrap())),
                ]))
            };
            for settings in [linux, kde, mac] {
                assert_eq!(settings.unwrap().manual(&target).is_err(), invalid);
            }
        }
    }

    #[test]
    fn discovery_configured_script_is_never_replaced_by_wpad() {
        let s = network_manager("auto\n\nthrow 1;\n").unwrap();
        assert_eq!(s.pac, Some(PacSource::Text("throw 1;".into())));
        assert!(!s.auto_detect);
        let s = network_manager("auto\n  http\\://p/x  \n\n").unwrap();
        assert_eq!(s.pac, Some(PacSource::Location("http://p/x".into())));
        assert!(!s.auto_detect);
        let s = network_manager("auto\n").unwrap();
        assert_eq!(s.pac, Some(PacSource::Unreadable));
        assert!(!s.auto_detect);
    }

    #[test]
    fn discovery_separate_port_must_be_a_port() {
        for (host, port) in [
            ("proxy.example", "80/extra"),
            ("proxy.example", "80@other.example"),
            ("proxy.example/path", "bad"),
            ("proxy.example?query", "3128"),
            ("proxy.example:81", "3128"),
        ] {
            let mut s = SystemSettings::new(Origin::Gnome);
            s.set_at(RouteSlot::Http, Some((host, port)), Vocabulary::GSettings);
            assert_eq!(
                s.proxies.http,
                crate::ProxySlot::Unreadable,
                "{host} {port}"
            );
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
        assert_eq!(pick("GNOME:KDE", true, false, true), Origin::NetworkManager);
        // MATE and the others keep theirs in GNOME's schema.
        let network = of(Origin::NetworkManager, true);
        for desktop in ["MATE", "vendor:MaTe", "X-Cinnamon"] {
            assert_eq!(pick(desktop, true, true, true), Origin::Gnome);
            assert_eq!(pick(desktop, false, true, true), Origin::NetworkManager);
            // Without the schema.
            let found = choose(desktop, &|| Ok(None), &of(Origin::Kde, true), &network);
            assert_eq!(found.unwrap().unwrap().origin, Origin::NetworkManager);
        }
    }

    /// It takes no other target from the sources after it, and is not lost
    /// where these have nothing.
    #[test]
    fn a_proxy_for_ftp_alone_waits_for_the_other_sources() {
        let empty = |origin| move || Ok(Some(SystemSettings::new(origin)));
        let ftp = |origin, slot: crate::ProxySlot| {
            move || {
                let mut s = SystemSettings::new(origin);
                s.proxies.ftp = slot.clone();
                Ok(Some(s))
            }
        };
        let script = || {
            let mut s = SystemSettings::new(Origin::NetworkManager);
            s.auto_detect = true;
            Ok(Some(s))
        };
        let none = || Ok(None);
        let fails = || Err(crate::Error::MissingEngine);
        let gnome = empty(Origin::Gnome);
        let usable = crate::ProxySlot::from(crate::Proxy::parse("p").unwrap());
        for slot in [usable, crate::ProxySlot::Unreadable] {
            let of = |found: Result<Option<SystemSettings>>| found.unwrap().unwrap().origin;
            let kde = ftp(Origin::Kde, slot.clone());
            for desktop in ["", "KDE"] {
                let pick = |network: Reader<'_>| choose(desktop, &gnome, &kde, network);
                assert_eq!(of(pick(&none)), Origin::Kde);
                assert_eq!(of(pick(&script)), Origin::NetworkManager);
                // What cannot be read may cover the other targets.
                assert!(pick(&fails).is_err());
            }
            // The first of two.
            let gnome = ftp(Origin::Gnome, slot);
            assert_eq!(of(choose("", &gnome, &kde, &none)), Origin::Gnome);
        }
    }
}
