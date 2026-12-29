//! The settings that GNOME, MATE and others share, and those of KDE and
//! NetworkManager.
use super::{Origin, PacSource, SystemSettings};
use crate::RouteSlot;
use crate::{Bypass, Dialect, Result, proxy::Vocabulary};
use std::collections::BTreeMap;
use straumr_crypto::Zeroizing;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
use straumr_diagnostics::{Event, ProxyHelperQuery, report};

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
            Some((
                name,
                Zeroizing::new(parts.next().unwrap_or_default().trim().to_string()),
            ))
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
        c @ ('\\' | '\'' | '"') => c,
        _ => return None,
    })
}
/// Decode exactly one quoted GVariant string, preserving the remaining input.
fn quoted(input: &mut &str) -> Option<Zeroizing<String>> {
    let mut chars = input.trim_start().chars();
    let quote @ ('\'' | '"') = chars.next()? else {
        return None;
    };
    // Count just this string. Escapes only shorten it, so a password
    // never reallocates, even when a later escape fails.
    let mut end = chars.clone();
    loop {
        match end.next()? {
            '\\' => {
                end.next()?;
            }
            c if c == quote => break,
            _ => {}
        }
    }
    let mut text = Zeroizing::new(String::with_capacity(
        chars.as_str().len() - end.as_str().len(),
    ));
    loop {
        match chars.next()? {
            '\\' => text.push(escape(&mut chars)?),
            c if c == quote => break,
            c => text.push(c),
        }
    }
    *input = chars.as_str().trim_start();
    Some(text)
}

fn strings(value: &str) -> Option<Vec<Zeroizing<String>>> {
    let mut rest = value
        .strip_prefix("@as ")
        .unwrap_or(value)
        .trim()
        .strip_prefix('[')?
        .trim_start();
    let mut out = Vec::new();
    while rest != "]" {
        out.push(quoted(&mut rest)?);
        if rest == "]" {
            break;
        }
        rest = rest.strip_prefix(',')?.trim_start();
    }
    Some(out)
}
/// None when the schema is missing. A mode that is not known is no choice to
/// go direct.
fn gsettings(values: &Values) -> Option<SystemSettings> {
    let raw = |schema: &str, key: &str| {
        values
            .get(&(schema.to_string(), key.to_string()))
            .map(|value| value.as_str())
    };
    let text = |schema: &str, key: &str| {
        let mut rest = raw(schema, key).unwrap_or("''");
        let parsed = quoted(&mut rest)?;
        rest.is_empty().then_some(parsed)
    };
    if values.is_empty() {
        return None;
    }
    let mut s = SystemSettings::new(Origin::Gnome);
    match text(SCHEMA, "mode").unwrap_or_default().as_str() {
        "none" => {}
        "auto" => {
            let url = text(SCHEMA, "autoconfig-url");
            s.pac = url.map_or(Some(PacSource::Unreadable), |url| PacSource::location(&url));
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
                let Some(host) = text(&child, "host") else {
                    s.proxies.set(
                        slot,
                        crate::ProxySlot::Invalid(crate::SlotFailure::Malformed),
                    );
                    continue;
                };
                // A zero port disables a slot even when it retains the
                // previous host.
                let port = raw(&child, "port").unwrap_or("");
                if port.is_empty() && raw(&child, "port").is_some() {
                    s.proxies.set(
                        slot,
                        crate::ProxySlot::Invalid(crate::SlotFailure::Malformed),
                    );
                    continue;
                }
                let enabled = !host.trim().is_empty() && port != "0";
                let endpoint = enabled.then_some((host.as_str(), port));
                s.set_at(slot, endpoint, Vocabulary::GSettings);
            }
            let http = format!("{SCHEMA}.http");
            let auth = raw(&http, "use-authentication").unwrap_or("false");
            let same = raw(SCHEMA, "use-same-proxy").unwrap_or("true");
            if !matches!(auth, "true" | "false") || !matches!(same, "true" | "false") {
                return Some(SystemSettings::unreadable(Origin::Gnome));
            }
            if auth == "true"
                && let crate::ProxySlot::Set(list) = &s.proxies.http
                && let [proxy] = list.as_slice()
            {
                let (Some(user), Some(password)) = (
                    text(&http, "authentication-user"),
                    text(&http, "authentication-password"),
                ) else {
                    return Some(SystemSettings::unreadable(Origin::Gnome));
                };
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
            if s.proxies.fallback.is_unset() && same == "true" {
                s.proxies.fallback.clone_from(&s.proxies.http);
            }
            s.bypass = match strings(raw(SCHEMA, "ignore-hosts").unwrap_or("[]")) {
                Some(ignored) => Bypass::from_entries(
                    ignored.iter().map(|value| value.as_str()),
                    Dialect::GSettings,
                ),
                None => Bypass::native([None], Dialect::GSettings),
            };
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
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value)))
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
            } else if inside && !line.is_empty() && !line.starts_with(['#', ';']) {
                let Some((key, value)) = line.split_once('=') else {
                    // No key can repair or override an unidentifiable entry.
                    values.insert(String::new(), (Zeroizing::default(), true));
                    continue;
                };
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
    if values.contains_key("") {
        return Some(SystemSettings::unreadable(Origin::Kde));
    }
    match get("proxytype") {
        "0" => {}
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
                        None => s.proxies.set(
                            key,
                            crate::ProxySlot::Invalid(crate::SlotFailure::Malformed),
                        ),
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
                    && let Some(bytes) = env.get(exceptions)
                {
                    s.bypass = match std::str::from_utf8(bytes) {
                        Ok(list) => Bypass::parse(list, Dialect::Kde),
                        Err(_) => Bypass::native([None], Dialect::Kde),
                    };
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

/// The profiles that have proxy settings, in the order of `ids`.
fn with_proxy<'a>(ids: &[&'a str], methods: &str) -> Vec<&'a str> {
    // nmcli prints a blank separator between profiles. If a profile
    // lacks the proxy setting altogether (e.g. a bridge port), it prints
    // no field line for it. The separator alone accounts for that ID.
    // Also accept a full set of fields with explicit empty values.
    let mut lines = methods.lines();
    let full = lines.clone().count() == ids.len().saturating_mul(2).saturating_sub(1);
    let mut candidates = Vec::new();
    for &id in ids {
        let Some(method) = lines.next() else {
            break;
        };
        if !matches!(method.trim(), "" | "--" | "none") {
            candidates.push(id);
        }
        if full || !method.is_empty() {
            lines.next();
        }
    }
    candidates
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
    config_dirs: Vec<(crate::DesktopRoot, std::path::PathBuf)>,
    pub(crate) issues: Vec<crate::DesktopIssue>,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl DesktopEnvironment {
    #[cfg(test)]
    pub(crate) fn from_vars(
        vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        use crate::resolver::{EnvironmentSnapshot, hold_variables};
        let vars = hold_variables(vars.into_iter());
        Self::from_snapshot(EnvironmentSnapshot::new(vars, false))
    }

    pub(crate) fn from_snapshot(vars: crate::resolver::EnvironmentSnapshot) -> Self {
        use crate::{DesktopIssue as Issue, DesktopRoot as Root};
        use std::path::PathBuf;
        let get = |key| vars.get(key);
        let mut issues = Vec::new();
        let desktop = match get("XDG_CURRENT_DESKTOP").map(|s| s.to_str()) {
            Some(None) => {
                issues.push(Issue::InvalidDesktopEncoding);
                String::new()
            }
            Some(Some(name)) => name.to_owned(),
            None => String::new(),
        };
        let mut config_dirs = Vec::new();
        if desktop.is_empty() || names_kde(&desktop) {
            if let Some(shared) = get("XDG_CONFIG_DIRS").filter(|dirs| !dirs.is_empty()) {
                for (i, path) in std::env::split_paths(shared).enumerate() {
                    if path.is_absolute() {
                        config_dirs.push((Root::Shared(i), path));
                    } else {
                        issues.push(Issue::Relative(Root::Shared(i)));
                    }
                }
                config_dirs.reverse();
            } else {
                config_dirs.push((Root::DefaultShared, PathBuf::from("/etc/xdg")));
            }
            let mut absolute = |key, kind| {
                let path = PathBuf::from(get(key).filter(|s| !s.is_empty())?);
                if path.is_absolute() {
                    Some((kind, path))
                } else {
                    issues.push(Issue::Relative(kind));
                    None
                }
            };
            let user = absolute("XDG_CONFIG_HOME", Root::ConfigHome).or_else(|| {
                absolute("HOME", Root::Home).map(|(root, h)| (root, h.join(".config")))
            });
            if let Some(user) = user {
                config_dirs.push(user);
            } else {
                issues.push(Issue::MissingUserRoot);
            }
        } else if !desktop
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("GNOME") || name.eq_ignore_ascii_case("MATE"))
        {
            issues.push(Issue::UnknownDesktop);
        }
        let variables = if desktop.is_empty() || names_kde(&desktop) {
            kde_variables(vars)
        } else {
            KdeEnvironment::new()
        };
        Self {
            desktop,
            issues,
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
    dirs: &[(crate::DesktopRoot, std::path::PathBuf)],
    end: &straumr_http::Cutoff,
) -> Result<Option<KdeValues>> {
    use crate::{
        FileFailure as Failure,
        aside::{aside, bounded::read_within},
    };
    if dirs.is_empty() {
        return Ok(None);
    }
    if end.expired() {
        return Err(crate::Error::KdeSettings {
            root: None,
            cause: Failure::Deadline,
        });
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
        merge_kde(dirs.iter().filter_map(|(root, dir)| {
            text(dir)
                .map_err(|cause| crate::Error::KdeSettings {
                    root: Some(*root),
                    cause,
                })
                .transpose()
        }))
    })
    .unwrap_or_else(|why| {
        Err(crate::Error::KdeSettings {
            root: None,
            cause: why.into(),
        })
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn read(
    end: &straumr_http::Cutoff,
    env: &DesktopEnvironment,
    helpers: &super::HelperEnvironment,
) -> Result<Option<SystemSettings>> {
    read_with(end, env, |helper, program, args, end| {
        super::process::execute(helper, helpers, program, args, end)
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_with(
    end: &straumr_http::Cutoff,
    env: &DesktopEnvironment,
    execute: impl Fn(
        straumr_diagnostics::HelperInvocation,
        crate::SettingsHelper,
        &[&str],
        &straumr_http::Cutoff,
    ) -> super::process::Output,
) -> Result<Option<SystemSettings>> {
    let last = std::cell::Cell::new(None);
    let run = |program, args: &[&str]| {
        let query = match program {
            crate::SettingsHelper::Gsettings => ProxyHelperQuery::GnomeSettings,
            crate::SettingsHelper::Nmcli => ProxyHelperQuery::NetworkManagerSettings,
        };
        let helper = straumr_diagnostics::HelperInvocation::new(query);
        let done = execute(helper, program, args, end);
        last.set(
            done.as_ref()
                .ok()
                .and_then(|out| out.as_ref())
                .map(|(_, _, pid)| (helper, *pid)),
        );
        super::process::classify(helper, done)
            .map_err(|cause| crate::Error::SettingsProgram { program, cause })
    };
    let gnome = || {
        let args = ["list-recursively", SCHEMA];
        let output = run(crate::SettingsHelper::Gsettings, &args)?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out))))
    };
    let kioslaverc = || {
        let values = read_kde(&env.config_dirs, end)?;
        Ok(values.and_then(|values| kde(&values, &env.variables)))
    };
    let network = || {
        let result = active_proxy(|args| run(crate::SettingsHelper::Nmcli, args));
        if let Err(crate::Error::SettingsProgram {
            cause: crate::SettingsProgramFailure::Exit(Some(code)),
            ..
        }) = &result
            && let Some((helper, pid)) = last.get()
            && helper.query.exit(Some(*code)) == straumr_diagnostics::ProxyHelperExit::Vanished
        {
            report!(Event::ProxyHelperFailed {
                helper,
                pid,
                code: *code
            });
        }
        result
    };
    choose(&env.desktop, &gnome, &kioslaverc, &network)
}

// A vanished UUID makes nmcli exit unsuccessfully even when it printed
// earlier methods. Never associate a partial answer with a new list of IDs.
// Both attempts spend the same cutoff captured by the caller.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn active_proxy(
    mut query: impl FnMut(&[&str]) -> Result<Option<Zeroizing<String>>>,
) -> Result<Option<SystemSettings>> {
    let mut lookup = || {
        let active = ["-g", "UUID", "connection", "show", "--active"];
        let Some(uuids) = query(&active)? else {
            return Ok(None);
        };
        let ids: Vec<_> = uuids
            .lines()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .collect();
        // Ask several for their methods together, in active order, and fetch the
        // winning profile separately. That is a start of nmcli, some milliseconds,
        // once in a refresh. All fields of all profiles in one answer would save it,
        // but an inline script can contain nmcli's blank record separator and what
        // looks like the next record, and the scripts of all the others would count
        // for the limit of the output.
        let candidates = if ids.len() > 1 {
            let mut args = vec!["-g", "proxy.method", "connection", "show"];
            for &id in &ids {
                args.extend(["uuid", id]);
            }
            let Some(methods) = query(&args)? else {
                return Ok(None);
            };
            with_proxy(&ids, &methods)
        } else {
            ids
        };
        for id in candidates {
            let fields = "proxy.method,proxy.pac-url,proxy.pac-script";
            let args = ["-g", fields, "connection", "show", "uuid", id];
            let Some(out) = query(&args)? else {
                return Ok(None);
            };
            // One that has lost its settings since leaves it to the next. One that
            // cannot be read still wins.
            if let Some(settings) = network_manager(&out) {
                return Ok(Some(settings));
            }
        }
        Ok(None)
    };
    let query = ProxyHelperQuery::NetworkManagerSettings;
    let mut attempts = 1;
    loop {
        match lookup() {
            Err(
                error @ crate::Error::SettingsProgram {
                    program: crate::SettingsHelper::Nmcli,
                    cause: crate::SettingsProgramFailure::Exit(Some(code)),
                },
            ) if query.exit(Some(code)) == straumr_diagnostics::ProxyHelperExit::Vanished => {
                if attempts >= crate::tuning::NM_ATTEMPTS {
                    return Err(error);
                }
                attempts += 1;
            }
            result => return result,
        }
    }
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
mod tests;
