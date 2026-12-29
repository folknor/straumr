use super::*;
/// Whether options such as `[$i]` or `[$ie]` have the one that locks a value
/// against the files that come later.
pub(super) fn locks(options: &str) -> bool {
    options
        .split('[')
        .filter_map(|option| option.strip_prefix('$'))
        .any(|option| option.contains('i'))
}

// The file is read again on refresh and can then name different variables.
// Keep the resolver's snapshot, wiping the values when it is dropped.
pub(super) type KdeEnvironment = BTreeMap<String, Zeroizing<Vec<u8>>>;

#[cfg(any(test, all(unix, not(target_os = "macos"))))]
pub(super) fn kde_variables(vars: crate::input::EnvironmentSnapshot) -> KdeEnvironment {
    vars.into_vars()
        .into_iter()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value)))
        .collect()
}

/// By key in lower case, each with whether it is locked. One can hold a login.
pub(super) type KdeValues = BTreeMap<String, (Zeroizing<String>, bool)>;

/// The `[Proxy Settings]` section of every `kioslaverc`, merged as KConfig
/// does it. The least important file is the first. Those before the user's
/// own are the administrator's, who can lock a key, the section or the file.
///
/// None without such a section. No file is asked for once nothing in it could
/// count, so a home that cannot be read does not matter behind a lock.
pub(super) fn merge_kde<E>(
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

pub(super) fn kde(values: &KdeValues, env: &KdeEnvironment) -> Option<SystemSettings> {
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
