use super::*;
enum Method {
    Inactive,
    Auto,
    Unknown,
}
impl Method {
    fn read(line: &str) -> Self {
        match line.trim() {
            "" | "--" | "none" => Self::Inactive,
            "auto" => Self::Auto,
            _ => Self::Unknown,
        }
    }
}

/// In the compact layout an absent section contributes only its separator.
/// In the full layout even an empty method has its own line. Require a
/// complete match before trusting any association with a UUID.
pub(super) fn with_proxy<'a>(ids: &[&'a str], methods: &str) -> Option<Vec<&'a str>> {
    let decode = |full: bool| {
        let mut lines = methods.lines();
        let mut candidates = Vec::new();
        for (index, &id) in ids.iter().enumerate() {
            let method = lines.next()?;
            if !matches!(Method::read(method), Method::Inactive) {
                candidates.push(id);
            }
            if index + 1 < ids.len() && (full || !method.is_empty()) && !lines.next()?.is_empty() {
                return None;
            }
        }
        lines.next().is_none().then_some(candidates)
    };
    decode(true).or_else(|| decode(false))
}

/// The three lines of `nmcli -g proxy.method,proxy.pac-url,proxy.pac-script`.
/// Only `auto` is a choice. `none` is what every connection starts with.
pub(super) fn network_manager(output: &str) -> Option<SystemSettings> {
    let mut lines = output.splitn(3, '\n');
    match Method::read(lines.next()?) {
        Method::Auto => {}
        Method::Inactive => return None,
        Method::Unknown => return Some(SystemSettings::unreadable(Origin::NetworkManager)),
    }
    let unescape = |value: &str| {
        let text = crate::system::nmcli::unescape(value);
        (!text.trim().is_empty() && &*text != "--").then_some(text)
    };
    let mut s = crate::SystemRules::new(Origin::NetworkManager);
    // NetworkManager can report both. Its URL takes precedence.
    // Only two explicitly empty fields request discovery. Let the
    // engine decide whether a configured script defines the entry point.
    s.pac = match lines.next().and_then(unescape) {
        Some(url) => Some(PacSource::url(&url)),
        None => match lines.next() {
            Some(script) => unescape(script.trim()).map(|s| PacSource::inline(&s)),
            None => Some(PacSource::Unreadable),
        },
    };
    s.discovery = if s.pac.is_none() {
        crate::Discovery::Search
    } else {
        crate::Discovery::Off
    };
    Some(s.into())
}

// A vanished UUID makes nmcli exit unsuccessfully even when it printed
// earlier methods. Never associate a partial answer with a new list of IDs.
// Both attempts spend the same cutoff captured by the caller.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(super) fn active_proxy(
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
        // Each UUID and its selector take 42 bytes plus two argv pointers.
        // Keep the argument list small even on hosts with many profiles.
        for ids in ids.chunks(crate::tuning::NM_BATCH) {
            let candidates = if ids.len() > 1 {
                let mut args = vec!["-g", "proxy.method", "connection", "show"];
                for &id in ids {
                    args.extend(["uuid", id]);
                }
                let Some(methods) = query(&args)? else {
                    return Ok(None);
                };
                // Recheck every profile individually on incomplete framing.
                with_proxy(ids, &methods).unwrap_or_else(|| ids.to_vec())
            } else {
                ids.to_vec()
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
        }
        Ok(None)
    };
    let query = crate::SettingsHelper::Nmcli.query();
    let mut attempts = 1;
    loop {
        match lookup() {
            Err(
                error @ crate::LookupError::SettingsProgram {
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
