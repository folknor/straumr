use super::*;
/// The profiles that have proxy settings, in the order of `ids`.
pub(super) fn with_proxy<'a>(ids: &[&'a str], methods: &str) -> Vec<&'a str> {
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
pub(super) fn network_manager(output: &str) -> Option<SystemSettings> {
    let mut lines = output.splitn(3, '\n');
    match lines.next()?.trim() {
        "auto" => {}
        // A connection that is part of another one has no proxy settings.
        "" | "--" | "none" => return None,
        _ => return Some(SystemSettings::unreadable(Origin::NetworkManager)),
    }
    let unescape = |value: &str| {
        let text = crate::system::nmcli::unescape(value.trim());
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
