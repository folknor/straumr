use super::{Origin, PacSource, SystemSettings};
use crate::bypass::Bypass;
use crate::routing::RouteSlot;
use std::collections::BTreeMap;
use straumr_base::wipe::Zeroizing;
pub(super) type Values = BTreeMap<(String, String), Zeroizing<String>>;

/// GNOME's schema. MATE's network settings write it too. Some programs set or
/// read an `org.mate.system.proxy`, but no such schema was found in MATE's own
/// sources or in Debian, so it is not read.
pub(super) use crate::helpers::query::SCHEMA;

/// `gsettings list-recursively`: a schema, a key and a value on each line.
pub(super) fn parse_gsettings(output: &str) -> Values {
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
pub(super) fn escape(chars: &mut std::str::Chars<'_>) -> Option<char> {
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
pub(super) fn quoted(input: &mut &str) -> Option<Zeroizing<String>> {
    item(input).flatten()
}

/// A broken escape loses this item. Without a closing quote there is no
/// trustworthy boundary for the remaining entries.
fn item(input: &mut &str) -> Option<Option<Zeroizing<String>>> {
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
    *input = end.as_str().trim_start();
    let mut text = Zeroizing::new(String::with_capacity(
        chars.as_str().len() - end.as_str().len(),
    ));
    loop {
        match chars.next()? {
            '\\' => match escape(&mut chars) {
                Some(c) => text.push(c),
                None => return Some(None),
            },
            c if c == quote => break,
            c => text.push(c),
        }
    }
    Some(Some(text))
}

pub(super) fn strings(value: &str) -> Option<Vec<Option<Zeroizing<String>>>> {
    let mut rest = value
        .strip_prefix("@as ")
        .unwrap_or(value)
        .trim()
        .strip_prefix('[')?
        .trim_start();
    let mut out = Vec::new();
    while rest != "]" {
        out.push(item(&mut rest)?);
        if rest == "]" {
            break;
        }
        rest = rest.strip_prefix(',')?.trim_start();
    }
    Some(out)
}
/// None when the schema is missing. A mode that is not known is no choice to
/// go direct.
pub(super) fn gsettings(values: &Values) -> Option<SystemSettings> {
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
    let mut s = crate::system::SystemRules::new(Origin::Gnome);
    let mode = text(SCHEMA, "mode").unwrap_or_default();
    match mode.as_str() {
        "none" => {}
        "auto" => {
            let url = text(SCHEMA, "autoconfig-url");
            s.pac = url.map_or(Some(PacSource::Unreadable), |url| PacSource::location(&url));
            s.discovery = if s.pac.is_none() {
                crate::system::Discovery::Search
            } else {
                crate::system::Discovery::Off
            };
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
                        crate::routing::ProxySlot::Invalid(crate::routing::SlotFailure::Malformed),
                    );
                    continue;
                };
                // A zero port disables a slot even when it retains the
                // previous host.
                let port = raw(&child, "port").unwrap_or("");
                if port.is_empty() && raw(&child, "port").is_some() {
                    s.proxies.set(
                        slot,
                        crate::routing::ProxySlot::Invalid(crate::routing::SlotFailure::Malformed),
                    );
                    continue;
                }
                let enabled = !host.trim().is_empty() && port != "0";
                let endpoint = enabled.then_some((host.as_str(), port));
                s.set_at(slot, endpoint);
            }
            let http = format!("{SCHEMA}.http");
            let auth = raw(&http, "use-authentication").unwrap_or("false");
            let same = raw(SCHEMA, "use-same-proxy").unwrap_or("true");
            if !matches!(auth, "true" | "false") || !matches!(same, "true" | "false") {
                return Some(SystemSettings::unreadable(Origin::Gnome));
            }
            if auth == "true"
                && let crate::routing::ProxySlot::Set(list) = &s.proxies.http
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
                    proxy
                        .clone()
                        .with_credentials(crate::credentials::Credentials::new(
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
        }
        _ => return Some(SystemSettings::unreadable(Origin::Gnome)),
    }
    // GLib applies the list in both modes, in `auto` before the script.
    if mode.as_str() != "none" {
        s.bypass = match strings(raw(SCHEMA, "ignore-hosts").unwrap_or("[]")) {
            Some(ignored) => Bypass::native(
                ignored
                    .iter()
                    .map(|value| value.as_ref().map(|v| v.as_str())),
                s.origin.dialect(),
            ),
            None => Bypass::native([None], s.origin.dialect()),
        };
    }
    Some(s.into())
}
