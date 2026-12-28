//! Authentication and cookie helpers.
use crate::RequestHead;
use std::io;
use straumr_base::base64;
use straumr_http_core::grammar::is_token;

pub(super) fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub(super) fn unique<'a>(h: &RequestHead<'a>, name: &str) -> io::Result<Option<&'a str>> {
    let mut it = h.header_all(name);
    let value = it
        .next()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| invalid())?;
    if it.next().is_some() {
        return Err(invalid());
    }
    Ok(value)
}
fn credential<'a>(h: &RequestHead<'a>, scheme: &str) -> Option<&'a str> {
    let (s, v) = unique(h, "authorization").ok()??.split_once(' ')?;
    let token = v.trim_start_matches(' ');
    let data = token.trim_end_matches('=');
    (s.eq_ignore_ascii_case(scheme)
        && !data.is_empty()
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)))
    .then_some(token)
}
pub fn bearer<'a>(h: &RequestHead<'a>) -> Option<&'a str> {
    credential(h, "bearer")
}
pub fn basic(h: &RequestHead<'_>) -> Option<(String, String)> {
    let token = credential(h, "basic")?;
    // Not wiped: the head has the same login in Base64, and is not wiped either.
    let mut decoded = Vec::with_capacity(token.len().div_ceil(4) * 3);
    base64::decode(token.bytes(), |byte| decoded.push(byte)).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    if decoded.chars().any(char::is_control) {
        return None;
    }
    let (u, p) = decoded.split_once(':')?;
    Some((u.into(), p.into()))
}
fn cookie_value(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_graphic() && !b"\",;\\".contains(&b))
}
// Keep the name of malformed pairs so a lookup can reject a malformed
// occurrence of its key even when another occurrence is valid.
fn cookie_pairs<'a>(h: &RequestHead<'a>) -> impl Iterator<Item = (&'a str, Option<&'a str>)> {
    h.header_all("cookie")
        .flat_map(|line| line.split(|&b| b == b';'))
        .filter_map(|pair| {
            let pair = pair.trim_ascii();
            let equals = pair.iter().position(|&b| b == b'=')?;
            let (raw_name, raw_value) = (&pair[..equals], &pair[equals + 1..]);
            let name = std::str::from_utf8(raw_name.trim_ascii()).ok()?;
            let value = std::str::from_utf8(raw_value).ok().filter(|value| {
                name.len() == raw_name.len() && is_token(name.as_bytes()) && cookie_value(value)
            });
            Some((name, value))
        })
}

/// Iterate over valid cookie pairs in header order, including duplicates.
pub fn cookies<'a>(h: &RequestHead<'a>) -> impl Iterator<Item = (&'a str, &'a str)> {
    cookie_pairs(h).filter_map(|(name, value)| Some((name, value?)))
}

/// Return the unique valid occurrence of a cookie, failing closed if any
/// other occurrence of that name has an equals sign, even if malformed.
pub fn cookie<'a>(h: &RequestHead<'a>, key: &str) -> Option<&'a str> {
    let mut matches = cookie_pairs(h).filter(|&(name, _)| name == key);
    let (_, value) = matches.next()?;
    let value = value?;
    matches.next().is_none().then_some(value)
}
/// Host-only HttpOnly session cookie. Use secure on HTTPS, including behind a proxy.
/// Names beginning with `__Host-`, `__Secure-` or `__Http-` require secure.
pub fn session(name: &str, value: &str, secure: bool, max_age: Option<u64>) -> io::Result<String> {
    // Browsers know these prefixes in any case, and drop the cookie.
    let prefixed = |prefix: &str| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if !is_token(name.as_bytes())
        || !cookie_value(value)
        || (!secure && (prefixed("__Host-") || prefixed("__Secure-") || prefixed("__Http-")))
    {
        return Err(invalid());
    }
    let mut s = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax");
    if secure {
        s.push_str("; Secure");
    }
    if let Some(age) = max_age {
        s.push_str(&format!("; Max-Age={age}"));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConn, ServerEvent};

    #[test]
    fn http_prefixed_session_cookies_require_secure() {
        for name in ["__Http-id", "__hTtP-id", "__Host-Http-id"] {
            assert!(session(name, "v", false, None).is_err());
            let cookie = session(name, "v", true, None).unwrap();
            assert!(cookie.contains("; HttpOnly"));
            assert!(cookie.contains("; Secure"));
        }
        assert!(session("__HttpOnly-id", "v", false, None).is_ok());
    }

    #[test]
    fn basic_credentials_are_read_in_their_one_form() {
        let basic_of = |value: &str| {
            let request = format!("GET / HTTP/1.1\r\nHost: a\r\nAuthorization: {value}\r\n\r\n");
            let mut conn = ServerConn::new();
            assert_eq!(conn.feed(request.as_bytes()), request.len());
            let ServerEvent::Request(head) = conn.poll().unwrap() else {
                panic!("expected request");
            };
            basic(&head)
        };
        let pair = |user: &str, password: &str| Some((user.into(), password.into()));
        assert_eq!(basic_of("Basic dTpw"), pair("u", "p"));
        assert_eq!(basic_of("bASIC  dTpwOng="), pair("u", "p:x"));
        assert_eq!(basic_of("Basic Og=="), pair("", ""));
        for refused in [
            "Basic",
            "Basic dTpwOng",
            "Basic dTpwOnh=",
            "Basic dTpw====",
            "Basic dT pw",
            "Basic dTpw-_==",
            // No colon, a control character, and no UTF-8.
            "Basic dXA=",
            "Basic dToK",
            "Basic /zr/",
            "Bearer dTpw",
        ] {
            assert_eq!(basic_of(refused), None, "{refused}");
        }
    }

    #[test]
    fn cookies_share_pair_validation_and_lookup_requires_uniqueness() {
        let request = b"GET / HTTP/1.1\r\nHost: example\r\n\
            Cookie: good=a=b; empty=; bad name=x; spaced =x; quoted=\"x\"; opaque=\xff\r\n\
            Cookie: spaced=ok; duplicate=first\r\n\
            Cookie: duplicate=second\r\n\r\n";
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(request), request.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        assert_eq!(
            cookies(&head).collect::<Vec<_>>(),
            [
                ("good", "a=b"),
                ("empty", ""),
                ("spaced", "ok"),
                ("duplicate", "first"),
                ("duplicate", "second"),
            ]
        );
        assert_eq!(cookie(&head, "good"), Some("a=b"));
        assert_eq!(cookie(&head, "empty"), Some(""));
        for name in ["bad name", "spaced", "quoted", "opaque", "duplicate"] {
            assert_eq!(cookie(&head, name), None);
        }
    }
}
