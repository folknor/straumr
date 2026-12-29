//! Authentication and cookie helpers.
use crate::RequestHead;
use std::io;
use straumr_base::base64;
use straumr_http_core::grammar::is_token;

use super::field::unique;
use crate::FieldError;
use FieldError::{Duplicate, Malformed, Unsupported};

fn credential<'a>(h: &RequestHead<'a>, scheme: &str) -> Result<Option<&'a str>, FieldError> {
    let Some(value) = unique(h, "authorization")? else {
        return Ok(None);
    };
    let (s, v) = value.split_once(' ').ok_or(Malformed)?;
    if !is_token(s.as_bytes()) {
        return Err(Malformed);
    }
    if !s.eq_ignore_ascii_case(scheme) {
        return Err(Unsupported);
    }
    let token = v.trim_start_matches(' ');
    let data = token.trim_end_matches('=');
    if data.is_empty()
        || !data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
    {
        return Err(Malformed);
    }
    Ok(Some(token))
}
pub fn bearer<'a>(h: &RequestHead<'a>) -> Result<Option<&'a str>, FieldError> {
    credential(h, "bearer")
}

#[derive(PartialEq, Eq)]
pub struct Basic {
    pub user: String,
    pub password: String,
}
impl std::fmt::Debug for Basic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Basic").finish_non_exhaustive()
    }
}
pub fn basic(h: &RequestHead<'_>) -> Result<Option<Basic>, FieldError> {
    let Some(token) = credential(h, "basic")? else {
        return Ok(None);
    };
    // The head also retains the login in Base64.
    let mut decoded = Vec::with_capacity(token.len().div_ceil(4) * 3);
    base64::decode(token.bytes(), |byte| decoded.push(byte)).map_err(|_| Malformed)?;
    let decoded = String::from_utf8(decoded).map_err(|_| Malformed)?;
    if decoded.chars().any(char::is_control) {
        return Err(Malformed);
    }
    let (user, password) = decoded.split_once(':').ok_or(Malformed)?;
    Ok(Some(Basic {
        user: user.into(),
        password: password.into(),
    }))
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
pub fn cookie<'a>(h: &RequestHead<'a>, key: &str) -> Result<Option<&'a str>, FieldError> {
    let mut matches = cookie_pairs(h).filter(|&(name, _)| name == key);
    let Some((_, value)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(Duplicate);
    }
    value.map(Some).ok_or(Malformed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieError {
    InvalidName,
    InvalidValue,
    SecureRequired,
}
impl std::fmt::Display for CookieError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "cookie name must be a token",
            Self::InvalidValue => "cookie value contains a forbidden byte",
            Self::SecureRequired => "cookie prefix requires secure transport",
        })
    }
}
impl std::error::Error for CookieError where Self: Send + Sync + 'static {}
impl From<CookieError> for io::Error {
    fn from(error: CookieError) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieTransport {
    Secure,
    Plain,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    Session,
    Delete,
    Seconds(std::num::NonZeroU64),
}

/// Host-only HttpOnly session cookie policy. Use secure on HTTPS, including behind a proxy.
pub struct SessionCookie<'a> {
    name: &'a str,
    transport: CookieTransport,
    lifetime: Lifetime,
}
impl<'a> SessionCookie<'a> {
    pub fn new(
        name: &'a str,
        transport: CookieTransport,
        lifetime: Lifetime,
    ) -> Result<Self, CookieError> {
        if !is_token(name.as_bytes()) {
            return Err(CookieError::InvalidName);
        }
        let prefixed = |prefix: &str| {
            name.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        };
        if transport == CookieTransport::Plain
            && (prefixed("__Host-") || prefixed("__Secure-") || prefixed("__Http-"))
        {
            return Err(CookieError::SecureRequired);
        }
        Ok(Self {
            name,
            transport,
            lifetime,
        })
    }
    pub fn encode(&self, value: &str) -> Result<String, CookieError> {
        if !cookie_value(value) {
            return Err(CookieError::InvalidValue);
        }
        let mut s = format!("{}={value}; Path=/; HttpOnly; SameSite=Lax", self.name);
        if self.transport == CookieTransport::Secure {
            s.push_str("; Secure");
        }
        match self.lifetime {
            Lifetime::Session => {}
            Lifetime::Delete => s.push_str("; Max-Age=0"),
            Lifetime::Seconds(age) => s.push_str(&format!("; Max-Age={age}")),
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConn, ServerEvent};

    #[test]
    fn http_prefixed_session_cookies_require_secure() {
        for name in ["__Http-id", "__hTtP-id", "__Host-Http-id"] {
            assert!(matches!(
                SessionCookie::new(name, CookieTransport::Plain, Lifetime::Session),
                Err(CookieError::SecureRequired)
            ));
            let cookie = SessionCookie::new(name, CookieTransport::Secure, Lifetime::Session)
                .unwrap()
                .encode("v")
                .unwrap();
            assert!(cookie.contains("; HttpOnly"));
            assert!(cookie.contains("; Secure"));
        }
        assert!(
            SessionCookie::new("__HttpOnly-id", CookieTransport::Plain, Lifetime::Session).is_ok()
        );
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
        let pair = |user: &str, password: &str| {
            Ok(Some(Basic {
                user: user.into(),
                password: password.into(),
            }))
        };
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
            assert!(basic_of(refused).is_err(), "{refused}");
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
        assert_eq!(cookie(&head, "good"), Ok(Some("a=b")));
        assert_eq!(cookie(&head, "empty"), Ok(Some("")));
        for name in ["bad name", "spaced", "quoted", "opaque", "duplicate"] {
            assert!(cookie(&head, name).is_err());
        }
    }
}
