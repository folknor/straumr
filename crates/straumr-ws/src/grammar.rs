//! WebSocket-specific header checks and storage for parsed authorities.

use crate::ConfigError;

pub(crate) use straumr_http_core::grammar::{
    Host, HostPort, Origin, is_protocol, is_token, list_elements, trim_ows,
};

/// Parsed authority backed by the original spelling. A registered name is
/// the prefix before the optional port. Literal addresses are kept by value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Authority<T> {
    pub(crate) text: T,
    host: Host<usize>,
    port: Option<u16>,
    empty_port: bool,
}

impl<T> Authority<T> {
    pub(crate) fn new(text: T, parsed: HostPort<'_>) -> Self {
        Self {
            text,
            host: parsed.host.map_name(<[u8]>::len),
            port: parsed.port,
            empty_port: parsed.empty_port,
        }
    }

    pub(crate) fn view<'a>(&self, text: &'a str) -> HostPort<'a> {
        HostPort {
            host: self.host.map_name(|len| &text.as_bytes()[..len]),
            port: self.port,
            empty_port: self.empty_port,
        }
    }
}

/// One member looked for in the `#rule` lists of every field of a name. A
/// member that is not well formed spoils them all (fail closed).
#[derive(Default)]
pub(crate) struct Listed {
    found: bool,
    spoiled: bool,
}

impl Listed {
    /// Reads one field: `token` is compared ASCII case-insensitively, and
    /// `valid` is the grammar of a member.
    pub(crate) fn read(&mut self, value: &[u8], token: &[u8], valid: fn(&[u8]) -> bool) {
        for member in list_elements(value) {
            self.found |= member.eq_ignore_ascii_case(token);
            self.spoiled |= !valid(member);
        }
    }

    pub(crate) fn ok(&self) -> bool {
        self.found && !self.spoiled
    }
}

/// RFC 6455 section 9.1 requires a well-formed offer even when we
/// decline it. Semicolons cannot occur even inside quoted values since
/// the unescaped value must itself be a token.
pub(crate) fn is_extension(member: &[u8]) -> bool {
    let mut parts = member.split(|&byte| byte == b';').map(trim_ows);
    parts.next().is_some_and(is_token)
        && parts.all(|param| {
            let Some(at) = param.iter().position(|&byte| byte == b'=') else {
                return is_token(param);
            };
            is_token(trim_ows(&param[..at])) && extension_value(trim_ows(&param[at + 1..]))
        })
}

fn extension_value(value: &[u8]) -> bool {
    let [b'"', quoted @ .., b'"'] = value else {
        return is_token(value);
    };
    let mut bytes = quoted.iter().copied();
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'\\' {
            let Some(escaped) = bytes.next() else {
                return false;
            };
            escaped
        } else {
            byte
        };
        if !is_token(&[byte]) {
            return false;
        }
    }
    !quoted.is_empty()
}

/// A path and query, with no fragment.
pub(crate) fn is_target(s: &str) -> bool {
    s.starts_with('/') && straumr_http_core::grammar::is_target_chars(s.as_bytes())
}

/// Reserve HTTP-managed fields and proxy credentials on every path into
/// the handshake, along with Origin and the WebSocket negotiation fields.
fn reserved(name: &str) -> bool {
    straumr_http_core::fields::ReservedHeader::for_name(name).is_some()
        || name.eq_ignore_ascii_case("origin")
        || name
            .get(..crate::fields::PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(crate::fields::PREFIX))
}

/// Checks an extra header: a token name that is not reserved, and a field
/// value with no control bytes.
pub(crate) fn check_extra(name: &str, value: &[u8]) -> Result<(), ConfigError> {
    if reserved(name) || straumr_http_core::fields::validate_field(name, value).is_err() {
        return Err(ConfigError::InvalidExtraHeader);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subprotocol(String);

impl Subprotocol {
    pub(crate) fn list(tokens: &[&str]) -> Result<Vec<Self>, ConfigError> {
        // budget: caller: one entry per configured protocol
        let mut seen = std::collections::HashSet::new();
        tokens
            .iter()
            .map(|&token| {
                if !is_token(token.as_bytes()) || !seen.insert(token) {
                    return Err(ConfigError::InvalidProtocol);
                }
                Ok(Self(token.to_owned()))
            })
            .collect()
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_http_core::grammar::is_field_value;

    #[test]
    fn test_list_elements() {
        let all = |v: &'static [u8]| list_elements(v).collect::<Vec<_>>();
        for empty in [&b""[..], b"   ", b",", b", ,"] {
            assert!(all(empty).is_empty());
        }
        assert_eq!(all(b"a,"), [b"a"]);
        assert_eq!(all(b",a ,\t, b c"), [&b"a"[..], b"b c"]);
        for (s, ok) in [
            (&b"websocket"[..], true),
            (b"HTTP/2.0", true),
            (b"a/", false),
            (b"/1", false),
            (b"a/b/c", false),
            (b"a b", false),
            (b"", false),
        ] {
            assert_eq!(is_protocol(s), ok, "{s:?}");
        }
    }

    #[test]
    fn test_field_value_and_token_every_byte() {
        for b in 0u8..=255 {
            let text = b == 9 || (b >= 0x20 && b != 0x7f);
            assert_eq!(is_field_value(&[b]), text, "{b:#x}");
            let token = b.is_ascii_graphic() && !b"\"(),/:;<=>?@[\\]{}".contains(&b);
            assert_eq!(is_token(&[b]), token, "{b:#x}");
        }
        assert!(!is_token(b""));
        assert_eq!(trim_ows(b"\x0ba\x0c"), b"\x0ba\x0c");
        assert_eq!(trim_ows(b" \t a b \t"), b"a b");
        assert_eq!(trim_ows(b"   "), b"");
    }
}
