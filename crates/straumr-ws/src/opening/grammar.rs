//! WebSocket-specific header checks and storage for parsed authorities.

use crate::opening::{ConfigError, HeaderFault, SubprotocolFault};

pub(crate) use straumr_http_core::grammar::{
    Host, Origin, WebAuthority, is_scheme, is_token, list_elements, trim_ows,
};

/// What a policy compares of a [`WebAuthority`]. The name is a part of a text that
/// whoever holds this keeps beside it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place<T> {
    pub(crate) host: Host<T>,
    /// The one that is written.
    pub(crate) port: Option<u16>,
}

impl<T> Place<T> {
    pub(crate) fn map_name<U>(self, map: impl FnOnce(T) -> U) -> Place<U> {
        Place {
            host: self.host.map_name(map),
            port: self.port,
        }
    }
}

impl<'a> From<WebAuthority<&'a str>> for Place<&'a [u8]> {
    fn from(authority: WebAuthority<&'a str>) -> Self {
        Self {
            host: authority.host(),
            port: authority.port(),
        }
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

/// Checks the extra header at `index` of the caller's: a token name that is not reserved, for
/// HTTP, which has the proxy credentials too, or for the handshake, and a field value with no
/// control bytes.
pub(crate) fn check_extra(index: usize, name: &str, value: &[u8]) -> Result<(), ConfigError> {
    use crate::opening::fields::{ORIGIN, PREFIX};
    use straumr_http_core::fields::{ReservedHeader, validate_field};
    let refused = |fault| ConfigError::Header { index, fault };
    if let Some(reason) = ReservedHeader::for_name(name) {
        return Err(refused(HeaderFault::Reserved(reason)));
    }
    let begins = |prefix: &str| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    if name.eq_ignore_ascii_case(ORIGIN) || begins(PREFIX) {
        return Err(refused(HeaderFault::Handshake));
    }
    validate_field(name, value).map_err(|rule| refused(HeaderFault::Field(rule)))
}

/// Collect first, then reject duplicates in protocol error order.
#[derive(Default)]
pub(crate) enum Singleton<'a> {
    #[default]
    Missing,
    One(&'a [u8]),
    Repeated,
}

impl<'a> Singleton<'a> {
    pub(crate) fn add(&mut self, value: &'a [u8]) {
        *self = match self {
            Self::Missing => Self::One(value),
            Self::One(_) | Self::Repeated => Self::Repeated,
        };
    }

    pub(crate) fn one(&self) -> Option<&'a [u8]> {
        match self {
            Self::One(value) => Some(value),
            _ => None,
        }
    }
}

pub(crate) struct Offers<'a> {
    tokens: [&'a str; crate::tuning::MAX_PROTOCOLS],
    len: usize,
}

impl<'a> Offers<'a> {
    pub(crate) fn new() -> Self {
        Self {
            tokens: [""; crate::tuning::MAX_PROTOCOLS],
            len: 0,
        }
    }

    pub(crate) fn insert(&mut self, token: &'a [u8]) -> Result<(), SubprotocolFault> {
        let token = checked_protocol(token, self.len, |s| !self.tokens().contains(&s))?;
        *self
            .tokens
            .get_mut(self.len)
            .ok_or(SubprotocolFault::TooMany {
                count: self.len + 1,
                limit: crate::tuning::MAX_PROTOCOLS,
            })? = token;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn tokens(&self) -> &[&'a str] {
        &self.tokens[..self.len]
    }
}

/// Syntax and uniqueness are common. Received offers use a bounded array
/// of borrows, while configured server preferences have no wire count limit.
fn checked_protocol<'a>(
    bytes: &'a [u8],
    index: usize,
    insert: impl FnOnce(&'a str) -> bool,
) -> Result<&'a str, SubprotocolFault> {
    let token = core::str::from_utf8(bytes)
        .ok()
        .filter(|token| is_token(token.as_bytes()))
        .ok_or(SubprotocolFault::Malformed(index))?;
    if !insert(token) {
        return Err(SubprotocolFault::Repeated(index));
    }
    Ok(token)
}

use std::sync::Arc;
use straumr_base::wipe::Zeroizing;

/// A configured WebSocket protocol. A selection shares the exact entry
/// that authorized it. It may contain a credential.
#[derive(Clone)]
pub struct Subprotocol(Arc<Zeroizing<String>>);

impl core::ops::Deref for Subprotocol {
    type Target = str;
    fn deref(&self) -> &str {
        self.0.as_str()
    }
}
impl AsRef<str> for Subprotocol {
    fn as_ref(&self) -> &str {
        self
    }
}
impl PartialEq for Subprotocol {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for Subprotocol {}
impl core::fmt::Debug for Subprotocol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Subprotocol")
            .field("bytes", &self.len())
            .finish()
    }
}

impl Subprotocol {
    pub(crate) fn list(tokens: &[&str]) -> Result<Vec<Self>, SubprotocolFault> {
        let mut seen = std::collections::HashSet::new();
        tokens
            .iter()
            .enumerate()
            .map(|(index, token)| {
                let token = checked_protocol(token.as_bytes(), index, |s| seen.insert(s))?;
                // configured: one protocol
                Ok(Self(Arc::new(Zeroizing::new(token.to_owned()))))
            })
            // configured: the preferences
            .collect()
    }
}

/// Keep the field ready to send. HTTP core validates all fields at its
/// own boundary, without knowing the rules for a WebSocket protocol.
#[derive(Clone, Default)]
pub(crate) struct SubprotocolOffer {
    entries: Vec<Subprotocol>,
    field: Zeroizing<String>,
}

impl PartialEq for SubprotocolOffer {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}
impl Eq for SubprotocolOffer {}

impl SubprotocolOffer {
    pub(crate) const fn none() -> Self {
        Self {
            entries: Vec::new(),
            field: Zeroizing::new(String::new()),
        }
    }

    pub(crate) fn new(tokens: &[&str]) -> Result<Self, SubprotocolFault> {
        if tokens.len() > crate::tuning::MAX_PROTOCOLS {
            return Err(SubprotocolFault::TooMany {
                count: tokens.len(),
                limit: crate::tuning::MAX_PROTOCOLS,
            });
        }
        let entries = Subprotocol::list(tokens)?;
        // configured: the validated offers, joined in one allocation
        let field = Zeroizing::new(tokens.join(", "));
        Ok(Self { entries, field })
    }

    pub(crate) fn value(&self) -> Option<&str> {
        (!self.entries.is_empty()).then_some(self.field.as_str())
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Subprotocol> {
        self.entries.iter()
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
            assert_eq!(straumr_http_core::grammar::is_protocol(s), ok, "{s:?}");
        }
    }

    #[test]
    fn an_offer_has_the_tokens_it_was_made_of() {
        for (tokens, value) in [
            (&[][..], None),
            (&["a"], Some("a")),
            (&["a", "b.c"], Some("a, b.c")),
        ] {
            let offer = SubprotocolOffer::new(tokens).unwrap();
            assert_eq!(offer.iter().map(|s| &**s).collect::<Vec<_>>(), tokens);
            assert_eq!(offer.value(), value);
        }
        assert_eq!(SubprotocolOffer::none().iter().count(), 0);
        assert!(SubprotocolOffer::new(&["a, b"]).is_err());
        assert!(SubprotocolOffer::new(&[""]).is_err());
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
