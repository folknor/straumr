//! WebSocket-specific header checks and storage for parsed authorities.

use crate::opening::{ConfigError, HeaderFault, SubprotocolFault};

pub(crate) use straumr_http_core::grammar::{
    Host, Origin, WebAuthority, is_protocol, is_scheme, is_token, list_elements, trim_ows,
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

/// One member looked for in the `#rule` lists of every field of a name. A
/// member that is not well formed spoils them all (fail closed).
#[derive(Default)]
pub(crate) struct Listed {
    found: bool,
    spoiled: bool,
}

impl Listed {
    pub(crate) fn connection_field(&mut self, name: &str, value: &[u8]) -> bool {
        if !name.eq_ignore_ascii_case(crate::opening::fields::CONNECTION) {
            return false;
        }
        self.read(value, crate::opening::fields::UPGRADE.as_bytes(), is_token);
        true
    }

    /// Reads one field: `token` is compared ASCII case-insensitively, and
    /// `valid` is the grammar of a member.
    pub(crate) fn read(&mut self, value: &[u8], token: &[u8], valid: fn(&[u8]) -> bool) {
        for member in list_elements(value) {
            self.found |= member.eq_ignore_ascii_case(token);
            self.spoiled |= !valid(member);
        }
    }

    pub(crate) fn outcome(&self) -> Listing {
        match self {
            Self { spoiled: true, .. } => Listing::Malformed,
            Self { found: true, .. } => Listing::Found,
            Self { .. } => Listing::Missing,
        }
    }
}

/// What [`Listed`] has come to.
pub(crate) enum Listing {
    Found,
    Missing,
    Malformed,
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
        let token = core::str::from_utf8(token)
            .ok()
            .filter(|token| is_token(token.as_bytes()))
            .ok_or(SubprotocolFault::Malformed(self.len))?;
        if self.tokens().contains(&token) {
            return Err(SubprotocolFault::Repeated(self.len));
        }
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

/// What a client offers, as the value of the field: the tokens, joined. Empty if it offers none.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SubprotocolOffer(String);

impl SubprotocolOffer {
    const SEPARATOR: &str = ", ";

    pub(crate) const fn none() -> Self {
        Self(String::new())
    }

    pub(crate) fn new(tokens: &[&str]) -> Result<Self, SubprotocolFault> {
        if tokens.len() > crate::tuning::MAX_PROTOCOLS {
            return Err(SubprotocolFault::TooMany {
                count: tokens.len(),
                limit: crate::tuning::MAX_PROTOCOLS,
            });
        }
        let mut offers = Offers::new();
        for token in tokens {
            offers.insert(token.as_bytes())?;
        }
        // configured: the validated offers
        Ok(Self(tokens.join(Self::SEPARATOR)))
    }

    /// The field value, if there is anything to offer.
    pub(crate) fn value(&self) -> Option<&str> {
        (!self.0.is_empty()).then_some(&self.0)
    }

    /// Every token. An empty offer has none, where splitting its text would give an empty one.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.value()
            .into_iter()
            .flat_map(|value| value.split(Self::SEPARATOR))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subprotocol(String);

impl Subprotocol {
    /// In the order of preference. It is no offer, so it may be longer than one.
    pub(crate) fn list(tokens: &[&str]) -> Result<Vec<Self>, SubprotocolFault> {
        let mut seen = std::collections::HashSet::new();
        tokens
            .iter()
            .enumerate()
            .map(|(index, &token)| {
                if !is_token(token.as_bytes()) {
                    return Err(SubprotocolFault::Malformed(index));
                }
                if !seen.insert(token) {
                    return Err(SubprotocolFault::Repeated(index));
                }
                // configured: one protocol
                Ok(Self(token.to_owned()))
            })
            // configured: the preferences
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
    fn an_offer_has_the_tokens_it_was_made_of() {
        for (tokens, value) in [
            (&[][..], None),
            (&["a"], Some("a")),
            (&["a", "b.c"], Some("a, b.c")),
        ] {
            let offer = SubprotocolOffer::new(tokens).unwrap();
            assert_eq!(offer.iter().collect::<Vec<_>>(), tokens);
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
