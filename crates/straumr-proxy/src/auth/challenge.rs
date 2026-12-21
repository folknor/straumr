//! Parse each Proxy-Authenticate field once for every authentication scheme.
use super::LoginScheme;
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};

#[derive(Default)]
pub(crate) struct Challenges {
    pub(super) list: Vec<Challenge>,
    malformed: bool,
}

impl Challenges {
    pub fn new<'a>(fields: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut offers = Self::default();
        for field in fields {
            match parse(field) {
                Some(mut list) => offers.list.append(&mut list),
                None => offers.malformed = true,
            }
        }
        offers
    }

    pub fn basic(&self) -> bool {
        self.list.iter().any(|c| c.scheme == "basic")
    }

    fn find(&self, scheme: LoginScheme) -> Option<&Challenge> {
        self.list
            .iter()
            .find(|c| c.scheme.eq_ignore_ascii_case(scheme.name()))
    }

    pub(super) fn offers(&self, scheme: LoginScheme) -> bool {
        self.find(scheme).is_some_and(|c| c.params.is_empty())
    }

    pub(super) fn token(&self, scheme: LoginScheme) -> Result<Option<Vec<u8>>> {
        let invalid = || {
            Error::Protocol(crate::ProxyViolation::Http(
                crate::HttpViolation::LoginToken,
            ))
        };
        // Once an exchange is under way, a broken field cannot masquerade
        // as a refusal or an omitted final token.
        if self.malformed {
            return Err(invalid());
        }
        let Some(offer) = self.find(scheme) else {
            return Ok(None);
        };
        if !offer.params.is_empty() {
            return Err(invalid());
        }
        offer
            .token68
            .as_ref()
            .map(|token| STANDARD.decode(token).map_err(|_| invalid()))
            .transpose()
    }
}

/// One challenge of a `Proxy-Authenticate` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Challenge {
    /// Lowercase.
    pub(super) scheme: String,
    token68: Option<String>,
    /// Names lowercase, values unquoted.
    params: Vec<(String, String)>,
}
impl Challenge {
    pub(super) fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
fn t68char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)
}

/// Every challenge in one field value, RFC 9110 section 11.6.1. None when
/// the value does not follow the grammar.
pub(super) fn parse(value: &[u8]) -> Option<Vec<Challenge>> {
    let mut at = 0;
    let ows = |at: &mut usize| {
        while value.get(*at).is_some_and(|b| matches!(b, b' ' | b'\t')) {
            *at += 1;
        }
    };
    let token = |at: &mut usize| {
        let start = *at;
        while value.get(*at).copied().is_some_and(tchar) {
            *at += 1;
        }
        std::str::from_utf8(&value[start..*at])
            .unwrap_or_default()
            .to_owned()
    };
    // An auth-param starting here, which leaves `at` past it.
    let param = |at: &mut usize| -> Option<Option<(String, String)>> {
        let start = *at;
        let name = token(at);
        ows(at);
        if name.is_empty() || value.get(*at) != Some(&b'=') {
            *at = start;
            return Some(None);
        }
        *at += 1;
        ows(at);
        let text = if value.get(*at) == Some(&b'"') {
            *at += 1;
            let mut text = Vec::new();
            loop {
                match *value.get(*at)? {
                    b'"' => break,
                    b'\\' => {
                        *at += 1;
                        text.push(*value.get(*at)?);
                    }
                    b => text.push(b),
                }
                *at += 1;
            }
            *at += 1;
            String::from_utf8(text).ok()?
        } else {
            let v = token(at);
            if v.is_empty() {
                // Not a parameter: token68 padding.
                *at = start;
                return Some(None);
            }
            v
        };
        Some(Some((name.to_ascii_lowercase(), text)))
    };
    let mut out: Vec<Challenge> = Vec::new();
    'challenges: loop {
        while value
            .get(at)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b','))
        {
            at += 1;
        }
        if at == value.len() {
            return Some(out);
        }
        let scheme = token(&mut at);
        if scheme.is_empty() {
            return None;
        }
        let mut challenge = Challenge {
            scheme: scheme.to_ascii_lowercase(),
            token68: None,
            params: Vec::new(),
        };
        let spaced = value.get(at) == Some(&b' ');
        ows(&mut at);
        if spaced && at < value.len() && value[at] != b',' {
            match param(&mut at)? {
                Some(first) => {
                    challenge.params.push(first);
                    // More parameters follow commas, until a new scheme.
                    loop {
                        let back = at;
                        ows(&mut at);
                        if value.get(at) != Some(&b',') {
                            at = back;
                            break;
                        }
                        while value
                            .get(at)
                            .is_some_and(|b| matches!(b, b' ' | b'\t' | b','))
                        {
                            at += 1;
                        }
                        match param(&mut at)? {
                            Some(p) => challenge.params.push(p),
                            None => {
                                out.push(challenge);
                                continue 'challenges;
                            }
                        }
                    }
                }
                None => {
                    let start = at;
                    while value.get(at).copied().is_some_and(t68char) {
                        at += 1;
                    }
                    if at == start {
                        return None;
                    }
                    while value.get(at) == Some(&b'=') {
                        at += 1;
                    }
                    challenge.token68 =
                        Some(String::from_utf8_lossy(&value[start..at]).into_owned());
                }
            }
        }
        ows(&mut at);
        if at < value.len() && value[at] != b',' {
            return None;
        }
        out.push(challenge);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenge_grammar() {
        let list = parse(b"Negotiate, NTLM TlRMTVNTUAAC==, Basic realm=\"a, \\\"b\\\"\", Digest nonce=x,qop=auth").unwrap();
        let schemes: Vec<_> = list.iter().map(|c| c.scheme.as_str()).collect();
        assert_eq!(schemes, ["negotiate", "ntlm", "basic", "digest"]);
        assert_eq!(list[1].token68.as_deref(), Some("TlRMTVNTUAAC=="));
        assert_eq!(list[2].param("realm"), Some("a, \"b\""));
        assert_eq!(list[3].param("qop"), Some("auth"));
        assert!(parse(b"Basic realm=\"open").is_none());
        assert!(parse(b"=").is_none());
    }
}
