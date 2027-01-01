//! Parse each Proxy-Authenticate field once for every authentication scheme.
use super::LoginScheme;
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use straumr_base::base64;
use straumr_http_core::grammar::{is_tchar, is_token, list_elements, trim_ows};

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
        self.list.iter().any(|c| c.scheme == Scheme::Basic)
    }

    fn find(&self, scheme: LoginScheme) -> Option<&Challenge> {
        self.list
            .iter()
            .find(|c| c.scheme == Scheme::Provider(scheme))
    }

    pub(super) fn offers(&self, scheme: LoginScheme) -> bool {
        self.find(scheme).is_some_and(|c| match &c.body {
            Body::Bare => true,
            Body::Parameters(_) => false,
            Body::Token68(token) => base64::decode(token.bytes(), |_| ()).is_ok(),
        })
    }

    /// The token of the proxy. It is not wiped, and neither is the reply that it came in:
    /// this crate wipes what it makes of a login and sends, not what it receives.
    pub(super) fn token(&self, scheme: LoginScheme) -> Result<Option<Vec<u8>>> {
        let invalid = || {
            Error::Protocol(crate::error::ProxyViolation::Http(
                crate::error::HttpViolation::LoginToken,
            ))
        };
        // Once an exchange is under way, a broken field cannot masquerade
        // as a refusal or an omitted final token.
        if self.malformed {
            return Err(invalid());
        }
        let bare = |c: &Challenge| matches!(c.body, Body::Bare);
        let mut matches = self
            .list
            .iter()
            .filter(|c| c.scheme == Scheme::Provider(scheme));
        let Some(offer) = matches.next() else {
            return Ok(None);
        };
        // An exchange has one continuation. A bare challenge must not
        // hide a second challenge carrying a final token. Bare ones alone
        // are one refusal, however often the proxy repeats it.
        if matches!(offer.body, Body::Parameters(_))
            || matches.any(|other| !bare(offer) || !bare(other))
        {
            return Err(invalid());
        }
        offer
            .token68()
            .map(|token| {
                // Room for what a broken one gives too, so that it is never moved.
                let mut bytes = Vec::with_capacity(token.len().div_ceil(4) * 3);
                base64::decode(token.bytes(), |byte| bytes.push(byte)).map_err(|_| invalid())?;
                Ok(bytes)
            })
            .transpose()
    }
}

/// One challenge of a `Proxy-Authenticate` field. It holds nonces and tokens of a
/// login, so it has no `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Challenge {
    scheme: Scheme,
    body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Scheme {
    Basic,
    Digest,
    Provider(LoginScheme),
    Extension(String),
}
impl Scheme {
    fn parse(name: &str) -> Self {
        if name.eq_ignore_ascii_case(crate::credentials::BASIC) {
            return Self::Basic;
        }
        if name.eq_ignore_ascii_case(super::DIGEST) {
            return Self::Digest;
        }
        for scheme in [LoginScheme::Negotiate, LoginScheme::Ntlm] {
            if name.eq_ignore_ascii_case(scheme.name()) {
                return Self::Provider(scheme);
            }
        }
        Self::Extension(name.to_ascii_lowercase())
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Body {
    Bare,
    Token68(String),
    Parameters(std::collections::BTreeMap<String, String>),
}
impl Challenge {
    pub(super) fn digest(&self) -> bool {
        self.scheme == Scheme::Digest
    }
    fn token68(&self) -> Option<&str> {
        let Body::Token68(token) = &self.body else {
            return None;
        };
        Some(token)
    }
    pub(super) fn param(&self, name: &str) -> Option<&str> {
        let Body::Parameters(params) = &self.body else {
            return None;
        };
        params.get(name).map(String::as_str)
    }
}

fn token68(data: &[u8]) -> bool {
    let end = data.iter().position(|&b| b == b'=').unwrap_or(data.len());
    end > 0
        && data[..end]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(b))
        && data[end..].iter().all(|&b| b == b'=')
}

fn parameter(value: &[u8]) -> Option<(String, String)> {
    let eq = value.iter().position(|&b| b == b'=')?;
    let name = trim_ows(&value[..eq]);
    if !is_token(name) {
        return None;
    }
    let raw = trim_ows(&value[eq + 1..]);
    let text = if let Some(quoted) = raw.strip_prefix(b"\"") {
        let mut bytes = quoted.strip_suffix(b"\"")?.iter().copied();
        let mut decoded = Vec::new();
        while let Some(b) = bytes.next() {
            decoded.push(match b {
                b'"' => return None,
                b'\\' => bytes.next()?,
                b => b,
            });
        }
        String::from_utf8(decoded).ok()?
    } else if is_token(raw) {
        std::str::from_utf8(raw).ok()?.to_owned()
    } else {
        return None;
    };
    Some((std::str::from_utf8(name).ok()?.to_ascii_lowercase(), text))
}

/// Parse one field atomically. Both CONNECT and forwarding use the HTTP
/// list walker per field: flattening repeated fields would let a parameter
/// attach to a challenge from a different (possibly malformed) field.
pub(super) fn parse(value: &[u8]) -> Option<Vec<Challenge>> {
    let mut out: Vec<Challenge> = Vec::new();
    for member in list_elements(value) {
        let end = member
            .iter()
            .position(|&b| !is_tchar(b))
            .unwrap_or(member.len());
        if end == 0 {
            return None;
        }
        let tail = &member[end..];
        let rest = trim_ows(tail);
        if rest.starts_with(b"=") {
            // Only a challenge already using auth-param can be continued.
            let Body::Parameters(params) = &mut out.last_mut()?.body else {
                return None;
            };
            let (name, value) = parameter(member)?;
            // Parameter names must be unique within the challenge.
            if params.insert(name, value).is_some() {
                return None;
            }
            continue;
        }
        let scheme = Scheme::parse(std::str::from_utf8(&member[..end]).ok()?);
        let body = if rest.is_empty() {
            Body::Bare
        } else if !tail.starts_with(b" ") {
            return None;
        } else if token68(rest) {
            Body::Token68(std::str::from_utf8(rest).ok()?.to_owned())
        } else {
            Body::Parameters([parameter(rest)?].into())
        };
        out.push(Challenge { scheme, body });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn continuations_belong_to_one_field_and_one_parameter_list() {
        let valid = parse(br#", Digest realm = "a, b",, nonce = "x\",y", Basic, "#).unwrap();
        assert_eq!(valid[0].param("realm"), Some("a, b"));
        assert_eq!(valid[0].param("nonce"), Some("x\",y"));
        assert_eq!(valid[1].scheme, Scheme::Basic);
        for invalid in [
            "nonce=x",
            "Basic, nonce=x",
            "NTLM YQ==, nonce=x",
            "Basic realm=x, nonce=",
            "NTLM, Basic realm=\"x\"junk",
            "Basic realm=\"unterminated\\\"",
            "NTLM\tYQ==",
        ] {
            assert!(parse(invalid.as_bytes()).is_none(), "{invalid}");
        }
        let offers = Challenges::new([&b"Digest realm=r"[..], b"nonce=n, Basic"]);
        assert!(offers.malformed);
        assert_eq!(offers.list.len(), 1);
        assert_eq!(offers.list[0].param("nonce"), None);
        assert!(!offers.basic());
    }

    #[test]
    fn challenge_grammar() {
        let list = parse(b"Negotiate, NTLM TlRMTVNTUAAC==, Basic realm=\"a, \\\"b\\\"\", Digest nonce=x,qop=auth").unwrap();
        let schemes: Vec<_> = list.iter().map(|c| c.scheme.clone()).collect();
        assert_eq!(
            schemes,
            [
                Scheme::Provider(LoginScheme::Negotiate),
                Scheme::Provider(LoginScheme::Ntlm),
                Scheme::Basic,
                Scheme::Digest
            ]
        );
        assert_eq!(list[1].token68(), Some("TlRMTVNTUAAC=="));
        assert_eq!(list[2].param("realm"), Some("a, \"b\""));
        assert_eq!(list[3].param("qop"), Some("auth"));
        assert!(parse(b"Basic realm=\"open").is_none());
        assert!(parse(b"=").is_none());
        let extra = parse(b"Private a=b").unwrap();
        assert_eq!(extra[0].scheme, Scheme::Extension("private".into()));
        assert_eq!(extra[0].param("a"), Some("b"));
    }

    #[test]
    fn an_exchange_goes_on_with_one_token_or_is_refused() {
        // One field on each line.
        let token = |fields: &str| {
            Challenges::new(fields.lines().map(str::as_bytes)).token(LoginScheme::Ntlm)
        };
        assert_eq!(token("NTLM YQ==").unwrap(), Some(b"a".to_vec()));
        for refusal in ["NTLM", "NTLM\nNTLM", "ntlm, NTLM", "Basic realm=x"] {
            assert_eq!(token(refusal).unwrap(), None, "{refusal}");
        }
        for ambiguous in [
            "NTLM\nNTLM YQ==",
            "NTLM YQ==\nNTLM",
            "NTLM YQ==, NTLM YQ==",
            "NTLM, NTLM realm=x",
        ] {
            assert!(token(ambiguous).is_err(), "{ambiguous}");
        }
    }

    #[test]
    fn duplicate_parameters_invalidate_only_their_field() {
        let offers = Challenges::new([
            &b"Digest realm=r, nonce=a, qop=auth, Nonce=b"[..],
            b"Basic realm=r",
        ]);
        assert!(offers.malformed);
        assert!(offers.basic());
        assert_eq!(offers.list.len(), 1);
    }
}
