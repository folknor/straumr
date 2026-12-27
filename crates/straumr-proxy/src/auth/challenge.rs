//! Parse each Proxy-Authenticate field once for every authentication scheme.
use super::LoginScheme;
use crate::{Error, Result};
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
        self.list
            .iter()
            .any(|c| c.scheme.eq_ignore_ascii_case(super::BASIC))
    }

    fn find(&self, scheme: LoginScheme) -> Option<&Challenge> {
        self.list
            .iter()
            .find(|c| c.scheme.eq_ignore_ascii_case(scheme.name()))
    }

    pub(super) fn offers(&self, scheme: LoginScheme) -> bool {
        self.find(scheme).is_some_and(|c| {
            c.params.is_empty()
                && c.token68
                    .as_ref()
                    .is_none_or(|token| base64::decode(token.bytes(), |_| ()).is_ok())
        })
    }

    /// The token of the proxy. It is not wiped, and neither is the reply that it came in:
    /// this crate wipes what it makes of a login and sends, not what it receives.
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
        let bare = |c: &Challenge| c.params.is_empty() && c.token68.is_none();
        let mut matches = self
            .list
            .iter()
            .filter(|c| c.scheme.eq_ignore_ascii_case(scheme.name()));
        let Some(offer) = matches.next() else {
            return Ok(None);
        };
        // An exchange has one continuation. A bare challenge must not
        // hide a second challenge carrying a final token. Bare ones alone
        // are one refusal, however often the proxy repeats it.
        if !offer.params.is_empty() || matches.any(|other| !bare(offer) || !bare(other)) {
            return Err(invalid());
        }
        offer
            .token68
            .as_ref()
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
    /// Lowercase.
    pub(super) scheme: String,
    token68: Option<String>,
    /// Names lowercase, values unquoted.
    params: std::collections::BTreeMap<String, String>,
}
impl Challenge {
    pub(super) fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    fn add_param(&mut self, member: &[u8]) -> Option<()> {
        // RFC 9110 section 11.2 requires unique names within a challenge.
        let (name, value) = parameter(member)?;
        self.params.insert(name, value).is_none().then_some(())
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
            let previous = out.last_mut().filter(|c| !c.params.is_empty())?;
            previous.add_param(member)?;
            continue;
        }
        let mut challenge = Challenge {
            scheme: std::str::from_utf8(&member[..end])
                .ok()?
                .to_ascii_lowercase(),
            token68: None,
            params: Default::default(),
        };
        if !rest.is_empty() {
            if !tail.starts_with(b" ") {
                return None;
            }
            if token68(rest) {
                challenge.token68 = Some(std::str::from_utf8(rest).ok()?.to_owned());
            } else {
                challenge.add_param(rest)?;
            }
        }
        out.push(challenge);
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
        assert_eq!(valid[1].scheme, "basic");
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
        let schemes: Vec<_> = list.iter().map(|c| c.scheme.as_str()).collect();
        assert_eq!(schemes, ["negotiate", "ntlm", "basic", "digest"]);
        assert_eq!(list[1].token68.as_deref(), Some("TlRMTVNTUAAC=="));
        assert_eq!(list[2].param("realm"), Some("a, \"b\""));
        assert_eq!(list[3].param("qop"), Some("auth"));
        assert!(parse(b"Basic realm=\"open").is_none());
        assert!(parse(b"=").is_none());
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
