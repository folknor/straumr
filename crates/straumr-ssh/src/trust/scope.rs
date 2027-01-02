use super::*;
use std::net::IpAddr;
use straumr_crypto::hash::{Hmac, HmacKey, Sha1};

pub struct Scope(Filter);
enum Filter {
    Any,
    Exact(String),
    Patterns(Vec<(bool, Pattern)>),
    Hash([u8; 20], [u8; 20]),
}

fn host(value: &str) -> Result<String, TrustError> {
    if value.is_empty() || value.len() > limits::HOST_NAME {
        return Err(TrustError::Name);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if !value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    {
        return Err(TrustError::Name);
    }
    Ok(value.to_ascii_lowercase())
}
fn token(name: &str, port: u16) -> String {
    if port == 22 {
        name.to_owned()
    } else {
        format!("[{name}]:{port}")
    }
}
pub(super) fn endpoint(server: &Server) -> Result<String, TrustError> {
    let name = &server.host;
    let bare = name
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(name);
    Ok(token(&host(bare)?, server.port.get()))
}

enum Pattern {
    Token(String),
    // Stripping the default port must never turn [*]:22 into a grant on every port.
    DefaultPort(String),
}
impl Pattern {
    fn matches(&self, name: &str) -> bool {
        let pattern = match self {
            Self::DefaultPort(_) if name.starts_with('[') => return false,
            Self::Token(p) | Self::DefaultPort(p) => p,
        };
        glob(pattern.as_bytes(), name.as_bytes())
    }
}
fn pattern(s: &str) -> Result<Pattern, TrustError> {
    if s.is_empty()
        || s.len() > limits::HOST_TOKEN
        || !s
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'!' | b'|'))
    {
        return Err(TrustError::Name);
    }
    if let Some((name, port)) = s.strip_prefix('[').and_then(|v| v.split_once("]:"))
        && !port.contains(['*', '?'])
    {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TrustError::Name);
        }
        let port = port
            .parse::<std::num::NonZeroU16>()
            .map_err(|_| TrustError::Name)?;
        let name = if name.contains(['*', '?']) {
            name.to_ascii_lowercase()
        } else {
            host(name)?
        };
        if name.is_empty() {
            return Err(TrustError::Name);
        }
        return Ok(if port.get() == 22 {
            Pattern::DefaultPort(name)
        } else {
            Pattern::Token(token(&name, port.get()))
        });
    }
    if s.contains(['*', '?']) {
        Ok(Pattern::Token(s.to_ascii_lowercase()))
    } else {
        host(s).map(Pattern::Token)
    }
}

impl Scope {
    pub fn any() -> Self {
        Self(Filter::Any)
    }
    pub fn exact(server: &Server) -> Result<Self, TrustError> {
        Ok(Self(Filter::Exact(endpoint(server)?)))
    }
    pub(super) fn parse(bytes: &[u8], remaining: &mut usize) -> Result<Self, TrustError> {
        let mut charge = || {
            *remaining = remaining.checked_sub(1).ok_or(TrustError::Limit)?;
            Ok::<_, TrustError>(())
        };
        let s = str::from_utf8(bytes).map_err(|_| TrustError::Name)?;
        if let Some(pair) = s.strip_prefix("|1|") {
            charge()?;
            let (salt, digest) = pair.split_once('|').ok_or(TrustError::Name)?;
            let field = |s: &str| {
                decode64(s.as_bytes())?
                    .try_into()
                    .map_err(|_| TrustError::Name)
            };
            return Ok(Self(Filter::Hash(field(salt)?, field(digest)?)));
        }
        let mut list = Vec::new();
        for item in s.split(',') {
            charge()?;
            let positive = !item.starts_with('!');
            list.push((positive, pattern(item.strip_prefix('!').unwrap_or(item))?));
        }
        Ok(Self(Filter::Patterns(list)))
    }
    pub(super) fn matches(&self, name: &str) -> bool {
        match &self.0 {
            Filter::Any => true,
            Filter::Exact(s) => s == name,
            Filter::Hash(salt, tag) => Hmac::<Sha1>::mac(HmacKey::new(salt), name.as_bytes())
                .verify(tag)
                .declassify(),
            Filter::Patterns(list) => {
                let mut found = false;
                for (positive, p) in list {
                    if p.matches(name) {
                        if !positive {
                            return false;
                        }
                        found = true;
                    }
                }
                found
            }
        }
    }
}

// Retry only the latest star. Each retry advances its input position.
// Both dimensions are bounded independently of the number of stars.
fn glob(p: &[u8], s: &[u8]) -> bool {
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < s.len() {
        match p.get(i) {
            Some(b'*') => {
                i += 1;
                star = Some((i, j));
            }
            Some(b) if *b == b'?' || *b == s[j] => {
                i += 1;
                j += 1;
            }
            _ => {
                if let Some((next, start)) = star {
                    i = next;
                    j = start + 1;
                    star = Some((next, j));
                } else {
                    return false;
                }
            }
        }
    }
    p[i..].iter().all(|b| *b == b'*')
}
