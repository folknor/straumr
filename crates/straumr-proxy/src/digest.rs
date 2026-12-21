//! Digest logins, RFC 7616, with `qop=auth` and MD5 or SHA-256.
//!
//! A session is one nonce from the proxy. It is kept with the login so that
//! later requests and tunnels answer without a 407 first, counting up `nc`.
use crate::{Credentials, Error, Result};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use straumr_tls::{
    hash::{Digest, Sha256, legacy::Md5},
    tls::EntropySource,
};

/// One challenge of a `Proxy-Authenticate` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Challenge {
    /// Lowercase.
    pub scheme: String,
    pub token68: Option<String>,
    /// Names lowercase, values unquoted.
    pub params: Vec<(String, String)>,
}
impl Challenge {
    fn param(&self, name: &str) -> Option<&str> {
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

pub(crate) fn offers_basic(value: &[u8]) -> bool {
    parse(value).is_some_and(|challenges| challenges.iter().any(|c| c.scheme == "basic"))
}

/// Every challenge in one field value, RFC 9110 section 11.6.1. None when
/// the value does not follow the grammar.
fn parse(value: &[u8]) -> Option<Vec<Challenge>> {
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
                    while value.get(at) == Some(&b'=') {
                        at += 1;
                    }
                    if at == start {
                        return None;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Md5,
    Sha256,
}
impl Hash {
    fn hex(self, parts: &[&[u8]]) -> String {
        fn run<D: Digest>(parts: &[&[u8]]) -> String {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            crate::util::hex(d.finalize().as_ref())
        }
        match self {
            Self::Md5 => run::<Md5>(parts),
            Self::Sha256 => run::<Sha256>(parts),
        }
    }
}

/// One nonce of one proxy.
pub(crate) struct Session {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    hash: Hash,
    sess: bool,
    userhash: bool,
    nc: AtomicU32,
    /// A request answered with it was let through, so the password is right
    /// and a later 407 only means the nonce has gone.
    proven: AtomicBool,
    /// This nonce was already the one allowed renewal. Only success
    /// starts a new allowance, even across separate forwarded requests.
    pub renewed: bool,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}
impl Session {
    /// The best Digest challenge this supports, with whether it says the
    /// last nonce went stale. None when Digest is not offered in a usable way.
    pub fn pick<'a>(fields: impl Iterator<Item = &'a [u8]>) -> Option<(Self, bool)> {
        let mut best: Option<(Self, bool)> = None;
        for value in fields {
            // A field that cannot be read offers nothing we could answer.
            for c in parse(value).unwrap_or_default() {
                if c.scheme != "digest" {
                    continue;
                }
                let (Some(realm), Some(nonce)) = (c.param("realm"), c.param("nonce")) else {
                    continue;
                };
                // Echoed back in our header, so each must fit in one. An offer
                // that cannot be answered is passed over like any other.
                let echoable = |v: &str| v.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\t');
                if !echoable(realm) || !echoable(nonce) || !c.param("opaque").is_none_or(echoable) {
                    continue;
                }
                // Only `auth`: RFC 2069's form without qop has no client nonce.
                let auth = c
                    .param("qop")
                    .is_some_and(|q| q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")));
                let algorithm = c.param("algorithm").unwrap_or("MD5").to_ascii_uppercase();
                let (hash, sess) = match algorithm.as_str() {
                    "MD5" => (Hash::Md5, false),
                    "MD5-SESS" => (Hash::Md5, true),
                    "SHA-256" => (Hash::Sha256, false),
                    "SHA-256-SESS" => (Hash::Sha256, true),
                    _ => continue,
                };
                let charset = c.param("charset").unwrap_or("UTF-8");
                if !auth || !charset.eq_ignore_ascii_case("UTF-8") {
                    continue;
                }
                let session = Self {
                    realm: realm.to_owned(),
                    nonce: nonce.to_owned(),
                    opaque: c.param("opaque").map(str::to_owned),
                    hash,
                    sess,
                    userhash: c
                        .param("userhash")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true")),
                    nc: AtomicU32::new(0),
                    proven: AtomicBool::new(false),
                    renewed: false,
                };
                let stale = c
                    .param("stale")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                if best
                    .as_ref()
                    .is_none_or(|(b, _)| b.hash == Hash::Md5 && hash == Hash::Sha256)
                {
                    best = Some((session, stale));
                }
            }
        }
        best
    }
    pub fn prove(&self) {
        self.proven.store(true, Relaxed);
    }
    pub fn proven(&self) -> bool {
        self.proven.load(Relaxed)
    }
    /// The `Proxy-Authorization` value for one request.
    pub fn authorization(
        &self,
        login: &Credentials,
        method: &str,
        uri: &str,
        entropy: &dyn EntropySource,
    ) -> Result<http::HeaderValue> {
        let mut cnonce = [0u8; 16];
        entropy
            .try_fill(&mut cnonce)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
            })
            .map_err(Error::Entropy)?;
        let cnonce: String = cnonce.iter().map(|b| format!("{b:02x}")).collect();
        // A shared session assigns unique counts, but concurrent requests can
        // arrive out of order. Squid with nonce_strictness enabled rejects them.
        let nc = self.nc.fetch_add(1, Relaxed).wrapping_add(1);
        self.answer(login, method, uri, nc, &cnonce)
    }
    fn answer(
        &self,
        login: &Credentials,
        method: &str,
        uri: &str,
        nc: u32,
        cnonce: &str,
    ) -> Result<http::HeaderValue> {
        let h = |parts: &[&[u8]]| self.hash.hex(parts);
        let realm = self.realm.as_bytes();
        let mut ha1 = h(&[&login.user, b":", realm, b":", &login.password]);
        if self.sess {
            ha1 = h(&[
                ha1.as_bytes(),
                b":",
                self.nonce.as_bytes(),
                b":",
                cnonce.as_bytes(),
            ]);
        }
        let ha2 = h(&[method.as_bytes(), b":", uri.as_bytes()]);
        let nc = format!("{nc:08x}");
        let response = h(&[
            ha1.as_bytes(),
            b":",
            self.nonce.as_bytes(),
            b":",
            nc.as_bytes(),
            b":",
            cnonce.as_bytes(),
            b":auth:",
            ha2.as_bytes(),
        ]);
        let quote = |s: &str| {
            let mut q = String::with_capacity(s.len() + 2);
            q.push('"');
            for c in s.chars() {
                if matches!(c, '"' | '\\') {
                    q.push('\\');
                }
                q.push(c);
            }
            q.push('"');
            q
        };
        let user = if self.userhash {
            format!("username={}", quote(&h(&[&login.user, b":", realm])))
        } else {
            match std::str::from_utf8(&login.user) {
                Ok(u) if u.bytes().all(|b| (0x20..0x7f).contains(&b)) => {
                    format!("username={}", quote(u))
                }
                // RFC 7616 section 3.4.4, through RFC 8187.
                Ok(u) => format!(
                    "username*=UTF-8''{}",
                    percent_encoding::utf8_percent_encode(u, ATTR_CHAR)
                ),
                Err(_) => return Err(Error::Invalid(crate::InvalidInput::DigestCredentials)),
            }
        };
        let algorithm = match (self.hash, self.sess) {
            (Hash::Md5, false) => "MD5",
            (Hash::Md5, true) => "MD5-sess",
            (Hash::Sha256, false) => "SHA-256",
            (Hash::Sha256, true) => "SHA-256-sess",
        };
        let mut value = format!(
            "Digest {user}, realm={}, uri={}, algorithm={algorithm}, nonce={}, nc={nc}, \
             cnonce={}, qop=auth, response={}",
            quote(&self.realm),
            quote(uri),
            quote(&self.nonce),
            quote(cnonce),
            quote(&response),
        );
        if let Some(opaque) = &self.opaque {
            value.push_str(&format!(", opaque={}", quote(opaque)));
        }
        if self.userhash {
            value.push_str(", userhash=true");
        }
        // `pick` let through only challenge values a header can carry, and
        // everything else here is hex or escaped, so only the URI can fail.
        let mut value = http::HeaderValue::from_str(&value)
            .map_err(|_| Error::Invalid(crate::InvalidInput::RequestUri))?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// RFC 8187's attr-char, everything else escaped.
const ATTR_CHAR: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_7616: &[u8] = b"Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", \
        algorithm=SHA-256, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", \
        opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\", \
        Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=MD5, \
        nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", \
        opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";
    const CNONCE: &str = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

    fn field(value: &http::HeaderValue, name: &str) -> String {
        let text = value.to_str().unwrap().strip_prefix("Digest ").unwrap();
        let c = &parse(format!("Digest {text}").as_bytes()).unwrap()[0];
        c.param(name).unwrap().to_owned()
    }

    #[test]
    fn rfc_7616_section_3_9_1() {
        let login = Credentials::new("Mufasa", "Circle of Life");
        let (sha, stale) = Session::pick([RFC_7616].into_iter()).unwrap();
        assert!(!stale);
        assert_eq!(sha.hash, Hash::Sha256, "SHA-256 is preferred");
        let v = sha
            .answer(&login, "GET", "/dir/index.html", 1, CNONCE)
            .unwrap();
        assert_eq!(
            field(&v, "response"),
            "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
        );
        assert!(v.is_sensitive());
        let text = v.to_str().unwrap();
        for part in [
            "username=\"Mufasa\"",
            "nc=00000001",
            "qop=auth,",
            "algorithm=SHA-256",
            "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
        ] {
            assert!(text.contains(part), "{text}");
        }
        assert!(!text.contains("Circle"));

        let md5 = &RFC_7616[RFC_7616
            .windows(9)
            .rposition(|w| w == b", Digest ")
            .unwrap()
            + 2..];
        let (md5, _) = Session::pick([md5].into_iter()).unwrap();
        assert_eq!(md5.hash, Hash::Md5);
        let v = md5
            .answer(&login, "GET", "/dir/index.html", 1, CNONCE)
            .unwrap();
        assert_eq!(field(&v, "response"), "8ca523f5e9506fed4657c9700eebdbec");
    }
    #[test]
    fn rfc_7616_section_3_9_2_userhash() {
        let challenge = b"Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-512-256, \
            nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", \
            opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true, \
            Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-256, userhash=true, \
            nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\"";
        let (s, _) = Session::pick([&challenge[..]].into_iter()).unwrap();
        assert!(
            s.userhash && s.hash == Hash::Sha256,
            "SHA-512-256 is skipped"
        );
        let login = Credentials::new("J\u{e4}s\u{f8}n Doe", "Secret, or not?");
        let v = s.answer(&login, "GET", "/doe.json", 1, "x").unwrap();
        assert_eq!(
            field(&v, "username"),
            Hash::Sha256.hex(&["J\u{e4}s\u{f8}n Doe:api@example.org".as_bytes()])
        );
        // Without userhash the name goes in RFC 8187 form.
        let plain = Session {
            userhash: false,
            ..s
        };
        let v = plain.answer(&login, "GET", "/doe.json", 1, "x").unwrap();
        assert!(
            v.to_str()
                .unwrap()
                .starts_with("Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, ")
        );
    }
    #[test]
    fn sess_counts_and_stale() {
        let c = b"Digest realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm=MD5-sess, stale=TRUE";
        let (s, stale) = Session::pick([&c[..]].into_iter()).unwrap();
        assert!(stale && s.sess);
        let login = Credentials::new("u", "p");
        let ha1 = Hash::Md5.hex(&[Hash::Md5.hex(&[b"u:r:p"]).as_bytes(), b":n:c"]);
        let ha2 = Hash::Md5.hex(&[b"CONNECT:h:443"]);
        let expected = Hash::Md5.hex(&[format!("{ha1}:n:0000000a:c:auth:{ha2}").as_bytes()]);
        let v = s.answer(&login, "CONNECT", "h:443", 10, "c").unwrap();
        assert_eq!(field(&v, "response"), expected);
        s.authorization(&login, "GET", "/", &straumr_tls::rng::OsRng)
            .unwrap();
        let v = s
            .authorization(&login, "GET", "/", &straumr_tls::rng::OsRng)
            .unwrap();
        assert_eq!(field(&v, "nc"), "00000002");
    }
    #[test]
    fn unusable_digest_is_not_offered() {
        for c in [
            &b"Digest realm=\"r\", nonce=\"n\""[..],
            b"Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"",
            b"Digest realm=\"r\", nonce=\"n\", qop=auth, algorithm=SHA-512-256",
            b"Digest realm=\"r\", qop=auth",
            b"Digest realm=\"r\", nonce=\"n, qop=auth",
            b"Basic realm=\"r\"",
        ] {
            assert!(
                Session::pick([c].into_iter()).is_none(),
                "{}",
                String::from_utf8_lossy(c)
            );
        }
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
}
