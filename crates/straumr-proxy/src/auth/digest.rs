//! Digest logins, RFC 7616, with `qop=auth` and MD5 or SHA-256.
//!
//! A session is one nonce from the proxy. It is kept with the login so that
//! later requests and tunnels answer without a 407 first, counting up `nc`.
use super::Challenges;
use crate::{Credentials, HandshakeError as Error, HandshakeResult as Result, secret::SecretBuf};
use std::{
    fmt,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    },
};
use straumr_base::entropy::EntropySource;
use straumr_base::wipe::Zeroizing;
use straumr_crypto::hash::{Digest, Sha256, legacy::Md5};
use straumr_http_core::grammar::{is_field_value, trim_ows};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Md5,
    Sha256,
}
impl Hash {
    fn preference(self) -> u8 {
        match self {
            Self::Md5 => 0,
            Self::Sha256 => 1,
        }
    }

    /// Of a password or of a key that logs in as well as one, so the result is wiped.
    fn hex(self, parts: &[&[u8]]) -> Zeroizing<String> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Zeroizing<String> {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            let digest = Zeroizing::new(d.finalize());
            Zeroizing::new(crate::util::hex((*digest).as_ref()))
        }
        match self {
            Self::Md5 => run::<Md5>(parts),
            Self::Sha256 => run::<Sha256>(parts),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Algorithm {
    name: &'static str,
    hash: Hash,
    sess: bool,
}
impl Algorithm {
    const DEFAULT: Self = Self {
        name: "MD5",
        hash: Hash::Md5,
        sess: false,
    };
    const ALL: [Self; 4] = [
        Self::DEFAULT,
        Self {
            name: "MD5-sess",
            hash: Hash::Md5,
            sess: true,
        },
        Self {
            name: "SHA-256",
            hash: Hash::Sha256,
            sess: false,
        },
        Self {
            name: "SHA-256-sess",
            hash: Hash::Sha256,
            sess: true,
        },
    ];
    fn parse(name: Option<&str>) -> Option<Self> {
        let Some(name) = name else {
            return Some(Self::DEFAULT);
        };
        Self::ALL
            .into_iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
    }
}

/// What the requests with one nonce have in common.
#[derive(Default)]
struct Shared {
    /// The last `nc`.
    count: AtomicU32,
    /// The client nonce of a `-sess` algorithm. A proxy can compute the key of the
    /// session once, from the first request, so the later ones have to use the same.
    cnonce: OnceLock<String>,
}

/// One nonce of one proxy.
pub(crate) struct Session {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    algorithm: Algorithm,
    userhash: bool,
    /// Goes on in the next session if that has the same nonce. One that the proxy
    /// comes back to after another begins again.
    shared: Arc<Shared>,
    /// A request answered with it was let through, so the password is right
    /// and a later 407 only means the nonce has gone.
    proven: AtomicBool,
}
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}
impl Session {
    /// The best Digest challenge this supports, with whether it says the
    /// last nonce went stale. None when Digest is not offered in a usable way.
    pub fn pick(offers: &Challenges) -> Option<(Self, bool)> {
        let mut best: Option<(Self, bool)> = None;
        for c in &offers.list {
            if !c.digest() {
                continue;
            }
            let (Some(realm), Some(nonce)) = (c.param("realm"), c.param("nonce")) else {
                continue;
            };
            // Echoed back in our header, so each must fit in one. An offer
            // that cannot be answered is passed over like any other.
            let echoable = |v: &str| is_field_value(v.as_bytes());
            if !echoable(realm) || !echoable(nonce) || !c.param("opaque").is_none_or(echoable) {
                continue;
            }
            // Only `auth`: RFC 2069's form without qop has no client nonce.
            let auth = c.param("qop").is_some_and(|q| {
                q.as_bytes()
                    .split(|&b| b == b',')
                    .any(|t| trim_ows(t).eq_ignore_ascii_case(b"auth"))
            });
            let Some(algorithm) = Algorithm::parse(c.param("algorithm")) else {
                continue;
            };
            let charset = c.param("charset").unwrap_or("UTF-8");
            if !auth || !charset.eq_ignore_ascii_case("UTF-8") {
                continue;
            }
            let session = Self {
                realm: realm.to_owned(),
                nonce: nonce.to_owned(),
                opaque: c.param("opaque").map(str::to_owned),
                algorithm,
                userhash: c
                    .param("userhash")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")),
                shared: Arc::default(),
                proven: AtomicBool::new(false),
            };
            let stale = c
                .param("stale")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if best
                .as_ref()
                .is_none_or(|(b, _)| b.algorithm.hash.preference() < algorithm.hash.preference())
            {
                best = Some((session, stale));
            }
        }
        best
    }
    /// Go on with the count of `known` if that has the same nonce.
    pub fn counting_with(mut self, known: &Self) -> Self {
        if self.nonce == known.nonce {
            self.shared = Arc::clone(&known.shared);
        }
        self
    }
    /// The same challenge, of which nothing is known but the count.
    pub fn afresh(&self) -> Self {
        Self {
            realm: self.realm.clone(),
            nonce: self.nonce.clone(),
            opaque: self.opaque.clone(),
            algorithm: self.algorithm,
            userhash: self.userhash,
            shared: Arc::clone(&self.shared),
            proven: AtomicBool::new(false),
        }
    }
    /// Whether it is the same challenge.
    pub fn is_same(&self, other: &Self) -> bool {
        let of = |s: &Self| (s.algorithm, s.userhash);
        self.nonce == other.nonce
            && self.realm == other.realm
            && self.opaque == other.opaque
            && of(self) == of(other)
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
        // The count follows the server nonce even across algorithm changes.
        // Only a session algorithm can reuse the cached client nonce.
        let cnonce = if self.algorithm.sess
            && let Some(existing) = self.shared.cnonce.get()
        {
            existing.clone()
        } else {
            let mut cnonce = [0u8; 16];
            super::draw(entropy, &mut cnonce).map_err(Error::Entropy)?;
            let fresh = crate::util::hex(&cnonce);
            if self.algorithm.sess {
                self.shared.cnonce.get_or_init(|| fresh).clone()
            } else {
                fresh
            }
        };
        // A shared session assigns unique counts, but concurrent requests can
        // arrive out of order. Squid with nonce_strictness enabled rejects them.
        // RFC 7616 gives nc eight hex digits. Once exhausted, no request
        // with this nonce can be numbered again.
        let previous = self
            .shared
            .count
            .try_update(Relaxed, Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::DigestCountExhausted)?;
        let nc = previous + 1;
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
        let h = |parts: &[&[u8]]| self.algorithm.hash.hex(parts);
        let realm = self.realm.as_bytes();
        let mut ha1 = h(&[&login.user, b":", realm, b":", &login.password]);
        if self.algorithm.sess {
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
        let algorithm = self.algorithm.name;
        let mut value = SecretBuf::with_capacity(crate::tuning::login::DIGEST_HEADER_BYTES);
        self.write_user(&mut value, login)?;
        write!(
            value,
            ", realm={}, uri={}, algorithm={algorithm}, nonce={}, nc={nc}, \
             cnonce={}, qop=auth, response={}",
            Quoted(&self.realm),
            Quoted(uri),
            Quoted(&self.nonce),
            Quoted(cnonce),
            Quoted(&response),
        );
        if let Some(opaque) = &self.opaque {
            write!(value, ", opaque={}", Quoted(opaque));
        }
        if self.userhash {
            value.push(b", userhash=true");
        }
        // `pick` let through only challenge values a header can carry, and
        // everything else here is hex or escaped, so only the URI can fail.
        let bad_uri = Error::Invalid(crate::HandshakeInput::RequestUri);
        if !uri.is_ascii() {
            return Err(bad_uri);
        }
        value.into_header().map_err(|_| bad_uri)
    }
    /// Only a literal username needs UTF-8. A userhash is made directly
    /// from the original bytes and has no literal name to encode.
    pub(super) fn literal_user<'a>(&self, login: &'a Credentials) -> Result<Option<&'a str>> {
        if self.userhash {
            return Ok(None);
        }
        std::str::from_utf8(&login.user)
            .map(Some)
            .map_err(|_| Error::Invalid(crate::HandshakeInput::DigestCredentials))
    }

    /// The scheme and the name of the user, in one of its three forms.
    fn write_user(&self, value: &mut SecretBuf, login: &Credentials) -> Result<()> {
        let scheme = super::DIGEST;
        let Some(user) = self.literal_user(login)? else {
            let hashed = self
                .algorithm
                .hash
                .hex(&[&login.user, b":", self.realm.as_bytes()]);
            write!(value, "{scheme} username={}", Quoted(&hashed));
            return Ok(());
        };
        if user.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            write!(value, "{scheme} username={}", Quoted(user));
        } else {
            // RFC 7616 section 3.4.4, through RFC 8187.
            let escaped = percent_encoding::utf8_percent_encode(user, ATTR_CHAR);
            write!(value, "{scheme} username*=UTF-8''{escaped}");
        }
        Ok(())
    }
}

/// A quoted-string. It goes straight to where it is written, since it can be the name of
/// the user or the proof of the password.
struct Quoted<'a>(&'a str);
impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        f.write_char('"')?;
        for c in self.0.chars() {
            if matches!(c, '"' | '\\') {
                f.write_char('\\')?;
            }
            f.write_char(c)?;
        }
        f.write_char('"')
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
        let c = &crate::auth::challenge::parse(format!("Digest {text}").as_bytes()).unwrap()[0];
        c.param(name).unwrap().to_owned()
    }

    #[test]
    fn digest_echoes_utf8_challenge_values() {
        let challenge =
            "Digest realm=\"café\", nonce=\"été\", opaque=\"雪\", qop=auth, charset=UTF-8";
        let (session, _) = Session::pick(&Challenges::new([challenge.as_bytes()])).unwrap();
        let login = Credentials::new("user", "password");
        let value = session.answer(&login, "GET", "/", 1, CNONCE).unwrap();
        let echoed = &crate::auth::challenge::parse(value.as_bytes()).unwrap()[0];
        assert_eq!(echoed.param("realm"), Some("café"));
        assert_eq!(echoed.param("nonce"), Some("été"));
        assert_eq!(echoed.param("opaque"), Some("雪"));
        assert!(value.is_sensitive());
    }

    #[test]
    fn rfc_7616_section_3_9_1() {
        let login = Credentials::new("Mufasa", "Circle of Life");
        let (sha, stale) = Session::pick(&Challenges::new([RFC_7616])).unwrap();
        assert!(!stale);
        assert_eq!(sha.algorithm.hash, Hash::Sha256, "SHA-256 is preferred");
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
        let (md5, _) = Session::pick(&Challenges::new([md5])).unwrap();
        assert_eq!(md5.algorithm.hash, Hash::Md5);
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
        let (s, _) = Session::pick(&Challenges::new([&challenge[..]])).unwrap();
        assert!(
            s.userhash && s.algorithm.hash == Hash::Sha256,
            "SHA-512-256 is skipped"
        );
        let login = Credentials::new("J\u{e4}s\u{f8}n Doe", "Secret, or not?");
        let v = s.answer(&login, "GET", "/doe.json", 1, "x").unwrap();
        assert_eq!(
            field(&v, "username"),
            *Hash::Sha256.hex(&["J\u{e4}s\u{f8}n Doe:api@example.org".as_bytes()])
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
        let (s, stale) = Session::pick(&Challenges::new([&c[..]])).unwrap();
        assert!(stale && s.algorithm.sess);
        let login = Credentials::new("u", "p");
        let ha1 = Hash::Md5.hex(&[Hash::Md5.hex(&[b"u:r:p"]).as_bytes(), b":n:c"]);
        let ha2 = Hash::Md5.hex(&[b"CONNECT:h:443"]);
        let expected = Hash::Md5.hex(&[format!("{}:n:0000000a:c:auth:{}", *ha1, *ha2).as_bytes()]);
        let v = s.answer(&login, "CONNECT", "h:443", 10, "c").unwrap();
        assert_eq!(field(&v, "response"), *expected);
        s.authorization(&login, "GET", "/", &straumr_base::entropy::OsRng)
            .unwrap();
        let v = s
            .authorization(&login, "GET", "/", &straumr_base::entropy::OsRng)
            .unwrap();
        assert_eq!(field(&v, "nc"), "00000002");
    }
    #[test]
    fn digest_algorithm_names_round_trip() {
        for a in Algorithm::ALL {
            assert_eq!(Algorithm::parse(Some(a.name)), Some(a));
            assert_eq!(
                Algorithm::parse(Some(&a.name.to_ascii_lowercase())),
                Some(a)
            );
        }
        assert_eq!(Algorithm::parse(None), Some(Algorithm::DEFAULT));
        assert_eq!(
            Algorithm::parse(Some("sHa-256-SeSs")),
            Some(Algorithm::ALL[3])
        );
        assert_eq!(Algorithm::parse(Some("SHA-512")), None);
    }

    struct UnexpectedDraw;

    impl EntropySource for UnexpectedDraw {
        fn try_fill(
            &self,
            _: &mut [u8],
        ) -> std::result::Result<(), straumr_base::entropy::EntropyError> {
            panic!("a session already has its client nonce")
        }
    }

    /// Whether a proxy keeps the key of the first request or computes it anew.
    #[test]
    fn a_session_key_has_one_client_nonce() {
        let login = Credentials::new("u", "p");
        for (algorithm, same) in [("MD5-sess", true), ("SHA-256-sess", true), ("MD5", false)] {
            let c = format!("Digest realm=r, nonce=n, qop=auth, algorithm={algorithm}");
            let pick = || Session::pick(&Challenges::new([c.as_bytes()])).unwrap().0;
            let first = pick();
            let again = pick().counting_with(&first);
            let a = first
                .authorization(&login, "GET", "/", &straumr_base::entropy::OsRng)
                .unwrap();
            let entropy: &dyn EntropySource = if same {
                &UnexpectedDraw
            } else {
                &straumr_base::entropy::OsRng
            };
            let b = again.authorization(&login, "GET", "/", entropy).unwrap();
            assert_eq!(field(&a, "cnonce") == field(&b, "cnonce"), same);
            assert_eq!(field(&b, "nc"), "00000002");
        }
    }
    #[test]
    fn ordinary_digest_draws_a_client_nonce_after_a_session_algorithm() {
        struct Fixed(u8);
        impl EntropySource for Fixed {
            fn try_fill(
                &self,
                bytes: &mut [u8],
            ) -> std::result::Result<(), straumr_base::entropy::EntropyError> {
                bytes.fill(self.0);
                Ok(())
            }
        }
        let pick = |algorithm: &str| {
            let c = format!("Digest realm=r, nonce=n, qop=auth, algorithm={algorithm}");
            Session::pick(&Challenges::new([c.as_bytes()])).unwrap().0
        };
        let login = Credentials::new("u", "p");
        let first = pick("SHA-256-sess");
        let ordinary = pick("SHA-256").counting_with(&first);
        let a = first.authorization(&login, "GET", "/", &Fixed(1)).unwrap();
        let b = ordinary
            .authorization(&login, "GET", "/", &Fixed(2))
            .unwrap();
        let c = first
            .authorization(&login, "GET", "/", &UnexpectedDraw)
            .unwrap();
        assert_eq!(field(&a, "cnonce"), "01".repeat(16));
        assert_eq!(field(&b, "cnonce"), "02".repeat(16));
        assert_eq!(field(&c, "cnonce"), field(&a, "cnonce"));
        assert_eq!(field(&b, "nc"), "00000002");
        assert_eq!(field(&c, "nc"), "00000003");
    }

    #[test]
    fn unusable_digest_is_not_offered() {
        for c in [
            &b"Digest realm=\"r\", nonce=\"n\""[..],
            b"Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"",
            b"Digest realm=\"r\", nonce=\"n\", qop=auth, algorithm=SHA-512-256",
            b"Digest realm=\"r\", qop=auth",
            b"Digest realm=\"r\", nonce=\"n, qop=auth",
            // Only a space and a tab are white space in HTTP.
            "Digest realm=\"r\", nonce=\"n\", qop=\"auth\u{a0}\"".as_bytes(),
            b"Basic realm=\"r\"",
        ] {
            assert!(
                Session::pick(&Challenges::new([c])).is_none(),
                "{}",
                String::from_utf8_lossy(c)
            );
        }
    }

    #[test]
    fn nonce_count_never_wraps() {
        let offers = Challenges::new([&b"Digest realm=r, nonce=n, qop=auth"[..]]);
        let (session, _) = Session::pick(&offers).unwrap();
        session.shared.count.store(u32::MAX - 1, Relaxed);
        let login = Credentials::new("u", "p");
        let header = || session.authorization(&login, "GET", "/", &straumr_base::entropy::OsRng);
        assert!(header().unwrap().to_str().unwrap().contains("nc=ffffffff"));
        for _ in 0..2 {
            assert!(matches!(header(), Err(Error::DigestCountExhausted)));
        }
    }
}
