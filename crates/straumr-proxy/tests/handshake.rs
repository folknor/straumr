//! The state machine alone: exact reads, hostile replies and logins.
use proptest::prelude::*;
use std::{
    io::{self, Cursor, Read, Write},
    sync::{Arc, Mutex},
};
use straumr_proxy::{
    Exchange, Handshake, HandshakeError as Error, HandshakeResult as Result, Limits, LoginError,
    LoginProvider, LoginScheme, Progress, Proof, Proxy, Socks4Reply, SocksReply, Step, Target,
    drive,
};

/// Hands out canned bytes in pieces of at most `piece`.
struct Script {
    reply: Cursor<Vec<u8>>,
    written: Vec<u8>,
    piece: usize,
}
impl Script {
    fn new(reply: impl Into<Vec<u8>>) -> Self {
        Self {
            reply: Cursor::new(reply.into()),
            written: Vec::new(),
            piece: usize::MAX,
        }
    }
    fn rest(&self) -> &[u8] {
        &self.reply.get_ref()[usize::try_from(self.reply.position()).unwrap()..]
    }
    fn sent(&self) -> String {
        String::from_utf8_lossy(&self.written).into()
    }
}
impl Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.piece);
        self.reply.read(&mut buf[..n])
    }
}
impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.piece);
        self.written.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn shake(proxy: &str, url: &str) -> Handshake {
    let (proxy, target) = (Proxy::parse(proxy).unwrap(), Target::parse(url).unwrap());
    Handshake::new(&proxy, &target).unwrap()
}
fn run(proxy: &str, reply: impl Into<Vec<u8>>) -> (Result<Progress>, Script) {
    let mut io = Script::new(reply);
    let result = drive(&mut io, &mut shake(proxy, "https://o.x/"));
    (result, io)
}

#[test]
fn caller_authorization_cannot_settle_the_stored_login() {
    let stored = Proxy::parse("http://u:p@proxy").unwrap();
    let custom = stored
        .clone()
        .with_header("Proxy-Authorization", "Basic YTp6")
        .unwrap();
    let target = Target::parse("https://origin.example/").unwrap();
    for (reply, accepted) in [
        ("HTTP/1.1 200 OK\r\n\r\n", true),
        (
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=proxy\r\nContent-Length: 0\r\n\r\n",
            false,
        ),
    ] {
        let mut handshake = Handshake::new(&custom, &target).unwrap();
        let mut io = Script::new(reply);
        let result = drive(&mut io, &mut handshake);
        if accepted {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::HeaderRejected)));
        }
        assert!(!handshake.accepted());
        assert!(io.sent().contains("Basic YTp6"));
        assert!(!io.sent().contains("Basic dTpw"));
    }
    let mut handshake = Handshake::new(&stored, &target).unwrap();
    let mut io = Script::new("HTTP/1.1 200 OK\r\n\r\n");
    assert!(matches!(
        drive(&mut io, &mut handshake).unwrap(),
        Progress::Open
    ));
    assert!(io.sent().contains("Basic dTpw"));
    assert!(handshake.accepted());
}

const SOCKS5_LOGIN: &[u8] = &[5, 2, 1, 0, 5, 0, 0, 4];
fn openings() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("http://p", b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
        ("http://p", b"HTTP/1.0 299 \r\nA: b\r\n\r\n".to_vec()),
        ("http://p", b"HTTP/1.1 200\r\n\r\n".to_vec()),
        // Framing of a success is void: the tunnel starts after the head.
        (
            "http://p",
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
        ),
        (
            "http://p",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 X\r\nL: x\r\n\r\nHTTP/1.1 204 No\r\n\r\n"
                .to_vec(),
        ),
        ("socks4a://p", vec![0, 90, 1, 2, 3, 4, 5, 6]),
        ("socks5h://p", vec![5, 0, 5, 0, 0, 1, 1, 2, 3, 4, 0, 1]),
        (
            "socks5h://p",
            vec![5, 0, 5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 1],
        ),
        ("socks5h://p", vec![5, 0, 5, 0, 0, 3, 0, 0, 1]),
        (
            "socks5h://u:p@p",
            [SOCKS5_LOGIN, &[7; 16], &[0, 1]].concat(),
        ),
    ]
}
#[test]
fn nothing_of_the_tunnel_is_read() {
    for (proxy, reply) in openings() {
        for piece in 1..=5 {
            for injected in [&b""[..], b"\r\n\r\nHTTP/1.1 407 X\r\n\r\n", &[5; 400]] {
                let mut io = Script::new([&reply, injected].concat());
                io.piece = piece;
                let mut handshake = shake(proxy, "https://o.x/");
                assert!(matches!(
                    drive(&mut io, &mut handshake).unwrap(),
                    Progress::Open
                ));
                assert_eq!(io.rest(), injected, "{proxy} {reply:?}");
                assert_eq!(handshake.step().unwrap(), Step::Open);
            }
        }
    }
}
#[test]
fn every_truncation_is_a_closed_connection() {
    for (proxy, reply) in openings() {
        for n in 0..reply.len() {
            assert!(
                matches!(run(proxy, &reply[..n]).0, Err(Error::Closed)),
                "{proxy} {n} of {reply:?}"
            );
        }
    }
}
#[test]
fn requests() {
    let sent = |proxy: &str, url: &str| {
        let mut io = Script::new("HTTP/1.1 200 OK\r\n\r\n");
        assert!(matches!(
            drive(&mut io, &mut shake(proxy, url)).unwrap(),
            Progress::Open
        ));
        io.sent()
    };
    assert_eq!(
        sent("http://u:p@p", "https://user:secret@O.x/path?q"),
        "CONNECT o.x:443 HTTP/1.1\r\nHost: o.x:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
    );
    assert_eq!(
        sent("http://p", "http://[::1]:81/"),
        "CONNECT [::1]:81 HTTP/1.1\r\nHost: [::1]:81\r\n\r\n"
    );
    assert_eq!(
        sent("http://p", "http://[::ffff:192.0.2.1]:81/"),
        "CONNECT [::ffff:c000:201]:81 HTTP/1.1\r\nHost: [::ffff:c000:201]:81\r\n\r\n"
    );
    // A token of the application takes the place of Basic.
    let proxy = Proxy::parse("http://u:p@p")
        .unwrap()
        .with_header("Proxy-Authorization", "Bearer t")
        .unwrap();
    let target = Target::parse("https://o.x/").unwrap();
    let mut io = Script::new("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n");
    let result = drive(&mut io, &mut Handshake::new(&proxy, &target).unwrap());
    assert!(matches!(result, Err(Error::HeaderRejected)));
    assert!(
        io.sent()
            .to_lowercase()
            .contains("proxy-authorization: bearer t\r\n")
    );
    assert!(!io.sent().contains("Basic"));

    let bytes = |proxy: &str, url: &str, reply: &[u8]| {
        let mut io = Script::new(reply);
        assert!(matches!(
            drive(&mut io, &mut shake(proxy, url)).unwrap(),
            Progress::Open
        ));
        io.written
    };
    let v4 = [0, 90, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        bytes("socks4://u@p", "http://10.1.2.3/", &v4),
        [&[4, 1, 0, 80, 10, 1, 2, 3][..], b"u\0"].concat()
    );
    assert_eq!(
        bytes("socks4a://p", "http://o.x/", &v4),
        [&[4, 1, 0, 80, 0, 0, 0, 1, 0][..], b"o.x\0"].concat()
    );
    let v5 = [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        bytes("socks5h://p", "https://o.x/", &v5),
        [&[5, 1, 0, 5, 1, 0, 3, 3][..], b"o.x", &[1, 187]].concat()
    );
    assert_eq!(
        bytes("socks5://p", "http://10.1.2.3/", &v5),
        [5, 1, 0, 5, 1, 0, 1, 10, 1, 2, 3, 0, 80]
    );
    let login = [SOCKS5_LOGIN, &[0; 18]].concat();
    assert_eq!(
        bytes("socks5h://us:pw@p", "http://[::2]/", &login),
        [
            &[5, 2, 0, 2, 1, 2][..],
            b"us",
            &[2],
            b"pw",
            &[
                5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 80
            ]
        ]
        .concat()
    );
}
#[test]
fn socks_login_lengths_on_explicit_and_default_routes() {
    use straumr_proxy::{Credentials, Resolver, Route};
    let target = Target::parse("https://o.x/").unwrap();
    let endpoint = "socks5h://p";
    for (user, password) in [(255, 255), (255, 0), (256, 1), (1, 256), (0, 1)] {
        let proxy = Proxy::parse(endpoint)
            .unwrap()
            .with_credentials(Credentials::new(vec![b'u'; user], vec![b'p'; password]));
        if user == 0 || user > 255 || password > 255 {
            assert!(matches!(proxy, Err(straumr_proxy::LookupError::Invalid(_))));
            continue;
        }
        let proxy = proxy.unwrap();
        let resolver = Resolver::builder()
            .environment([("ALL_PROXY", endpoint)])
            .login(proxy.clone())
            .unwrap()
            .build();
        let routes = resolver.lookup(&target).unwrap();
        let [Route::Proxy(default)] = &routes[..] else {
            panic!()
        };
        for source in [&proxy, default] {
            let mut h = Handshake::new(source, &target).unwrap();
            h.sent(4).unwrap();
            h.flushed().unwrap();
            h.received(&[5, 2]).unwrap();
            let Step::Send { bytes, .. } = h.step().unwrap() else {
                panic!()
            };
            assert_eq!(bytes.len(), user + password + 3);
            assert_eq!(usize::from(bytes[1]), user);
            assert_eq!(usize::from(bytes[2 + user]), password);
        }
    }
}

#[test]
fn unusable_combinations_fail_before_any_byte() {
    for (proxy, url) in [
        ("socks5://p", "http://name.x/"),
        ("socks4://p", "http://name.x/"),
        ("socks4a://p", "http://[2001:db8::1]/"),
    ] {
        let (p, t) = (Proxy::parse(proxy).unwrap(), Target::parse(url).unwrap());
        assert!(Handshake::new(&p, &t).is_err(), "{proxy} {url}");
    }
    // A login SOCKS cannot carry is refused when the proxy is named.
    for proxy in [
        "socks4a://a%00b@p",
        "socks4://u:secret@p",
        format!("socks5h://{}:x@p", "u".repeat(256)).as_str(),
    ] {
        assert!(Proxy::parse(proxy).is_err(), "{proxy}");
    }
}
#[test]
fn digest_checks_the_literal_user_on_the_first_challenge() {
    let reply = "HTTP/1.1 407 No\r\nContent-Length: 0\r\n\
        Proxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\n\r\n";
    let (result, io) = run("http://%FF:p@p", reply);
    assert!(matches!(
        result,
        Err(Error::Invalid(
            straumr_proxy::HandshakeInput::DigestCredentials
        ))
    ));
    assert_eq!(io.sent().matches("CONNECT ").count(), 1);
}

#[test]
fn a_login_basic_cannot_carry_waits_for_the_challenge() {
    let digest = "HTTP/1.1 407 No\r\nContent-Length: 0\r\n\
        Proxy-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n\
        Proxy-Authenticate: Basic realm=\"r\"\r\n\r\n";
    let basic =
        "HTTP/1.1 407 No\r\nContent-Length: 0\r\nProxy-Authenticate: Basic realm=\"r\"\r\n\r\n";
    for proxy in ["http://a%3Ab:c@p", "http://a%0Ab:c@p"] {
        let (result, io) = run(proxy, digest);
        let sent = io.sent();
        let first = sent.split("\r\n\r\n").next().unwrap();
        assert!(!first.contains("Proxy-Authorization"), "{proxy}");
        // The proxy offered Digest, which can carry it.
        assert!(
            sent.contains("Proxy-Authorization: Digest "),
            "{proxy} {result:?}"
        );
        // Basic alone cannot.
        assert!(
            matches!(run(proxy, basic).0, Err(Error::Invalid(_))),
            "{proxy}"
        );
    }
}
#[test]
fn refusals() {
    for (status, reason) in [(403, "Forbidden"), (502, "x"), (301, "y")] {
        let reply = format!("HTTP/1.1 {status} {reason}\r\nLocation: http://evil/\r\n\r\n");
        let result = run("http://p", reply).0;
        assert!(matches!(result, Err(Error::Refused { status: s }) if s == status));
    }
    let no = "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n";
    assert!(matches!(
        run("http://p", no).0,
        Err(Error::AuthenticationRequired)
    ));
    assert!(matches!(
        run("http://u:p@p", no).0,
        Err(Error::AuthenticationRejected { remembered: false })
    ));
    for code in [1, 2, 5, 8, 99] {
        // The rest of a refusal is often missing.
        let result = run("socks5h://p", [5, 0, 5, code]).0;
        assert!(
            matches!(result, Err(Error::Socks(c)) if c == SocksReply::V5(straumr_proxy::Socks5Reply::refusal(code).unwrap()))
        );
    }
    assert!(matches!(
        run("socks5h://u:p@p", [5, 2, 1, 1]).0,
        Err(Error::AuthenticationRejected { remembered: false })
    ));
    assert!(matches!(
        run("socks5h://u:p@p", [5, 0xff]).0,
        Err(Error::AuthenticationRequired)
    ));
    assert!(matches!(
        run("socks4a://p", [0, 91, 0, 0, 0, 0, 0, 0]).0,
        Err(Error::Socks(SocksReply::V4(Socks4Reply::REJECTED)))
    ));
}
#[test]
fn broken_replies() {
    for (proxy, reply) in [
        ("http://p", &b"HTTP/2 200 OK\r\n\r\n"[..]),
        ("http://p", b"HTTP/1.1 20 OK\r\n\r\n"),
        ("http://p", b"HTTP/1.1 2000 OK\r\n\r\n"),
        ("http://p", b"HTTP/1.1  200 OK\r\n\r\n"),
        ("http://p", b" HTTP/1.1 200 OK\r\n\r\n"),
        ("http://p", b"ICY 200 OK\r\n\r\n"),
        ("http://p", b"HTTP/1.1 200 OK\n\n"),
        ("http://p", b"HTTP/1.1 200 OK\r\r\n\r\n"),
        ("http://p", b"HTTP/1.1 200 O\0K\r\n\r\n"),
        ("http://p", b"HTTP/1.1 101 Switching\r\n\r\n"),
        ("http://p", b"\x05\x00\r\n\r\n"),
        ("socks5h://p", &[4, 0]),
        ("socks5h://p", b"HTTP/1.1 400 Bad\r\n"),
        // A login that was never offered would give the password away.
        ("socks5h://p", &[5, 2]),
        ("socks5h://u:p@p", &[5, 1]),
        ("socks5h://p", &[5, 0, 5, 0, 0, 9, 0, 0, 0, 0, 0, 0]),
        ("socks4a://p", &[5, 90, 0, 0, 0, 0, 0, 0]),
    ] {
        let result = run(proxy, reply).0;
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "{proxy} {reply:?} {result:?}"
        );
    }
}

/// Repeats a cycle of bytes for ever and counts them.
struct Endless(&'static [u8], &'static [u8], usize);
impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        for b in buf.iter_mut() {
            *b = match self.0.get(self.2) {
                Some(b) => *b,
                None => self.1[(self.2 - self.0.len()) % self.1.len()],
            };
            self.2 += 1;
        }
        Ok(buf.len())
    }
}
impl Write for Endless {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
/// Answers every request with a token and no progress.
struct Tokens;
impl LoginProvider for Tokens {
    fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
        Some(
            straumr_proxy::LoginIdentity::configured(proxy)
                .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT),
        )
    }
    fn start(
        &self,
        _: LoginScheme,
        _: &Proxy,
    ) -> std::result::Result<Box<dyn Exchange>, LoginError> {
        Ok(Box::new(Tokens))
    }
}
impl Exchange for Tokens {
    fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        Ok(straumr_proxy::LoginOutput {
            token: b"t".to_vec().into(),
            proof: Proof::Partial,
        })
    }
    fn respond(&mut self, _: &[u8]) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        self.initial()
    }
    fn finish(self: Box<Self>, _: &[u8]) -> std::result::Result<(), LoginError> {
        Ok(())
    }
}
#[test]
fn endless_replies_end_without_a_clock() {
    let challenge =
        b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM dA==\r\nContent-Length: 0\r\n\r\n";
    let chunked =
        b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (start, cycle) in [
        (&b""[..], &b"x"[..]),
        (b"HTTP/1.1 200 OK\r\n", b"A: b\r\n"),
        (b"", b"HTTP/1.1 100 Continue\r\n\r\n"),
        (b"", challenge),
        (chunked, b"1\r\nx\r\n"),
        (chunked, b"1"),
        (chunked, b"1;x"),
        (
            b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",
            b"T: t\r\n",
        ),
        (
            b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 99999999\r\n\r\n",
            b"x",
        ),
    ] {
        let (proxy, target) = (
            Proxy::parse("http://p").unwrap(),
            Target::parse("https://o.x/").unwrap(),
        );
        let limits = Limits::default();
        let total = limits.total_bytes();
        let mut handshake =
            Handshake::with(&proxy, &target, limits, Some(Arc::new(Tokens))).unwrap();
        let mut io = Endless(start, cycle, 0);
        let result = drive(&mut io, &mut handshake);
        assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
        assert!(io.2 <= total, "{} bytes", io.2);
    }
}

#[derive(Default)]
struct Ntlm(Mutex<Vec<Option<Vec<u8>>>>);
struct NtlmClient(Arc<Ntlm>, u8);
struct Provider(Arc<Ntlm>);
impl LoginProvider for Provider {
    fn select(&self, proxy: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
        if proxy.host() == "p" {
            Some(
                straumr_proxy::LoginIdentity::configured(proxy)
                    .unwrap_or(straumr_proxy::LoginIdentity::INDEPENDENT),
            )
        } else {
            None
        }
    }
    fn start(
        &self,
        scheme: LoginScheme,
        _: &Proxy,
    ) -> std::result::Result<Box<dyn Exchange>, LoginError> {
        assert_eq!(scheme, LoginScheme::Ntlm);
        Ok(Box::new(NtlmClient(std::sync::Arc::<_>::clone(&self.0), 0)))
    }
}
impl NtlmClient {
    fn record(&self, token: Option<&[u8]>) {
        self.0
            .0
            .lock()
            .expect("transcript")
            .push(token.map(<[u8]>::to_vec));
    }
}
impl Exchange for NtlmClient {
    fn initial(&mut self) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        self.record(None);
        self.1 += 1;
        Ok(straumr_proxy::LoginOutput {
            token: b"type1".to_vec().into(),
            proof: Proof::None,
        })
    }
    fn respond(
        &mut self,
        token: &[u8],
    ) -> std::result::Result<straumr_proxy::LoginOutput, LoginError> {
        self.record(Some(token));
        self.1 += 1;
        Ok(straumr_proxy::LoginOutput {
            token: b"type3".to_vec().into(),
            proof: Proof::Complete,
        })
    }
    fn finish(self: Box<Self>, token: &[u8]) -> std::result::Result<(), LoginError> {
        self.record(Some(token));
        Ok(())
    }
}
fn ntlm(proxy: &str) -> (Handshake, Arc<Ntlm>) {
    let seen = Arc::new(Ntlm::default());
    let handshake = Handshake::with(
        &Proxy::parse(proxy).unwrap(),
        &Target::parse("https://o.x/").unwrap(),
        Limits::default(),
        Some(Arc::new(Provider(std::sync::Arc::<_>::clone(&seen)))),
    );
    (handshake.unwrap(), seen)
}
const CHALLENGE: &str = "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"a, \\\" NTLM zzzz\", \
    NTLM dHlwZTI=\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nabc\r\n0\r\nTrailer: x\r\n\r\n";
#[test]
fn a_login_over_one_connection() {
    let first = "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 5\r\n\r\nHTTP/";
    let reply = format!("{first}{CHALLENGE}HTTP/1.1 200 OK\r\n\r\ntunnel");
    let (mut handshake, seen) = ntlm("http://u:p@p");
    let mut io = Script::new(reply);
    assert!(matches!(
        drive(&mut io, &mut handshake).unwrap(),
        Progress::Open
    ));
    assert_eq!(io.rest(), b"tunnel");
    assert_eq!(*seen.0.lock().unwrap(), [None, Some(b"type2".to_vec())]);
    let sent = io.sent();
    assert_eq!(sent.matches("CONNECT ").count(), 3);
    assert!(sent.contains("NTLM dHlwZTE=") && sent.contains("NTLM dHlwZTM="));
    assert!(!sent.contains("Basic"), "the password was sent for nothing");
}
#[test]
fn a_proxy_login_goes_on_where_the_connection_stays() {
    for fields in [
        "HTTP/1.0 407 No\r\nProxy-Connection: x, Keep-Alive",
        // The options are tokens, so a quote joins nothing here.
        "HTTP/1.0 407 No\r\nProxy-Connection: \"x, keep-alive, y\"",
        "HTTP/1.1 407 No\r\nProxy-Connection: \"close\"",
        "HTTP/1.1 407 No\r\nConnection: x-close, \"close",
    ] {
        let (mut handshake, _) = ntlm("http://p");
        let mut io = Script::new(format!(
            "{fields}\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n{CHALLENGE}HTTP/1.1 299 OK\r\nProxy-Connection: close\r\n\r\ntunnel"
        ));
        assert!(matches!(
            drive(&mut io, &mut handshake).unwrap(),
            Progress::Open
        ));
        assert_eq!(io.rest(), b"tunnel");
    }
}

#[test]
fn a_first_challenge_may_close_the_connection() {
    for head in [
        "HTTP/1.1 103 Hints\r\nConnection: close\r\n\r\n\
         HTTP/1.1 103 More\r\n\r\n\
         HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 100 Continue\r\nProxy-Connection: close\r\n\r\n\
         HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 9\r\n\r\n",
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nConnection: keep-alive\r\nProxy-Connection: x, CLOSE\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nProxy-Connection: \"x, close, y\"\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nConnection: \"x, close, y\"\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nConnection: close\r\nContent-Length: 9\r\n\r\n",
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\n\r\n",
        "HTTP/1.0 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
    ] {
        let (mut handshake, _) = ntlm("http://p");
        let result = drive(&mut Script::new(head), &mut handshake).unwrap();
        assert!(matches!(result, Progress::Reconnect));
        handshake.reconnected().unwrap();
        let mut io = Script::new(format!("{CHALLENGE}HTTP/1.1 200 OK\r\n\r\n"));
        assert!(matches!(
            drive(&mut io, &mut handshake).unwrap(),
            Progress::Open
        ));

        // The same in the middle of a login breaks it.
        let (mut handshake, _) = ntlm("http://p");
        let reply = format!(
            "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n{}",
            head.replace("NTLM", "NTLM dHlwZTI=")
        );
        assert!(matches!(
            drive(&mut Script::new(reply), &mut handshake),
            Err(Error::Protocol(_))
        ));
    }
}
#[test]
fn logins_that_fail() {
    let first = "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
    let go = |proxy, reply: String| {
        let (mut handshake, _) = ntlm(proxy);
        let mut io = Script::new(reply);
        (drive(&mut io, &mut handshake), io)
    };
    // The same bare challenge again means no.
    let (result, _) = go("http://p", format!("{first}{first}"));
    assert!(matches!(result, Err(Error::ExchangeRejected)));
    let (result, _) = go(
        "http://p",
        format!("{first}{}", first.replace("NTLM", "NTLM !")),
    );
    assert!(matches!(result, Err(Error::Protocol(_))));
    // Basic goes out once the proxy offers nothing else.
    let basic = first.replace("NTLM", "Basic realm=x");
    let (result, io) = go("http://u:p@p", format!("{basic}HTTP/1.1 200 OK\r\n\r\n"));
    assert!(matches!(result.unwrap(), Progress::Open));
    assert_eq!(io.sent().matches("Basic dTpw").count(), 1);
    let (result, _) = go("http://u:p@p", format!("{basic}{basic}"));
    assert!(matches!(
        result,
        Err(Error::AuthenticationRejected { remembered: false })
    ));
    // Ambiguous framing would put the next reply in the wrong place.
    for framing in [
        "Content-Length: x",
        "Content-Length: +1",
        "Content-Length: 1\r\nContent-Length: 2",
        "Content-Length: 1\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\n\r\nzz\r\n",
        "Transfer-Encoding: chunked\r\n\r\n-1\r\n",
        "Transfer-Encoding: chunked\r\n\r\n1\r\nabcd",
        "Transfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\n",
    ] {
        let (result, _) = go("http://p", first.replace("Content-Length: 0", framing));
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "{framing} {result:?}"
        );
    }
}
#[test]
fn misuse_is_an_error() {
    for action in 0..5 {
        let mut h = shake("http://p", "https://o.x/");
        let result = match action {
            0 => h.sent(usize::MAX),
            1 => h.sent(0),
            2 => h.flushed(),
            3 => h.reconnected(),
            _ => {
                let Step::Send { bytes, .. } = h.step().unwrap() else {
                    panic!()
                };
                let n = bytes.len();
                h.sent(n).unwrap();
                h.sent(1)
            }
        };
        assert!(matches!(result, Err(Error::Misuse(_))));
        assert_eq!(h.step().unwrap(), Step::Failed);
    }
    let mut handshake = shake("http://p", "https://o.x/");
    assert!(handshake.received(b"H").is_err());
    let mut handshake = shake("http://p", "https://o.x/");
    while let Step::Send { bytes, .. } = handshake.step().unwrap() {
        let n = bytes.len();
        handshake.sent(n).unwrap();
    }
    assert_eq!(handshake.step().unwrap(), Step::Flush);
    handshake.flushed().unwrap();
    assert_eq!(handshake.step().unwrap(), Step::Receive(4));
    assert!(handshake.received(b"HTTP/").is_err());
    assert!(handshake.received(b"H").is_err(), "an error is final");
    assert!(!format!("{:?}", shake("http://u:hunter2@p", "http://o.x/")).contains("hunter2"));
}
proptest! {
    #[test]
    fn any_reply_is_survived(
        reply in proptest::collection::vec(any::<u8>(), 0..400),
        start in 0usize..6,
        socks in any::<bool>(),
    ) {
        let starts = [
            &b""[..],
            b"HTTP/1.1 200 ",
            b"HTTP/1.1 407 N\r\nProxy-Authenticate: NTLM\r\n",
            b"HTTP/1.1 407 N\r\nProxy-Authenticate: NTLM\r\nTransfer-Encoding: chunked\r\n\r\n",
            &[5, 2, 1, 0],
            &[5, 0, 5, 0, 0, 3],
        ];
        let bytes = [starts[start], &reply].concat();
        let (proxy, target) = (
            if socks { "socks5h://u:p@p" } else { "http://u:p@p" },
            Target::parse("https://o.x/").unwrap(),
        );
        let mut handshake = Handshake::with(
            &Proxy::parse(proxy).unwrap(),
            &target,
            Limits::default(),
            Some(Arc::new(Tokens)),
        ).unwrap();
        drop(drive(&mut Script::new(bytes), &mut handshake));
    }
}

#[test]
fn malformed_connect_fields_are_never_skipped() {
    for line in [
        "Content-Length : 9",
        " header: folded",
        "without-colon",
        "field: bad\x01",
    ] {
        let reply = format!("HTTP/1.1 200 OK\r\n{line}\r\n\r\n");
        let mut hs = Handshake::new(
            &Proxy::parse("p").unwrap(),
            &Target::parse("https://a.x/").unwrap(),
        )
        .unwrap();
        assert!(drive(&mut Script::new(reply.as_bytes()), &mut hs).is_err());
        let mut fields = [straumr_http_core::FieldSpan::default(); 8];
        assert!(
            straumr_http_core::h1::parse_response_head(
                reply.as_bytes(),
                &straumr_http_core::Limits::new(),
                straumr_http_core::h1::ResponseContext::origin(straumr_http_core::Method::CONNECT),
                &mut fields
            )
            .is_err()
        );
    }
}
proptest! {
    #[test]
    fn routing_text_and_authorities(text in ".{0,128}") {
        use straumr_proxy::{Bypass,Dialect,parse_pac_result};
        drop(Proxy::parse(&text));
        drop(Target::parse(&text));
        drop(parse_pac_result(&text));
        for dialect in [Dialect::NoProxy,Dialect::WinInet,Dialect::MacOs,Dialect::GSettings,Dialect::Kde,Dialect::KdeReversed] {
            let _ = Bypass::parse(&text,dialect).matches(&Target::parse("https://a.x/").unwrap());
        }
    }
}

#[test]
fn proxy_limits_validate_at_construction() {
    use straumr_http_core::Setting;
    for (head, wanted) in [
        (0, Setting::HEAD_PRESET),
        (15, Setting::HEAD_PRESET),
        ((16 << 20) + 1, Setting::HEAD_PRESET),
    ] {
        let Err(Error::InvalidLimit(error)) = Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: head,
            total_bytes: 32,
            login_requests: 1,
        }) else {
            panic!("{head} bytes are no usable budget");
        };
        assert_eq!((error.setting(), error.supplied()), (wanted, head as u64));
    }
    assert!(matches!(
        Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 16,
            total_bytes: 0,
            login_requests: 1
        }),
        Err(Error::Invalid(straumr_proxy::HandshakeInput::TotalLimit))
    ));
    assert!(matches!(
        Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 16,
            total_bytes: 32,
            login_requests: 0
        }),
        Err(Error::Invalid(straumr_proxy::HandshakeInput::LoginLimit))
    ));
    let limits = Limits::new(straumr_proxy::HandshakeBudget {
        head_bytes: 16 << 20,
        total_bytes: 32,
        login_requests: 1,
    })
    .unwrap();
    assert_eq!(limits.head_bytes(), 16 << 20);
    assert_eq!(limits.total_bytes(), 32);
    assert_eq!(limits.login_requests(), 1);
}

#[test]
fn no_new_leg_after_the_last_byte_of_the_budget() {
    let login = [5, 2, 1, 0];
    let target = Target::parse("https://o.x/").unwrap();
    for bound in [2, 4] {
        let mut handshake = Handshake::with(
            &Proxy::parse("socks5h://u:p@p").unwrap(),
            &target,
            Limits::new(straumr_proxy::HandshakeBudget {
                head_bytes: 1024,
                total_bytes: bound,
                login_requests: 1,
            })
            .unwrap(),
            None,
        )
        .unwrap();
        let mut io = Script::new(login);
        assert!(matches!(
            drive(&mut io, &mut handshake),
            Err(Error::Protocol(straumr_proxy::ProxyViolation::ReplyTooLong))
        ));
        assert_eq!(io.rest(), &login[bound..]);
        assert_eq!(io.written.len(), if bound == 2 { 4 } else { 9 });
        assert_eq!(handshake.step().unwrap(), Step::Failed);
        assert!(!holds_secret(&mut handshake));
    }
    let challenge = "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
    let mut handshake = Handshake::with(
        &Proxy::parse("http://p").unwrap(),
        &target,
        Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 1024,
            total_bytes: challenge.len(),
            login_requests: 2,
        })
        .unwrap(),
        Some(Arc::new(Tokens)),
    )
    .unwrap();
    let mut io = Script::new(challenge);
    assert!(matches!(
        drive(&mut io, &mut handshake),
        Err(Error::Protocol(straumr_proxy::ProxyViolation::ReplyTooLong))
    ));
    assert_eq!(io.sent().matches("CONNECT ").count(), 1);
    let ok = "HTTP/1.1 200 OK\r\n\r\n";
    let mut handshake = Handshake::with(
        &Proxy::parse("http://p").unwrap(),
        &target,
        Limits::new(straumr_proxy::HandshakeBudget {
            head_bytes: 1024,
            total_bytes: ok.len(),
            login_requests: 1,
        })
        .unwrap(),
        None,
    )
    .unwrap();
    assert!(matches!(
        drive(&mut Script::new(ok), &mut handshake).unwrap(),
        Progress::Open
    ));
}

#[test]
fn malformed_fields_and_parameters_cannot_start_an_exchange() {
    for field in [
        "NTLM !",
        "NTLM ==",
        "NTLM abc~~",
        "NTLM, Basic realm=\"open",
        "Other realm=x, NTLM = y",
        "NTLM realm=x",
    ] {
        let (mut handshake, seen) = ntlm("http://p");
        let mut io = Script::new(format!(
            "HTTP/1.1 407 No\r\nProxy-Authenticate: {field}\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(
            matches!(
                drive(&mut io, &mut handshake),
                Err(Error::AuthenticationRequired)
            ),
            "{field}"
        );
        assert!(seen.0.lock().unwrap().is_empty());
        assert_eq!(io.sent().matches("CONNECT ").count(), 1);
    }
}

#[test]
fn active_schemes_do_not_fall_back_to_passwords_or_other_providers() {
    let challenge = |scheme: &str| {
        format!("HTTP/1.1 407 No\r\nProxy-Authenticate: {scheme}\r\nContent-Length: 0\r\n\r\n")
    };
    let digest = "Digest realm=x, nonce=y, qop=auth";
    for (first, second) in [("NTLM", digest), (digest, "Basic, NTLM")] {
        let (mut handshake, seen) = ntlm("http://u:p@p");
        let mut io = Script::new(challenge(first) + &challenge(second));
        let result = drive(&mut io, &mut handshake);
        if first == "NTLM" {
            assert!(matches!(result, Err(Error::ExchangeRejected)));
        } else {
            assert!(matches!(
                result,
                Err(Error::AuthenticationRejected { remembered: false })
            ));
        }
        assert_eq!(io.sent().matches("CONNECT ").count(), 2);
        assert!(!io.sent().contains("Basic "));
        assert_eq!(seen.0.lock().unwrap().len(), usize::from(first == "NTLM"));
    }
}

#[test]
fn socks_never_consults_the_http_provider_and_only_the_login_is_secret() {
    struct HttpOnly;
    impl LoginProvider for HttpOnly {
        fn select(&self, _: &Proxy) -> Option<straumr_proxy::LoginIdentity> {
            panic!("HTTP policy queried for SOCKS")
        }
        fn start(
            &self,
            _: LoginScheme,
            _: &Proxy,
        ) -> std::result::Result<Box<dyn Exchange>, LoginError> {
            panic!("HTTP exchange started for SOCKS")
        }
    }
    // What a field of the caller's own holds, nobody here knows.
    for (field, secret) in [(None, false), (Some("X-Token"), true)] {
        let mut proxy = Proxy::parse("http://p").unwrap();
        if let Some(name) = field {
            proxy = proxy.with_header(name, "v").unwrap();
        }
        let target = Target::parse("https://o.x").unwrap();
        let mut handshake = Handshake::new(&proxy, &target).unwrap();
        assert_eq!(holds_secret(&mut handshake), secret);
        let Step::Send { bytes, .. } = handshake.step().unwrap() else {
            panic!("the request comes first")
        };
        let len = bytes.len();
        handshake.sent(len).unwrap();
        assert!(!holds_secret(&mut handshake));
    }
    for url in ["socks4a://p", "socks5h://u:p@p"] {
        let mut handshake = Handshake::with(
            &Proxy::parse(url).unwrap(),
            &Target::parse("http://o.x").unwrap(),
            Limits::default(),
            Some(Arc::new(HttpOnly)),
        )
        .unwrap();
        assert!(!holds_secret(&mut handshake));
        if url.starts_with("socks5") {
            handshake.sent(4).unwrap();
            handshake.flushed().unwrap();
            handshake.received(&[5, 2]).unwrap();
            assert!(holds_secret(&mut handshake));
            handshake.sent(1).unwrap();
            assert!(holds_secret(&mut handshake));
            handshake.sent(4).unwrap();
            assert!(!holds_secret(&mut handshake));
            handshake.flushed().unwrap();
            handshake.received(&[1, 0]).unwrap();
            assert!(handshake.accepted());
            assert!(!holds_secret(&mut handshake));
        }
    }
}

#[test]
fn connect_limits_apply_to_whole_heads_and_interim_sequences() {
    use std::error::Error as _;
    use straumr_http_core::{HttpRule, LimitKind};

    let proxy = Proxy::parse("p").unwrap();
    let target = Target::parse("https://o.x/").unwrap();
    let ok = "HTTP/1.1 200 OK\r\nX: abc\r\n\r\n";
    let interim = "HTTP/1.1 103 X\r\n\r\n";
    for (limit, reply, expected) in [
        (ok.len(), format!("{interim}{ok}"), None),
        (
            ok.len() - 1,
            ok.to_owned(),
            Some((LimitKind::HeadBytes, ok.len() - 1)),
        ),
        (
            ok.len(),
            interim.repeat(2) + ok,
            Some((LimitKind::InterimBytes, ok.len())),
        ),
        (
            1024,
            interim.repeat(17) + ok,
            Some((LimitKind::Interim, 16)),
        ),
    ] {
        let mut io = Script::new(reply + "tunnel");
        let mut handshake = Handshake::with(
            &proxy,
            &target,
            Limits::new(straumr_proxy::HandshakeBudget {
                head_bytes: limit,
                total_bytes: 2048,
                login_requests: 1,
            })
            .unwrap(),
            None,
        )
        .unwrap();
        let result = drive(&mut io, &mut handshake);
        if let Some((kind, max)) = expected {
            let error = result.unwrap_err();
            let peer = error.source().unwrap().downcast_ref::<HttpRule>();
            let Some(HttpRule::OverLimit(over)) = peer else {
                panic!("{error:?}");
            };
            assert_eq!((over.limit(), over.max()), (kind, max as u64));
            assert_eq!(
                error.to_string(),
                format!(
                    "the response to CONNECT exceeded {} ({max})",
                    kind.setting()
                )
            );
            assert_eq!(handshake.step().unwrap(), Step::Failed);
        } else {
            assert!(matches!(result.unwrap(), Progress::Open));
            assert_eq!(io.rest(), b"tunnel");
        }
    }
}

#[test]
fn a_broken_challenge_body_prevents_the_next_request() {
    use std::error::Error as _;
    use straumr_http_core::HttpRule;

    let (mut handshake, _) = ntlm("http://p");
    let mut io = Script::new(
        "HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    );
    let error = drive(&mut io, &mut handshake).unwrap_err();
    assert_eq!(
        error.source().unwrap().downcast_ref::<HttpRule>(),
        Some(&HttpRule::InvalidChunkSize)
    );
    assert_eq!(io.sent().matches("CONNECT ").count(), 1);
    assert!(!io.sent().contains("Proxy-Authorization"));
}

/// Takes and gives what the script says, one entry for each call.
struct Slow {
    events: std::collections::VecDeque<Event>,
    /// What came through, and how much of it before the last flush.
    written: Vec<u8>,
    flushed: usize,
    reply: Cursor<Vec<u8>>,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    Write(io::ErrorKind),
    TakesNothing,
    Flush(io::ErrorKind),
    Read(io::ErrorKind),
}
impl Slow {
    fn new(events: &[Event]) -> Self {
        Self {
            events: events.iter().copied().collect(),
            written: Vec::new(),
            flushed: 0,
            reply: Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
        }
    }
    fn next(
        &mut self,
        this: impl Fn(Event) -> Option<io::Result<usize>>,
    ) -> Option<io::Result<usize>> {
        let result = this(*self.events.front()?)?;
        self.events.pop_front();
        Some(result)
    }
}
impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert_eq!(
            self.flushed,
            self.written.len(),
            "read before the flush was done"
        );
        let event = self.next(|e| match e {
            Event::Read(kind) => Some(Err(kind.into())),
            _ => None,
        });
        event.unwrap_or_else(|| self.reply.read(buf))
    }
}
impl Write for Slow {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let event = self.next(|e| match e {
            Event::Write(kind) => Some(Err(kind.into())),
            Event::TakesNothing => Some(Ok(0)),
            _ => None,
        });
        event.unwrap_or_else(|| {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        let event = self.next(|e| match e {
            Event::Flush(kind) => Some(Err(kind.into())),
            _ => None,
        });
        event.unwrap_or_else(|| {
            self.flushed = self.written.len();
            Ok(0)
        })?;
        Ok(())
    }
}

/// What is only not ready can be done again, with the flush still owed. Anything
/// else is the end, whatever kind of timeout it calls itself.
#[test]
fn a_driver_goes_on_where_the_stream_was_not_ready() {
    use io::ErrorKind::{BrokenPipe, Interrupted, TimedOut, WouldBlock};
    let waits = [
        Event::Write(WouldBlock),
        Event::Write(Interrupted),
        Event::Flush(WouldBlock),
        Event::Flush(Interrupted),
        Event::Flush(WouldBlock),
        Event::Read(WouldBlock),
        Event::Read(TimedOut),
    ];
    let mut io = Slow::new(&waits);
    let mut handshake = shake("http://p", "https://o.x/");
    for _ in 0..5 {
        assert!(matches!(
            drive(&mut io, &mut handshake),
            Ok(Progress::NotReady(_))
        ));
    }
    assert!(matches!(
        drive(&mut io, &mut handshake).unwrap(),
        Progress::Open
    ));
    assert_eq!(
        io.written.windows(8).filter(|w| w == b"CONNECT ").count(),
        1
    );

    for (event, kind) in [
        (Event::Write(TimedOut), TimedOut),
        (Event::Flush(TimedOut), TimedOut),
        (Event::Flush(BrokenPipe), BrokenPipe),
        (Event::Read(BrokenPipe), BrokenPipe),
        (Event::TakesNothing, io::ErrorKind::WriteZero),
    ] {
        let mut io = Slow::new(&[event]);
        let mut handshake = shake("http://p", "https://o.x/");
        let error = drive(&mut io, &mut handshake).unwrap_err();
        assert!(
            matches!(&error, Error::Io(e) if e.kind() == kind),
            "{error:?}"
        );
        assert_eq!(handshake.step().unwrap(), Step::Failed);
        assert!(matches!(
            drive(&mut io, &mut handshake),
            Err(Error::Misuse(_))
        ));
    }
    // TLS that a timeout has ended says so by another kind.
    struct Over;
    impl Read for Over {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                io::Error::from(io::ErrorKind::TimedOut),
            ))
        }
    }
    impl Write for Over {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let error = drive(&mut Over, &mut shake("http://p", "https://o.x/")).unwrap_err();
    assert!(matches!(error, Error::Io(_)), "{error:?}");
}

#[test]
fn no_step_shows_what_it_sends() {
    let mut handshake = shake("http://u:hunter2@p", "https://o.x/");
    let Step::Send { bytes, .. } = handshake.step().unwrap() else {
        panic!("nothing to send")
    };
    let n = bytes.len();
    assert_eq!(
        format!("{:?}", handshake.step().unwrap()),
        format!("Send({n} bytes)")
    );
    handshake.sent(n).unwrap();
    assert_eq!(format!("{:?}", handshake.step().unwrap()), "Flush");
}

#[test]
fn socks5_invalid_reply_fields_never_open_or_judge_a_login() {
    for piece in 1..=4 {
        for (version, status, reserved) in [(9, 0, 0), (0, 1, 0), (1, 0, 1)] {
            let mut io = Script::new([5, 2, version, status, 5, 0, reserved, 1, 0, 0, 0, 0, 0, 0]);
            io.piece = piece;
            let mut login = shake("socks5h://u:p@p", "https://o.x/");
            assert!(matches!(
                drive(&mut io, &mut login),
                Err(Error::Protocol(_))
            ));
            assert_eq!(login.accepted(), version == 1);
            assert_eq!(login.step().unwrap(), Step::Failed);
        }
    }
}

/// Some servers answer the login with the version of SOCKS. The status decides.
#[test]
fn socks5_login_replies_of_either_version_are_read() {
    for version in [1, 5] {
        let mut io = Script::new([5, 2, version, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let mut login = shake("socks5h://u:p@p", "https://o.x/");
        assert!(matches!(
            drive(&mut io, &mut login).unwrap(),
            Progress::Open
        ));
        assert!(login.accepted());

        let mut io = Script::new([5, 2, version, 1]);
        let mut login = shake("socks5h://u:p@p", "https://o.x/");
        assert!(drive(&mut io, &mut login).is_err());
        assert!(!login.accepted());
    }
}

#[test]
fn socks4a_marker_addresses_include_the_name_after_the_user() {
    for ip in ["0.0.0.1", "0.0.0.255"] {
        let mut login = shake("socks4a://u@p", &format!("http://{ip}/"));
        let mut io = Script::new([0, 90, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            drive(&mut io, &mut login).unwrap(),
            Progress::Open
        ));
        assert_eq!(&io.written[8..], format!("u\0{ip}\0").as_bytes());
    }
}

#[test]
fn socks4_user_is_secret_until_the_request_is_sent() {
    let mut login = shake("socks4a://alice@p", "https://o.x/");
    assert!(holds_secret(&mut login));
    login.sent(8).unwrap();
    assert!(holds_secret(&mut login));
    let Step::Send { bytes: rest, .. } = login.step().unwrap() else {
        panic!()
    };
    let n = rest.len();
    login.sent(n).unwrap();
    assert!(!holds_secret(&mut login));
}

#[test]
fn ambiguous_exchange_tokens_do_not_open_a_tunnel() {
    let first = "HTTP/1.1 407 Login\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
    let reply = format!(
        "{first}{CHALLENGE}HTTP/1.1 200 OK\r\nProxy-Authenticate: NTLM\r\nProxy-Authenticate: NTLM abc~~\r\n\r\n"
    );
    let (mut login, _) = ntlm("http://u:p@p");
    assert!(matches!(
        drive(&mut Script::new(reply), &mut login),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn socks_distinguishes_partial_method_and_refused_password() {
    use straumr_proxy::{LoginVerdict, Observation::*, Reply};
    let mut h = shake("socks5h://u:p@p", "http://o.x/");
    let send = |h: &mut Handshake| {
        let Step::Send { bytes, .. } = h.step().unwrap() else {
            panic!()
        };
        let n = bytes.len();
        h.sent(n).unwrap();
        h.flushed().unwrap();
    };
    send(&mut h);
    h.received(&[5]).unwrap();
    assert!(h.observations().next().is_none());
    h.received(&[2]).unwrap();
    assert!(h.observations().eq([Answered(Reply::SocksMethod)]));
    send(&mut h);
    h.received(&[1, 1]).unwrap_err();
    assert!(h.observations().eq([
        Answered(Reply::SocksPassword),
        Judged(LoginVerdict::Refused)
    ]));
    let mut h = shake("socks5h://u:p@p", "http://o.x/");
    send(&mut h);
    h.received(&[5, 2]).unwrap();
    send(&mut h);
    h.received(&[1, 0]).unwrap();
    assert!(h.observations().eq([
        Answered(Reply::SocksPassword),
        Judged(LoginVerdict::Accepted),
        PasswordDone
    ]));
}

fn holds_secret(handshake: &mut Handshake) -> bool {
    matches!(
        handshake.step().unwrap(),
        Step::Send {
            disclosure: straumr_proxy::Disclosure::Private | straumr_proxy::Disclosure::Password,
            ..
        }
    )
}
