//! Digest and NTLM against local proxies that check what they are sent.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_proxy::{
    LoginPolicy, Ntlm, Proxy, ProxyConnector, Resolver, Route, Target,
    straumr_crypto::hash::{Digest, Sha256},
};
use straumr_test_host::Peer;
use straumr_test_proxy::*;
use straumr_test_tls::head_so_far;
use straumr_test_wait::patience;

fn through(url: &str) -> ProxyConnector {
    let route = Route::Proxy(Proxy::parse(url).unwrap());
    ProxyConnector::new(Resolver::routes(vec![route]))
        .with_timeout(straumr_base::time::Timeout::After(patience()))
}
fn at(port: u16) -> Target {
    Target::new("smtp", "localhost", port).unwrap()
}
fn greet(s: &mut (impl Read + Write)) {
    let mut hello = [0; 6];
    s.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hello\n");
    s.write_all(b"ping").unwrap();
    let mut back = [0; 4];
    s.read_exact(&mut back).unwrap();
    assert_eq!(&back, b"ping");
}
/// After a 200 the proxy is the target: it greets, then echoes.
fn be_target(s: &mut Peer) {
    drop(s.write_all(b"hello\n"));
    let mut buf = [0; 64];
    while let Ok(n @ 1..) = s.read(&mut buf) {
        drop(s.write_all(&buf[..n]));
    }
}
// Compute the peer's expected digest independently of production formatting.
pub(crate) fn hex(parts: &[&str]) -> String {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p.as_bytes());
    }
    d.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn field<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// A proxy with one password that takes Digest with SHA-256 only, checked
/// the way RFC 7616 section 3.4.1 computes it.
struct DigestProxy {
    password: &'static str,
    nonce: Mutex<u32>,
    /// Hand out a new nonce after every success.
    rotate: bool,
    log: Mutex<Vec<String>>,
}
impl DigestProxy {
    fn start(password: &'static str, rotate: bool) -> (straumr_test_host::Server, Arc<Self>) {
        let this = Arc::new(Self {
            password,
            nonce: Mutex::new(1),
            rotate,
            log: Mutex::default(),
        });
        let server = std::sync::Arc::<_>::clone(&this);
        (serve(move |mut s| server.connection(&mut s)), this)
    }
    fn heads(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn connection(&self, s: &mut Peer) {
        loop {
            let head = String::from_utf8(head_so_far(s)).unwrap();
            if head.is_empty() {
                return;
            }
            self.log.lock().unwrap().push(head.clone());
            let (method, target) = {
                let mut words = head.split(' ');
                (words.next().unwrap(), words.next().unwrap())
            };
            let current = format!("n{}", self.nonce.lock().unwrap());
            let stale = match field(&head, "proxy-authorization")
                .and_then(|v| v.strip_prefix("Digest "))
            {
                None => false,
                Some(params) => {
                    let get = |k: &str| {
                        params.split(", ").find_map(|p| {
                            let (n, v) = p.split_once('=')?;
                            (n == k).then(|| v.trim_matches('"').to_owned())
                        })
                    };
                    let p = |k| get(k).unwrap_or_default();
                    assert_eq!(
                        p("algorithm"),
                        "SHA-256",
                        "SHA-256 is offered and preferred"
                    );
                    assert_eq!(p("uri"), target);
                    assert_eq!(p("opaque"), "op");
                    let ha1 = hex(&[&p("username"), ":", "proxy", ":", self.password]);
                    let ha2 = hex(&[method, ":", &p("uri")]);
                    let want = hex(&[
                        &ha1,
                        ":",
                        &p("nonce"),
                        ":",
                        &p("nc"),
                        ":",
                        &p("cnonce"),
                        ":auth:",
                        &ha2,
                    ]);
                    let right = p("response") == want && p("qop") == "auth";
                    if right && p("nonce") == current {
                        if self.rotate {
                            *self.nonce.lock().unwrap() += 1;
                        }
                        if method == "CONNECT" {
                            drop(s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n"));
                            be_target(s);
                        } else {
                            // The connection ends here. Unannounced, the next request could
                            // still be given it.
                            let _write_result = s.write_all(
                                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\norigin",
                            );
                        }
                        return;
                    }
                    right
                }
            };
            let reply = format!(
                "HTTP/1.1 407 Login\r\n\
                 Proxy-Authenticate: Digest realm=\"proxy\", qop=\"auth\", algorithm=MD5, nonce=\"{current}\", opaque=\"op\"\r\n\
                 Proxy-Authenticate: Digest realm=\"proxy\", qop=\"auth,auth-int\", algorithm=SHA-256, \
                 nonce=\"{current}\", opaque=\"op\"{}\r\n\
                 Content-Length: 4\r\n\r\nnope",
                if stale { ", stale=true" } else { "" }
            );
            if s.write_all(reply.as_bytes()).is_err() {
                return;
            }
        }
    }
}

#[test]
fn digest_tunnels_resume_and_renew_stale_nonces() {
    let (addr, proxy) = DigestProxy::start("Circle of Life", true);
    let addr = addr.address();
    let c = through(&format!("http://Mufasa:Circle%20of%20Life@{addr}"));
    greet(&mut c.connect_blocking(&at(25)).unwrap());
    let heads = proxy.heads();
    assert_eq!(heads.len(), 2);
    // Basic goes first, unasked, and a proxy that does not take it is not
    // refusing the password.
    assert!(heads[0].contains("Proxy-Authorization: Basic "));
    assert!(heads[1].contains("nc=00000001"));
    assert!(heads.iter().all(|h| !h.contains("Circle")));

    // The next tunnel answers with the nonce it has, which went stale, and
    // the new one is answered at once.
    greet(&mut c.connect_blocking(&at(25)).unwrap());
    let heads = proxy.heads();
    assert_eq!(heads.len(), 4);
    assert!(heads[2].contains("nonce=\"n1\", nc=00000002"));
    assert!(heads[3].contains("nonce=\"n2\", nc=00000001"));
    assert!(
        !heads[2..].iter().any(|h| h.contains("Basic")),
        "Digest is known now"
    );
}

#[test]
fn a_refused_digest_password_is_not_sent_again() {
    let (addr, proxy) = DigestProxy::start("right", false);
    let addr = addr.address();
    let c = through(&format!("http://u:wrong@{addr}"));
    for i in 0..3 {
        assert!(matches!(
            c.connect_blocking(&at(25)).unwrap_err().route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::AuthenticationRejected { remembered }) if *remembered == (i > 0)
        ));
    }
    let heads = proxy.heads();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(heads[1].starts_with("CONNECT localhost:25 ") && heads[1].contains("Digest "));
}

#[cfg(feature = "http-connector")]
#[test]
fn digest_on_forwarded_requests() {
    use straumr_http::{BlockingClient, Config, ErrorKind, Request};
    use straumr_proxy::HttpConnector;
    let client = |c: ProxyConnector| {
        BlockingClient::try_new(Config {
            connect_timeout: straumr_base::time::Timeout::After(
                straumr_http::NonZeroDuration::new(2 * patience()).unwrap(),
            ),
            connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(c).forward_http())),
            ..Config::default()
        })
        .unwrap()
    };
    let (addr, proxy) = DigestProxy::start("pw", false);
    let addr = addr.address();
    let c = client(through(&format!("http://u:pw@{addr}")));
    let get = || c.send(Request::get("http://example.invalid/x?y").build().unwrap());
    // The first request learns the nonce. Retries are the caller's.
    assert_eq!(
        get().err().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRequired)
    );
    assert_eq!(get().unwrap().text().unwrap(), "origin");
    assert_eq!(get().unwrap().text().unwrap(), "origin");
    let heads = proxy.heads();
    assert_eq!(heads.len(), 3);
    assert!(heads[0].contains("Basic "));
    assert!(heads[1].starts_with("GET http://example.invalid/x?y "));
    assert!(
        heads[1].contains("uri=\"http://example.invalid/x?y\"") && heads[1].contains("nc=00000001")
    );
    assert!(heads[2].contains("nc=00000002"));

    let (addr, proxy) = DigestProxy::start("pw", false);
    let addr = addr.address();
    let c = client(through(&format!("http://u:bad@{addr}")));
    let get = || {
        c.send(Request::get("http://example.invalid/").build().unwrap())
            .err()
    };
    assert_eq!(
        get().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRequired)
    );
    assert_eq!(
        get().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRejected)
    );
    assert_eq!(
        get().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRejected)
    );
    assert_eq!(proxy.heads().len(), 2);
}

#[cfg(feature = "http-connector")]
#[test]
fn forwarding_reports_a_login_basic_cannot_encode() {
    use std::error::Error as _;
    use straumr_http::{BlockingClient, Config, Request};
    use straumr_proxy::{HandshakeInput, HttpConnector};

    let addr = serve(|mut s| {
        let request = String::from_utf8(head_so_far(&mut s)).unwrap();
        assert!(request.starts_with("GET http://example.invalid/ "));
        assert!(field(&request, "Proxy-Authorization").is_none());
        s.write_all(b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=proxy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let addr = addr.address();
    let routes = through(&format!("http://u%3Av:pw@{addr}"));
    let client = BlockingClient::try_new(Config {
        connect_timeout: straumr_base::time::Timeout::After(
            straumr_http::NonZeroDuration::new(2 * patience()).unwrap(),
        ),
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes).forward_http())),
        ..Config::default()
    })
    .unwrap();
    for _ in 0..2 {
        let err = client
            .send(Request::get("http://example.invalid/").build().unwrap())
            .err()
            .unwrap();
        assert!(matches!(
            err.source()
                .and_then(|source| source.downcast_ref::<straumr_proxy::ConnectError>())
                .and_then(straumr_proxy::ConnectError::route_error),
            Some(straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::Invalid(HandshakeInput::BasicCredentials)
            ))
        ));
    }
}

/// MS-NLMP section 4.2.4's CHALLENGE_MESSAGE.
fn challenge() -> String {
    let hex = "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef\
               00000000000000002400240044000000060070170000000f53006500720076\
               006500720002000c0044006f006d00610069006e0001000c00530065007200\
               76006500720000000000";
    STANDARD.encode(straumr_test_base::from_hex_vec(hex))
}

#[test]
fn ntlm_on_one_connection() {
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::<_>::clone(&connections);
    let addr = serve(move |mut s| {
        seen.fetch_add(1, SeqCst);
        let reply = |s: &mut Peer, challenge: &str| {
            let text = format!(
                "HTTP/1.1 407 Login\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
            );
            s.write_all(text.as_bytes()).unwrap();
        };
        let first = String::from_utf8(head_so_far(&mut s)).unwrap();
        assert!(
            field(&first, "proxy-authorization").is_none(),
            "no Basic for NTLM"
        );
        reply(&mut s, "Negotiate, NTLM");
        let second = String::from_utf8(head_so_far(&mut s)).unwrap();
        let token = field(&second, "proxy-authorization").unwrap();
        let negotiate = STANDARD
            .decode(token.strip_prefix("NTLM ").unwrap())
            .unwrap();
        assert_eq!(&negotiate[..12], b"NTLMSSP\0\x01\0\0\0");
        reply(&mut s, &format!("NTLM {}", challenge()));
        let third = String::from_utf8(head_so_far(&mut s)).unwrap();
        let token = field(&third, "proxy-authorization").unwrap();
        let m = STANDARD
            .decode(token.strip_prefix("NTLM ").unwrap())
            .unwrap();
        assert_eq!(&m[..12], b"NTLMSSP\0\x03\0\0\0");
        let at = |i: usize| {
            let len = usize::from(u16::from_le_bytes([m[i], m[i + 1]]));
            let off = u32::from_le_bytes(m[i + 4..i + 8].try_into().unwrap()) as usize;
            m[off..off + len].to_vec()
        };
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        assert_eq!(at(28), utf16("Domain"));
        assert_eq!(at(36), utf16("User"));
        assert_eq!(at(12).len(), 24);
        // NTLMv2: proof, then the blob that starts 0x0101.
        assert!(at(20).len() > 48 && at(20)[16..18] == [1, 1]);
        assert!(!third.contains("Password"));
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        be_target(&mut s);
    });
    let addr = addr.address();
    let ntlm = Arc::new(Ntlm::new(LoginPolicy::new(["127.0.0.1"]).unwrap()));
    let c = through(&format!("http://Domain%5CUser:Password@{addr}")).with_login(ntlm);
    greet(&mut c.connect_blocking(&at(25)).unwrap());
    assert_eq!(connections.load(SeqCst), 1);
}

const OPEN: &str = "HTTP/1.1 200 Connection established\r\n\r\n";
/// The error of the source comes out as it is.
fn halts(c: &ProxyConnector) {
    let e = c.connect_blocking(&at(25)).unwrap_err();
    assert!(
        matches!(
            e.route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Entropy(
                EntropyError::Os(5)
            ))
        ),
        "{e:?}"
    );
}

/// No answer is made from half a client nonce. That the proxy wants Digest is
/// remembered, the nonce is not counted as used, and nobody has refused the password.
#[test]
fn digest_without_random_numbers_sends_no_answer() {
    let (addr, heads) = until_gone(|head| {
        if head.contains("Proxy-Authorization: Digest ") {
            OPEN.to_owned()
        } else {
            asks("Digest realm=r, nonce=n, qop=auth, algorithm=SHA-256")
        }
    });
    let addr = addr.address();
    let source = Arc::new(Halting::default());
    let c = through(&format!("http://u:p@{addr}")).with_entropy(
        straumr_base::entropy::SharedEntropy::from_arc(
            Arc::clone(&source) as Arc<dyn EntropySource>
        ),
    );
    halts(&c);
    let first = heads.recv_timeout(patience()).unwrap();
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0].contains("Proxy-Authorization: Basic "));

    source.0.store(true, SeqCst);
    drop(c.connect_blocking(&at(25)).unwrap());
    let second = heads.recv_timeout(patience()).unwrap();
    // Nothing was proven, so this one waits for a challenge of its own.
    assert_eq!(second.len(), 2, "{second:?}");
    assert!(!second[0].contains("Proxy-Authorization"));
    assert!(second[1].contains("nonce=\"n\", nc=00000001"));
}

/// The same for the client challenge of NTLM, which goes into the third message.
#[test]
fn ntlm_without_random_numbers_sends_no_answer() {
    // "NTLMSSP", a zero and the number of the message.
    const NEGOTIATE: &str = "NTLM TlRMTVNTUAAB";
    const AUTHENTICATE: &str = "NTLM TlRMTVNTUAAD";
    let (addr, heads) = until_gone(|head| {
        if head.contains(AUTHENTICATE) {
            OPEN.to_owned()
        } else if head.contains(NEGOTIATE) {
            asks(&format!("NTLM {}", challenge()))
        } else {
            asks("NTLM")
        }
    });
    let addr = addr.address();
    let source = Arc::new(Halting::default());
    let ntlm = Ntlm::new(LoginPolicy::new(["127.0.0.1"]).unwrap()).with_sources(
        straumr_base::entropy::SharedEntropy::from_arc(
            Arc::clone(&source) as Arc<dyn EntropySource>
        ),
        straumr_test_support::HandClock::dated(straumr_base::time::UnixSecond::EPOCH),
    );
    let c = through(&format!("http://Domain%5CUser:Password@{addr}")).with_login(Arc::new(ntlm));
    halts(&c);
    let first = heads.recv_timeout(patience()).unwrap();
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(first[1].contains(NEGOTIATE));

    source.0.store(true, SeqCst);
    drop(c.connect_blocking(&at(25)).unwrap());
    let second = heads.recv_timeout(patience()).unwrap();
    assert_eq!(second.len(), 3, "{second:?}");
    assert!(second[2].contains(AUTHENTICATE));
}

mod tunnel;

mod parked;
