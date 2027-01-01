#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
//! No block is freed with a login in it, or with something made of one: not where the
//! login is read, not where a message is put together, and not where either is given up.
//!
//! Every path runs twice. The first time what is sent is written down, which gives the
//! values to look for besides those computed here. The second time `freed::search` looks
//! at every block freed in the child process.
use std::sync::{Arc, LazyLock};
use straumr_base::entropy::entropy_source;
use straumr_proxy::{
    Credentials, Handshake, Limits, LoginPolicy, LoginProvider, Ntlm, Origin, Proxy, ProxyConfig,
    ProxySlot, Resolver, Route, Scheme, SettingsSource, Step, SystemRules, Target,
    straumr_crypto::hash::{
        Digest, Hmac, HmacKey,
        legacy::{Md4, Md5},
    },
};
use straumr_test_base::freed::{Freed, search};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

const DOMAIN: &str = "corporation";
const USER: &str = "Maximiliana-Featherstonehaugh";
const PASSWORD: &str = "correct-horse-battery-staple-9731";
const CUSTOM: &str = "Bearer custom-field-token-5512-abcdef";

/// A URL with `DOMAIN\USER` and the password. Made on the first use, which is before
/// anybody looks, and never freed.
fn url(scheme: &str) -> &'static str {
    static URLS: LazyLock<Vec<String>> = LazyLock::new(|| {
        ["http", "socks4", "socks5h"]
            .map(|s| format!("{s}://{DOMAIN}%5C{USER}:{PASSWORD}@127.0.0.1:3128"))
            .to_vec()
    });
    URLS.iter()
        .find(|url| url.split_once(':').is_some_and(|(s, _)| s == scheme))
        .expect("a scheme of this test")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
/// The start and the end, for blocks that lost the rest to something else.
fn ends(bytes: &[u8], len: usize) -> [Vec<u8>; 2] {
    [bytes[..len].to_vec(), bytes[bytes.len() - len..].to_vec()]
}

/// What the client nonces and the challenge of NTLM are made of.
const RANDOM: u8 = 0x5a;
fn random() -> straumr_base::entropy::SharedEntropy {
    entropy_source(|bytes| {
        bytes.fill(RANDOM);
        Ok(())
    })
}

/// Everything that can be told without looking at what is sent.
fn known() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |name: &str, bytes: &[u8], len| {
        for part in ends(bytes, len) {
            out.push((name.to_owned(), part));
        }
    };
    add("password", PASSWORD.as_bytes(), 12);
    add("password in UTF-16", &utf16(PASSWORD), 24);
    add("user", USER.as_bytes(), 12);
    add("user in UTF-16", &utf16(USER), 24);
    add("user in uppercase", USER.to_uppercase().as_bytes(), 12);
    let account = utf16(&(USER.to_uppercase() + DOMAIN));
    add("account of the key", &account, 24);
    add("field of the caller", CUSTOM.as_bytes(), 12);

    let first = Md5::digest(format!("{DOMAIN}\\{USER}:realm:{PASSWORD}").as_bytes());
    add("Digest key", &first, 16);
    add("Digest key in hex", hex(&first).as_bytes(), 16);
    let cnonce = hex(&[RANDOM; 16]);
    let second = Md5::digest(format!("{}:nonce:{cnonce}", hex(&first)).as_bytes());
    add("Digest session key in hex", hex(&second).as_bytes(), 16);

    let nt = Md4::digest(&utf16(PASSWORD));
    add("NT hash", &nt, 16);
    let mut mac = Hmac::<Md5>::new(HmacKey::new(&nt));
    mac.update(&account);
    add("NTLM key", mac.finalize().as_ref(), 16);
    out
}

/// Pieces of the login values in what was sent.
fn sent_values(messages: &[Vec<u8>]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for message in messages {
        let text = String::from_utf8_lossy(message);
        for line in text.lines() {
            let Some(value) = line.strip_prefix("Proxy-Authorization: ") else {
                continue;
            };
            let (scheme, login) = value.split_once(' ').unwrap();
            let login = login.as_bytes();
            for at in [0, login.len() / 2 - 8, login.len() - 16] {
                out.push((format!("{scheme} at {at}"), login[at..at + 16].to_vec()));
            }
            if let Some((_, response)) = value.split_once("response=\"") {
                let response = response.as_bytes()[..16].to_vec();
                out.push(("Digest response".into(), response));
            }
        }
    }
    out
}

/// How a handshake ends.
#[derive(Clone, Copy, Debug)]
enum End {
    /// With a tunnel.
    Open,
    /// It is dropped after so many steps.
    Dropped(usize),
    /// The proxy closes the connection after so many steps.
    Closed(usize),
}

/// Goes through a handshake. The replies are given one after the other.
fn shake(
    proxy: &Proxy,
    provider: Option<Arc<dyn LoginProvider>>,
    replies: &[u8],
    end: End,
    note: &mut dyn FnMut(&[u8]),
) -> usize {
    let target = Target::parse("https://origin.example/").unwrap();
    let mut handshake = Handshake::with(proxy, &target, Limits::default(), provider)
        .unwrap()
        .with_entropy(random());
    let mut replies = replies;
    for step in 0.. {
        match end {
            End::Dropped(at) if at == step => return step,
            End::Closed(at) if at == step => {
                drop(handshake.eof());
                assert_eq!(handshake.step().unwrap(), Step::Failed);
                return step;
            }
            _ => {}
        }
        match handshake.step().unwrap() {
            Step::Send { bytes, .. } => {
                note(bytes);
                // In two parts, as a stream can take it.
                let half = bytes.len() / 2;
                let rest = bytes.len() - half;
                handshake.sent(half).unwrap();
                handshake.sent(rest).unwrap();
            }
            Step::Flush => handshake.flushed().unwrap(),
            Step::Receive(max) => {
                let (now, later) = replies.split_at(max.min(replies.len()));
                replies = later;
                handshake.received(now).unwrap();
            }
            Step::Login { .. } => handshake.log_in().unwrap(),
            Step::Reconnect => handshake.reconnected().unwrap(),
            Step::Open => return step,
            Step::Failed => panic!("the handshake failed"),
        }
    }
    unreachable!()
}

fn head(status: &str, fields: &[&str]) -> String {
    let fields: String = fields.iter().map(|f| format!("{f}\r\n")).collect();
    format!("HTTP/1.1 {status}\r\n{fields}\r\n")
}

/// MS-NLMP section 4.2.4's CHALLENGE_MESSAGE, with the server's time or without.
fn ntlm_challenge(time: bool) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut m = b"NTLMSSP\0\x02\0\0\0\x0c\0\x0c\0\x38\0\0\0\x33\x82\x8a\xe2".to_vec();
    m.extend_from_slice(b"\x01\x23\x45\x67\x89\xab\xcd\xef\0\0\0\0\0\0\0\0");
    let info = if time { 48u8 } else { 36 };
    m.extend_from_slice(&[info, 0, info, 0, 0x44, 0, 0, 0]);
    m.extend_from_slice(b"\x06\x00\x70\x17\0\0\0\x0f");
    m.extend_from_slice(&utf16("Server"));
    m.extend_from_slice(b"\x02\0\x0c\0");
    m.extend_from_slice(&utf16("Domain"));
    m.extend_from_slice(b"\x01\0\x0c\0");
    m.extend_from_slice(&utf16("Server"));
    if time {
        m.extend_from_slice(b"\x07\0\x08\0\x01\x02\x03\x04\x05\x06\x07\x08");
    }
    m.extend_from_slice(&[0; 4]);
    format!("Proxy-Authenticate: NTLM {}", STANDARD.encode(m))
}

type Path = (
    &'static str,
    Box<dyn Fn(End, &mut dyn FnMut(&[u8])) -> usize>,
);

/// Every way through a handshake that takes a login.
fn handshakes() -> Vec<Path> {
    let mut paths: Vec<Path> = Vec::new();
    let mut add = |name, proxy: fn() -> Proxy, ntlm: bool, replies: Vec<u8>| {
        paths.push((
            name,
            Box::new(move |end, note: &mut dyn FnMut(&[u8])| {
                let provider = ntlm.then(|| {
                    let ntlm = Ntlm::new(LoginPolicy::new(["127.0.0.1"]).unwrap())
                        .with_sources(random(), same_time());
                    Arc::new(ntlm) as Arc<dyn LoginProvider>
                });
                shake(&proxy(), provider, &replies, end, note)
            }),
        ));
    };
    let http = || Proxy::parse(url("http")).unwrap();
    let ok = head("200 OK", &[]);
    add("Basic", http, false, ok.clone().into_bytes());
    add(
        "SOCKS 5",
        || Proxy::parse(url("socks5h")).unwrap(),
        false,
        vec![5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    );
    add(
        "SOCKS 4a",
        || {
            Proxy::new(Scheme::Socks4a, "127.0.0.1", 1080)
                .unwrap()
                .with_credentials(Credentials::new(USER, ""))
                .unwrap()
        },
        false,
        vec![0, 90, 0, 0, 0, 0, 0, 0],
    );
    add(
        "fields of the caller",
        || {
            Proxy::parse("http://127.0.0.1:3128")
                .unwrap()
                .with_header("X-Token", CUSTOM)
                .unwrap()
                .with_header("Proxy-Authorization", CUSTOM)
                .unwrap()
        },
        false,
        ok.clone().into_bytes(),
    );
    for (name, algorithm, persistence) in [
        ("Digest", "MD5", "X-Keep: yes"),
        ("Digest over a new connection", "MD5", "Connection: close"),
        ("Digest with a session key", "MD5-sess", "X-Keep: yes"),
    ] {
        let challenge = format!(
            "Proxy-Authenticate: Digest realm=realm, nonce=nonce, qop=auth, algorithm={algorithm}"
        );
        // Nobody reads the rest of a reply on a connection that is given up.
        let body = if persistence.ends_with("close") {
            ""
        } else {
            "no."
        };
        let length = format!("Content-Length: {}", body.len());
        let refused = head("407 No", &[&challenge, persistence, &length]);
        add(
            name,
            http,
            false,
            format!("{refused}{body}{ok}").into_bytes(),
        );
    }
    for (name, time) in [("NTLM", false), ("NTLM with the time of the server", true)] {
        let first = head("407 No", &["Proxy-Authenticate: NTLM", "Content-Length: 0"]);
        let second = head("407 No", &[&ntlm_challenge(time), "Content-Length: 0"]);
        let replies = format!("{first}{second}{ok}");
        add(name, http, true, replies.into_bytes());
    }
    paths
}

/// A time that is always the same, so that both runs send the same.
fn same_time() -> Arc<straumr_test_support::HandClock> {
    straumr_test_support::HandClock::dated(straumr_base::time::UnixSecond::EPOCH)
}

type Discovery = (&'static str, Box<dyn Fn()>);

/// Every place that a login is read from.
fn discoveries() -> Vec<Discovery> {
    let target = || Target::parse("http://origin.example/").unwrap();
    let has_login = move |resolver: Resolver| {
        let routes = resolver.lookup(&target()).unwrap();
        assert!(matches!(&routes[..], [Route::Proxy(p)] if p.has_credentials()));
        drop(resolver);
    };
    vec![
        (
            "script sources",
            Box::new(|| {
                let mut rules = SystemRules::new(Origin::Application);
                rules.pac = Some(straumr_proxy::PacSource::url(
                    "https://pac.test/script?token=correct-horse-battery-staple-9731",
                ));
                let resolver = Resolver::builder()
                    .environment([("", ""); 0])
                    .settings(rules)
                    .build();
                let _ = resolver.settings().unwrap();
                drop(resolver);
                drop(Resolver::pac_url(url("http")));
                drop(Resolver::pac_script(PASSWORD));
            }),
        ),
        (
            "variables",
            Box::new(move || {
                let vars = [
                    ("HTTP_PROXY", url("http")),
                    // Left out as a second one, and for what it has to do with proxies.
                    ("HTTP_PROXY", url("socks5h")),
                    ("OTHER_SECRET", PASSWORD),
                ];
                has_login(Resolver::builder().environment(vars).build());
                drop(
                    Resolver::builder()
                        .environment([] as [(&str, &str); 0])
                        .helper_environment([
                            ("PATH", "/bin"),
                            ("TOKEN", PASSWORD),
                            ("TOKEN", PASSWORD),
                        ])
                        .unwrap()
                        .build(),
                );
                let other = [("OTHER_SECRET", PASSWORD), ("XDG_CURRENT_DESKTOP", "KDE")];
                drop(Resolver::builder().environment(other).build());
            }),
        ),
        (
            "variables of a CGI program",
            Box::new(|| {
                let vars = [("REQUEST_METHOD", "GET"), ("HTTP_PROXY", url("http"))];
                let resolver = Resolver::builder()
                    .environment(vars)
                    .settings(SettingsSource::Disabled)
                    .build();
                let target = Target::parse("http://origin.example/").unwrap();
                assert_eq!(resolver.lookup(&target).unwrap(), [Route::Direct]);
            }),
        ),
        (
            "a configuration",
            Box::new(move || {
                let config = ProxyConfig {
                    http: url("http").into(),
                    all: url("socks5h").to_owned().into(),
                    ..ProxyConfig::default()
                };
                has_login(Resolver::explicit(&config.clone()).unwrap());
            }),
        ),
        (
            "settings and a default login",
            Box::new(move || {
                let mut settings = SystemRules::new(Origin::Application);
                let proxy = Proxy::parse("http://127.0.0.1:3128").unwrap();
                settings.proxies.http = ProxySlot::from(proxy);
                let resolver = Resolver::builder()
                    .environment([("", ""); 0])
                    .settings(settings)
                    .login(Proxy::parse(url("http")).unwrap())
                    .unwrap();
                has_login(resolver.build());
            }),
        ),
        (
            "a login that cannot be used",
            Box::new(|| {
                // SOCKS 4 has no password.
                assert!(Proxy::parse(url("socks4")).is_err());
                let proxy = Proxy::parse("http://127.0.0.1:3128").unwrap();
                let once = proxy.with_header("Proxy-Authorization", CUSTOM).unwrap();
                assert!(once.with_header("Proxy-Authorization", CUSTOM).is_err());
            }),
        ),
    ]
}

straumr_test_wait::isolated_test!(a_login_is_never_freed_unwiped, exercise);

fn exercise() {
    let check = |name: &str, markers: &[(String, Vec<u8>)], work: &dyn Fn()| {
        let bytes = markers.iter().map(|(_, bytes)| bytes.clone()).collect();
        if let Some(found) = search(bytes, work) {
            panic!("{name}: freed with the {}", markers[found].0);
        }
    };
    let known = known();
    #[cfg(feature = "http-connector")]
    for partial in [false, true] {
        let work = || forwarded(partial, false);
        work();
        check("forwarded upload", &known, &work);
    }
    for (name, work) in discoveries() {
        work();
        check(name, &known, &*work);
    }
    for (name, path) in handshakes() {
        let mut sent = Vec::new();
        let steps = path(End::Open, &mut |bytes| sent.push(bytes.to_vec()));
        let mut markers = known.clone();
        markers.extend(sent_values(&sent));
        #[cfg(feature = "http-connector")]
        if name == "Basic" {
            for partial in [false, true] {
                let work = || forwarded(partial, true);
                work();
                check("forwarded Basic", &markers, &work);
            }
        }
        let ends = (0..=steps)
            .flat_map(|at| [End::Dropped(at), End::Closed(at)])
            .chain([End::Open]);
        for end in ends {
            check(&format!("{name}, {end:?}"), &markers, &|| {
                path(end, &mut |_| ());
            });
        }
    }
}

/// Consume the real client's head without making a copy in the peer. A
/// large upload grows the output queue while the credentials are present.
#[cfg(feature = "http-connector")]
fn forwarded(partial: bool, basic: bool) {
    use futures_lite::{AsyncRead, AsyncWrite};
    use std::{
        io,
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering::SeqCst},
        task::{Context, Poll},
    };
    use straumr_http::{BlockingClient, Body, Config, Method, Request};
    use straumr_proxy::{
        Dial, Dialling, Found, HttpConnector, Looking, Lookup, Network, NetworkStream,
        ProxyConnector,
    };

    struct Sink {
        partial: bool,
        seen: Arc<AtomicBool>,
    }
    impl Network for Sink {
        fn lookup(&self, _: Lookup) -> Looking {
            Looking::local(async { Ok(Found::ByName) })
        }
        fn connect(&self, _: Dial) -> Dialling {
            let peer = Self {
                partial: self.partial,
                seen: Arc::clone(&self.seen),
            };
            Dialling::local(async { Ok(NetworkStream::new(peer)) })
        }
    }
    impl AsyncRead for Sink {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.seen.load(SeqCst) {
                Poll::Ready(Ok(0))
            } else {
                Poll::Pending
            }
        }
    }
    impl AsyncWrite for Sink {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.seen.swap(true, SeqCst) {
                let field = b"proxy-authorization: ";
                let start = bytes.windows(field.len()).position(|v| v == field).unwrap();
                cx.waker().wake_by_ref();
                if self.partial {
                    return Poll::Ready(Ok(start + field.len() + 3));
                }
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let seen = Arc::new(AtomicBool::new(false));
    let proxy = if basic {
        Proxy::parse(url("http")).unwrap()
    } else {
        Proxy::parse("http://p.test")
            .unwrap()
            .with_header("Proxy-Authorization", CUSTOM)
            .unwrap()
    };
    let routes = ProxyConnector::new(Resolver::routes(vec![Route::Proxy(proxy)])).with_network(
        Arc::new(Sink {
            partial,
            seen: Arc::clone(&seen),
        }),
    );
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes).forward_http())),
        ..Config::default()
    })
    .unwrap();
    let request = Request::builder(Method::POST, "http://o.test/")
        .body(Body::bytes(vec![0; 65536]))
        .build()
        .unwrap();
    assert!(client.send(request).is_err());
    assert!(seen.load(SeqCst));
}
