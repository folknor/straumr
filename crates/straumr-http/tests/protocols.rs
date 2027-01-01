//! Which version of HTTP a client asks for, and speaks, under each policy.
#![cfg(feature = "blocking")]
#[cfg(feature = "h2")]
use std::{io::Read, num::NonZeroUsize};
use std::{
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
};
use straumr_dial::*;
use straumr_http::*;
use straumr_pki::RootCertStore;
use straumr_test_support::{Peer, next_head as head, patience};
use straumr_test_tls::ServerCertificate;
use straumr_tls::tls::{Connection, ServerConfig, ServerPolicy, Trust};

const OFFER: [&[u8]; 2] = [b"h2", b"http/1.1"];

fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}
/// A server that selects from `alpn`, and the trust in it.
fn secure(name: &str, alpn: &[&[u8]]) -> (ServerConfig, RootCertStore) {
    let own = ServerCertificate::loopback(&[name]);
    let config = ServerConfig::builder(ServerPolicy::public(), own.identity())
        .alpn(alpn.iter().map(|p| p.to_vec()).collect())
        .build()
        .unwrap();
    (config, own.roots())
}
#[cfg(feature = "h2")]
fn frame(kind: u8, flags: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}
/// Answers the first request over HTTP/2 with this header block and no body.
#[cfg(feature = "h2")]
fn answer_h2(s: &mut (impl Read + Write), block: &[u8]) {
    let mut preface = [0; 24];
    s.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    loop {
        let mut head = [0; 9];
        s.read_exact(&mut head).unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        s.read_exact(&mut vec![0; length as usize]).unwrap();
        if head[3] == 1 {
            break;
        }
    }
    let answer = [frame(4, 0, 0, &[]), frame(1, 5, 1, block)].concat();
    s.write_all(&answer).unwrap();
    s.flush().unwrap();
}
fn config(protocol: ProtocolPolicy) -> Config {
    Config {
        protocol,
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    }
}

/// The server knows HTTP/1.1 alone. Loopback has a route of its own where cleartext is
/// refused otherwise.
#[test]
fn an_http_server_is_spoken_to_in_http1_unless_http2_is_known() {
    for scheme_policy in [SchemePolicy::Any, SchemePolicy::HttpsOrLoopback] {
        let policies = [
            ProtocolPolicy::Http1,
            #[cfg(feature = "h2")]
            ProtocolPolicy::NegotiateHttp2OverTls,
        ];
        for policy in policies {
            let (listener, address) = listen();
            let peer = thread::spawn(move || {
                let mut s = Peer::accept(&listener, patience());
                let head = head(&mut s).unwrap();
                assert!(head.starts_with("GET / HTTP/1.1\r\n"), "{head}");
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            });
            let client = BlockingClient::try_new(Config {
                scheme_policy,
                ..config(policy)
            })
            .unwrap();
            let request = Request::get(&format!("http://{address}/")).unwrap();
            let response = client.send(request).unwrap();
            assert_eq!(response.protocol, HttpProtocol::Http1);
            assert_eq!(response.text().unwrap(), "ok");
            straumr_test_support::joined("the peer", patience(), peer);
        }
        #[cfg(feature = "h2")]
        {
            let (listener, address) = listen();
            let peer = thread::spawn(move || {
                let mut s = Peer::accept(&listener, patience());
                answer_h2(&mut s, b"\x88");
                drop(io::copy(&mut s, &mut io::sink()));
            });
            let client = BlockingClient::try_new(Config {
                scheme_policy,
                ..config(ProtocolPolicy::Http2PriorKnowledgeOnHttp)
            })
            .unwrap();
            let request = Request::get(&format!("http://{address}/")).unwrap();
            assert_eq!(client.send(request).unwrap().protocol, HttpProtocol::Http2);
            drop(client);
            straumr_test_support::joined("the peer", patience(), peer);
        }
    }
}

#[test]
fn an_https_server_selects_from_the_offer() {
    let h1 = &OFFER[1..];
    let http1 = HttpProtocol::Http1;
    #[cfg(feature = "h2")]
    let http2 = HttpProtocol::Http2;
    for (policy, offer, cases) in [
        (
            ProtocolPolicy::Http1,
            h1,
            [(&OFFER[..], http1), (h1, http1), (&[], http1)],
        ),
        #[cfg(feature = "h2")]
        (
            ProtocolPolicy::NegotiateHttp2OverTls,
            &OFFER[..],
            [(&OFFER[..], http2), (h1, http1), (&[], http1)],
        ),
        #[cfg(feature = "h2")]
        (
            ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            &OFFER[..],
            [(&OFFER[..], http2), (h1, http1), (&[], http1)],
        ),
    ] {
        for (known, protocol) in cases {
            let (server, roots) = secure("localhost", known);
            let (listener, address) = listen();
            let peer = thread::spawn(move || {
                let socket = Peer::accept(&listener, patience());
                let mut s = TlsStream::new(socket, Connection::server(&server)).unwrap();
                match protocol {
                    #[cfg(feature = "h2")]
                    HttpProtocol::Http2 => answer_h2(&mut s, b"\x88"),
                    HttpProtocol::Http1 => {
                        assert!(head(&mut s).unwrap().starts_with("GET / HTTP/1.1\r\n"));
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                        s.flush().unwrap();
                    }
                    _ => unreachable!("{protocol:?}"),
                }
                drop(io::copy(&mut s, &mut io::sink()));
            });
            let offered = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&offered);
            let tls = TlsPolicy::custom(move |_, offer| {
                use straumr_tls::tls::{ClientConfig, ClientPolicy};
                log.lock().unwrap().push(offer.names().to_vec());
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots.clone()).unwrap())
                    .alpn_offer(offer.clone())
                    .build()
                    .map_err(io::Error::other)
            });
            let client = BlockingClient::try_new(Config {
                connector: Arc::new(Direct(tls)),
                addresses: [("localhost", address)].try_into().unwrap(),
                ..config(policy)
            })
            .unwrap();
            let response = client
                .send(Request::get("https://localhost/").unwrap())
                .unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.protocol, protocol, "{policy:?} {known:?}");
            assert_eq!(*offered.lock().unwrap(), [offer]);
            drop((response, client));
            straumr_test_support::joined("the peer", patience(), peer);
        }
    }
}

/// Every dial: where to, and what it was to ask for.
#[cfg(feature = "h2")]
struct Asked(Direct, Mutex<Vec<(String, HttpProtocol)>>);
#[cfg(feature = "h2")]
impl Connector for Asked {
    fn connect(&self, target: Target) -> Connect<'_> {
        let host = target.origin.dial_host().to_owned();
        self.1
            .lock()
            .unwrap()
            .push((host, target.preferred_protocol));
        self.0.connect(target)
    }
}

/// One client on both sides of a redirect. It does not follow one from `https` to `http`,
/// and dials for the request that the caller then makes of it as for any other.
#[test]
#[cfg(feature = "h2")]
fn one_client_changes_the_version_with_the_scheme() {
    let (server, roots) = secure("secure.test", &OFFER);
    let plain = |answer: &'static str| {
        let (listener, address) = listen();
        let peer = thread::spawn(move || {
            let mut s = Peer::accept(&listener, patience());
            let head = head(&mut s).unwrap();
            write!(s, "HTTP/1.1 {answer}\r\nContent-Length: 0\r\n\r\n").unwrap();
            head.lines().next().unwrap().to_owned()
        });
        (address, peer)
    };
    let (first_address, first) = plain("302 Found\r\nLocation: https://secure.test/up");
    let (last_address, last) = plain("200 OK");
    let (listener, tls_address) = listen();
    let secure = thread::spawn(move || {
        let socket = Peer::accept(&listener, patience());
        let mut s = TlsStream::new(socket, Connection::server(&server)).unwrap();
        // `:status` and `location` by their names in the static table.
        let location = b"http://last.test/down";
        let length = [u8::try_from(location.len()).unwrap()];
        let block = [&b"\x08\x03302\x0f\x1f"[..], &length, location].concat();
        answer_h2(&mut s, &block);
        drop(io::copy(&mut s, &mut io::sink()));
    });
    let direct = Direct(TlsPolicy::with_trust(Trust::roots(roots).unwrap()));
    let asked = Arc::new(Asked(direct, Mutex::default()));
    let client = BlockingClient::try_new(Config {
        connector: Arc::<Asked>::clone(&asked),
        addresses: [
            ("first.test", first_address),
            ("secure.test", tls_address),
            ("last.test", last_address),
        ]
        .try_into()
        .unwrap(),
        redirects: Redirect::Follow(NonZeroUsize::new(5).unwrap()),
        ..config(ProtocolPolicy::NegotiateHttp2OverTls)
    })
    .unwrap();
    let mut expected = vec![
        ("first.test".to_owned(), HttpProtocol::Http1),
        ("secure.test".to_owned(), HttpProtocol::Http2),
    ];
    let response = client
        .send(Request::get("http://first.test/").unwrap())
        .unwrap();
    assert_eq!(response.protocol, HttpProtocol::Http2);
    assert_eq!(response.url.as_str(), "https://secure.test/up");
    assert_eq!(response.status, 302);
    assert_eq!(response.redirect_refused, Some(RedirectRefusal::Downgrade));
    assert_eq!(*asked.1.lock().unwrap(), expected);

    let next = response.headers["location"].to_str().unwrap();
    let response = client.send(Request::get(next).unwrap()).unwrap();
    assert_eq!(response.protocol, HttpProtocol::Http1);
    assert_eq!(response.status, 200);
    expected.push(("last.test".to_owned(), HttpProtocol::Http1));
    assert_eq!(*asked.1.lock().unwrap(), expected);
    drop((response, client));
    assert_eq!(
        straumr_test_support::joined("the first server", patience(), first),
        "GET / HTTP/1.1"
    );
    assert_eq!(
        straumr_test_support::joined("the last server", patience(), last),
        "GET /down HTTP/1.1"
    );
    straumr_test_support::joined("the secure server", patience(), secure);
}

/// Goes on once two dials are under way, which they never are if one waits for the other.
struct Both(AtomicUsize);
impl Connector for Both {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            self.0.fetch_add(1, SeqCst);
            while self.0.load(SeqCst) < 2 {
                futures_lite::future::yield_now().await;
            }
            Tcp.connect(target).await
        })
    }
}

/// An HTTP/1.1 connection serves one request at a time, so no request waits for the dial of
/// another one, though the client would for HTTP/2.
#[test]
fn requests_to_an_http_server_dial_at_once() {
    let (listener, address) = listen();
    let peer = thread::spawn(move || {
        for _ in 0..2 {
            let mut s = Peer::accept(&listener, patience());
            head(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        }
    });
    let client = BlockingClient::try_new(Config {
        connector: Arc::new(Both(AtomicUsize::new(0))),
        #[cfg(feature = "h2")]
        protocol: ProtocolPolicy::NegotiateHttp2OverTls,
        ..config(ProtocolPolicy::Http1)
    })
    .unwrap();
    let url = format!("http://{address}/");
    thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                let response = client.send(Request::get(&url).unwrap()).unwrap();
                assert_eq!(response.protocol, HttpProtocol::Http1);
            });
        }
    });
    straumr_test_support::joined("the peer", patience(), peer);
}
