//! The connector under a straumr-http client.
#![cfg(feature = "http-connector")]
pub(crate) use crate::support;
pub(crate) use std::sync::{Arc, Mutex, atomic::Ordering::SeqCst};
pub(crate) use straumr_dial::TlsPolicy;
pub(crate) use straumr_http::{BlockingClient, Config, Request};
pub(crate) use straumr_proxy::{
    ConnectError, HttpConnector, ProxyConfig, ProxyConnector, Resolver, straumr_tls,
};
pub(crate) use support::*;

pub(crate) fn client(c: ProxyConnector) -> BlockingClient {
    BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(c))),
        ..Config::default()
    })
    .unwrap()
}
pub(crate) fn explicit(proxy: &str) -> Resolver {
    Resolver::explicit(&ProxyConfig {
        all: proxy.into(),
        ..Default::default()
    })
    .unwrap()
}
/// What the connector says ended it.
pub(crate) fn own(error: &straumr_http::Error) -> Option<&straumr_proxy::RouteError> {
    connection(error)?.route_error()
}
pub(crate) fn connection(error: &straumr_http::Error) -> Option<&ConnectError> {
    let source = std::error::Error::source(error)?;
    source.downcast_ref::<ConnectError>()
}
pub(crate) fn contains(log: &Log, text: &str) -> bool {
    let text = text.as_bytes();
    log.lock()
        .unwrap()
        .iter()
        .any(|l| l.windows(text.len()).any(|w| w.eq_ignore_ascii_case(text)))
}

#[test]
fn requests_through_every_proxy() {
    let (http, http_log) = http_origin();
    let http = http.address();
    let (https, https_log, origin_tls) = https_origin();
    let https = https.address();
    let (server, proxy_tls) = identity(&[b"http/1.1"]);
    let rules = |login: &str| Rules {
        login: Some(login.into()),
        ..Rules::default()
    };
    let (plain, plain_log) = proxy(rules("Basic dTpw"));
    let (socks, socks_log) = proxy(rules("u\0p"));
    let (secure, secure_log) = proxy(Rules {
        tls: Some(server),
        ..rules("Basic dTpw")
    });
    for (route, log) in [
        (format!("http://u:p@{plain}"), &plain_log),
        (format!("socks5h://u:p@{socks}"), &socks_log),
        (
            format!("https://u:p@localhost:{}", secure.port()),
            &secure_log,
        ),
    ] {
        let c = client(
            ProxyConnector::new(explicit(&route))
                .with_proxy_tls(proxy_tls.clone())
                .with_origin_tls(origin_tls.clone()),
        );
        for url in [
            format!("http://localhost:{}/page?token=sesame", http.port()),
            format!("https://localhost:{}/page?token=sesame", https.port()),
        ] {
            // Twice, so that the tunnel is used again.
            for _ in 0..2 {
                let request = Request::get(&url).bearer("hunter2").build().unwrap();
                assert_eq!(c.send(request).unwrap().text().unwrap(), "origin");
            }
        }
        // One tunnel for each origin. The proxy learns no more than it needs.
        assert_eq!(log.lock().unwrap().len(), 2, "{route}");
        for secret in ["sesame", "hunter2", "page"] {
            assert!(!contains(log, secret), "{route}");
        }
    }
    // The origin hears nothing of the proxy or its login.
    for log in [&http_log, &https_log] {
        assert_eq!(log.lock().unwrap().len(), 6);
        assert!(contains(log, "GET /page?token=sesame HTTP/1.1\r\n"));
        for secret in ["proxy-", "dTpw", "CONNECT"] {
            assert!(!contains(log, secret));
        }
    }
}
#[test]
fn errors_hold_no_secrets() {
    let (addr, _) = proxy(Rules {
        login: Some("other".into()),
        ..Rules::default()
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = std::sync::Arc::<_>::clone(&seen);
    let connector = ProxyConnector::new(explicit(&format!("http://alice:hunter2@{addr}")))
        .on_failure(move |t, e| log.lock().unwrap().push(format!("{t:?} {e:?} {e}")));
    let url = "https://bob:sesame@o.x/secret?token";
    let shown = format!("{connector:?} {:?}", connector.resolver());
    assert!(!shown.contains("hunter2"));
    let target = straumr_proxy::Target::parse(url).unwrap();
    let error = connector.connect_blocking(&target).unwrap_err();
    let error: std::io::Error = error.into();
    seen.lock()
        .unwrap()
        .push(format!("{error:?} {error} {target:?}"));
    let e = client(connector).send(Request::get("https://o.x/secret?token").build().unwrap());
    assert!(matches!(
        e.err(),
        Some(e) if e.kind() == straumr_http::ErrorKind::ProxyAuthenticationRejected
    ));
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 3 && seen[0].contains("remembered: false"));
    for text in seen.iter() {
        for secret in ["hunter2", "alice", "YWxpY2", "sesame", "secret", "token"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
#[test]
fn origin_certificates_and_address_overrides() {
    let (https, log, policy) = https_origin();
    let https = https.address();
    let (addr, proxy_log) = proxy(Rules::default());
    let route = format!("http://{addr}");
    let url = format!("https://localhost:{}/", https.port());
    let refused = |trust| {
        let c = client(ProxyConnector::new(explicit(&route)).with_origin_tls(trust));
        let Err(error) = c.send(Request::get(&url).build().unwrap()) else {
            panic!("untrusted origin accepted")
        };
        error
    };
    let cause = |error: &straumr_http::Error| {
        let source = connection(error).map(ConnectError::error);
        let io = match source {
            Some(straumr_proxy::ConnectFailure::OriginTls { source: io, .. }) => io,
            Some(straumr_proxy::ConnectFailure::OriginTlsSetup(setup)) => {
                let straumr_dial::TlsSetupError::Roots(roots) = setup.as_ref() else {
                    panic!("{setup:?}")
                };
                return (std::io::Error::from(roots.clone()).kind(), false);
            }
            _ => panic!("{error:?}"),
        };
        let certificate = io
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<straumr_tls::tls::Error>())
            .is_some_and(|cause| cause.certificate().is_some());
        (io.kind(), certificate)
    };
    let (_, other) = identity(&[]);
    let mut untrusting = vec![
        other,
        TlsPolicy::with_trust(
            straumr_tls::tls::Trust::roots(straumr_pki::RootCertStore::mozilla()).unwrap(),
        ),
    ];
    // The default also wants the installed roots where `native-roots` is on. Windows
    // has no bundle of them, nor has every other host, and then no handshake begins.
    match TlsPolicy::configured() {
        Ok(_) => untrusting.push(TlsPolicy::default()),
        Err(missing) => {
            assert!(matches!(missing, straumr_dial::TlsSetupError::Roots(_)));
            assert_eq!(
                std::io::Error::from(missing).kind(),
                std::io::ErrorKind::NotFound
            );
            let error = refused(TlsPolicy::default());
            assert_eq!(error.kind(), straumr_http::ErrorKind::TlsSetup);
            assert_eq!(cause(&error), (std::io::ErrorKind::NotFound, false));
        }
    }
    for trust in untrusting {
        let error = refused(trust);
        assert_eq!(error.kind(), straumr_http::ErrorKind::OriginCertificate);
        let (peer, tls) = error.tls().unwrap();
        assert_eq!(peer, straumr_dial::TlsPeer::Origin);
        assert_eq!(
            tls.certificate().unwrap().alert(),
            straumr_tls::tls::AlertDescription::UnknownCa
        );
        assert!(cause(&error).1);
    }
    assert!(log.lock().unwrap().is_empty());
    // The address goes to the proxy while the certificate still has to match
    // the name.
    proxy_log.lock().unwrap().clear();
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(
            ProxyConnector::new(explicit(&route)).with_origin_tls(policy),
        ))),
        addresses: [("localhost", https)].try_into().unwrap(),
        ..Config::default()
    })
    .unwrap();
    let page = c.send(Request::get(&url).build().unwrap()).unwrap().text();
    assert_eq!(page.unwrap(), "origin");
    assert!(contains(&proxy_log, &format!("CONNECT {https} ")));
}
/// The forwarded `system-trust` feature: the machine does not know the test
/// origin's certificate, so a tunnelled request to it is refused.
#[cfg(feature = "system-trust")]
#[test]
fn system_trust_refuses_a_private_origin() {
    straumr_test_support::on_test_machine(
        "http::system_trust_refuses_a_private_origin",
        |machine| {
            let (https, log, _) = https_origin();
            let https = https.address();
            let (addr, _) = proxy(Rules::default());
            let trust = straumr_test_tls::test_trust!(machine, []);
            let c = client(
                ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(
                    TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&trust)),
                ),
            );
            let url = format!("https://localhost:{}/", https.port());
            let Err(e) = c.send(Request::get(&url).build().unwrap()) else {
                panic!("the private origin was accepted");
            };
            assert_eq!(e.kind(), straumr_http::ErrorKind::OriginCertificate);
            assert!(log.lock().unwrap().is_empty());
        },
    );
}
#[test]
fn http2_is_negotiated_with_the_origin() {
    // This server offers only HTTP/1.1, which a client that prefers version 2
    // has to fall back to.
    let (https, _, policy) = https_origin();
    let https = https.address();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = BlockingClient::try_new(Config {
        protocol: straumr_http::ProtocolPolicy::NegotiateHttp2OverTls,
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(connector))),
        ..Config::default()
    })
    .unwrap();
    let url = format!("https://localhost:{}/", https.port());
    match c.send(Request::get(&url).build().unwrap()) {
        Ok(r) => assert_eq!(r.protocol, straumr_dial::HttpProtocol::Http1),
        Err(e) => panic!("{e}"),
    }
    let _ = straumr_tls::tls::ProtocolVersion::TLSv1_3;
}
#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread")]
async fn the_tokio_client() {
    let (https, _, policy) = https_origin();
    let https = https.address();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = straumr_http::Client::try_tokio(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(connector))),
        ..Config::default()
    })
    .unwrap();
    let url = format!("https://localhost:{}/", https.port());
    let page = c.send(Request::get(&url).build().unwrap()).await.unwrap();
    assert_eq!(page.text().await.unwrap(), "origin");
}

pub(crate) fn forward(routes: ProxyConnector) -> BlockingClient {
    BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes).forward_http())),
        ..Config::default()
    })
    .unwrap()
}

#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn pac_path_changes_do_not_reuse_direct_connections() {
    let (origin, seen) = http_origin();
    let origin = origin.address();
    let (proxy, log) = proxy(Rules::default());
    let script = format!(
        "function FindProxyForURL(url,host) {{ return url.endsWith('/direct') ? 'DIRECT' : 'PROXY {proxy}'; }}"
    );
    let c = BlockingClient::try_new(Config {
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(1).unwrap(),
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(ProxyConnector::new(
            Resolver::pac_script(&script),
        )))),
        ..Config::default()
    })
    .unwrap();
    for path in ["direct", "tunnel"] {
        let r = c
            .send(
                Request::get(&format!("http://{origin}/{path}"))
                    .build()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(r.text().unwrap(), "origin");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(log.lock().unwrap().len(), 1);
}

/// The script is asked about each path, and says the same of most.
#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn paths_with_the_same_answer_of_a_script_share_a_tunnel() {
    let (origin, _) = http_origin();
    let origin = origin.address();
    let (proxy, log) = proxy(Rules::default());
    let script = format!(
        "function FindProxyForURL(url,host) {{ return url.endsWith('/direct') ? 'DIRECT' : 'PROXY {proxy}'; }}"
    );
    let c = client(ProxyConnector::new(Resolver::pac_script(&script)));
    let send = |path: &str| {
        let request = Request::get(&format!("http://{origin}/{path}"))
            .build()
            .unwrap();
        assert_eq!(c.send(request).unwrap().text().unwrap(), "origin");
    };
    for _ in 0..2 {
        for i in 0..20 {
            send(&i.to_string());
        }
        send("direct");
    }
    assert_eq!(log.lock().unwrap().len(), 1);
}

/// The same where the system names the script. Each path has a proxy of its own,
/// so none can be right without the script.
#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn a_script_of_the_system_is_asked_for_each_path() {
    use straumr_proxy::{Origin, PacSource, SystemRules};
    let (origin, _) = http_origin();
    let origin = origin.address();
    let ((one, one_log), (other, other_log)) = (proxy(Rules::default()), proxy(Rules::default()));
    let script = format!(
        "function FindProxyForURL(url,host) {{ return url.endsWith('/one') ? 'PROXY {one}' : 'PROXY {other}'; }}"
    );
    // The origin is on loopback, which no script is asked about otherwise.
    let resolver = Resolver::builder()
        .environment([("NO_PROXY", "<-loopback>")])
        .settings(straumr_proxy::SettingsSource::reader(move |_| {
            let mut s = SystemRules::new(Origin::Application);
            s.pac = Some(PacSource::inline(&script));
            Ok(Some(s.into()))
        }))
        .build();
    let c = client(ProxyConnector::new(resolver));
    let tunnels = || [&one_log, &other_log].map(|log| log.lock().unwrap().len());
    // The last two are on the connections of the first two.
    for (path, expected) in [
        ("one", [1, 0]),
        ("other", [1, 1]),
        ("one", [1, 1]),
        ("other", [1, 1]),
    ] {
        let r = c
            .send(
                Request::get(&format!("http://{origin}/{path}"))
                    .build()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(r.text().unwrap(), "origin");
        assert_eq!(tunnels(), expected, "{path}");
    }
}

/// Each client remembers the way of a path for as long as requests come, and has to forget it with
/// the resolver. The second client fetches the script with an engine of its own.
#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn a_change_of_network_reaches_the_paths_that_clients_remember() {
    use std::io::Write;
    let (origin, _) = http_origin();
    let origin = origin.address();
    let ((old, old_log), (new, new_log)) = (proxy(Rules::default()), proxy(Rules::default()));
    let script = |proxy: &str| format!("function FindProxyForURL() {{ return 'PROXY {proxy}'; }}");
    let served = Arc::new(Mutex::new(script(&old.to_string())));
    let current = Arc::clone(&served);
    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetched = Arc::clone(&fetches);
    let server = serve(move |mut s| {
        head_so_far(&mut s);
        fetched.fetch_add(1, SeqCst);
        let body = current.lock().unwrap().clone();
        let length = body.len();
        drop(write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        ));
    });
    let resolver = Resolver::pac_url(&format!("http://{}/proxy.pac", server.address()));
    let other = resolver.with_pac_tls(TlsPolicy::disabled());
    let clients = [resolver.clone(), other].map(|r| client(ProxyConnector::new(r)));
    let send = || {
        for client in &clients {
            let request = Request::get(&format!("http://{origin}/page"))
                .build()
                .unwrap();
            assert_eq!(client.send(request).unwrap().text().unwrap(), "origin");
        }
    };
    // How often the script was fetched, and the tunnels through each proxy.
    let seen = || {
        let tunnels = [&old_log, &new_log].map(|log| log.lock().unwrap().len());
        (fetches.load(SeqCst), tunnels)
    };
    send();
    assert_eq!(seen(), (2, [2, 0]));
    // The same answer goes on with the same tunnels.
    resolver.network_changed();
    send();
    assert_eq!(seen(), (4, [2, 0]));
    *served.lock().unwrap() = script(&new.to_string());
    send();
    assert_eq!(seen(), (4, [2, 0]));
    resolver.network_changed();
    send();
    send();
    assert_eq!(seen(), (6, [2, 2]));
}

/// The proxy of the old network takes a request for a tunnel and is silent. The next request asks
/// it too, and does not wait for what the first one hears.
#[test]
fn a_change_of_network_parts_the_dials_of_two_requests() {
    use std::{net::TcpListener, thread};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let resolver = explicit(&format!("http://{address}"));
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(ProxyConnector::new(
            resolver.clone(),
        )))),
        protocol: straumr_http::ProtocolPolicy::NegotiateHttp2OverTls,
        ..Config::default()
    })
    .unwrap();
    let asked = || {
        let mut peer = straumr_test_host::Peer::accept(&listener, straumr_test_wait::patience());
        let head = head_so_far(&mut peer);
        assert!(head.starts_with(b"CONNECT far.test:443 "));
        peer
    };
    let send = || {
        let request = Request::get("https://far.test/").build().unwrap();
        client.send(request).err().expect("no tunnel").kind()
    };
    thread::scope(|scope| {
        let first = scope.spawn(send);
        let old = asked();
        resolver.network_changed();
        let second = scope.spawn(send);
        let new = asked();
        drop(old);
        assert_eq!(first.join().unwrap(), straumr_http::ErrorKind::Proxy);
        assert!(!second.is_finished());
        drop(new);
        assert_eq!(second.join().unwrap(), straumr_http::ErrorKind::Proxy);
    });
}

/// Without a script the route is that of the origin, and a connection can be used
/// again for another path.
#[test]
fn one_connection_serves_every_path_without_a_script() {
    use std::io::Write;
    use straumr_http::Redirect;
    let (proxy, _) = proxy(Rules::default());
    let builder = || Resolver::builder().environment([("", ""); 0]);
    for (case, resolver) in [
        ("direct", Resolver::direct()),
        ("explicit", explicit(&format!("http://{proxy}"))),
        (
            "no system",
            builder()
                .settings(straumr_proxy::SettingsSource::Disabled)
                .build(),
        ),
        // No script of the system is asked about loopback.
        (
            "bypassed",
            builder()
                .settings(straumr_proxy::SettingsSource::reader(|_| Ok(None)))
                .build(),
        ),
    ] {
        // The heads of each connection.
        let log: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let heads = Arc::clone(&log);
        let origin = serve(move |mut s| {
            let index = {
                let mut heads = heads.lock().unwrap();
                heads.push(Vec::new());
                heads.len() - 1
            };
            loop {
                let head = String::from_utf8(head_so_far(&mut s)).unwrap();
                let Some(path) = head.split(' ').nth(1).map(str::to_owned) else {
                    return;
                };
                let reply = match &*path {
                    "/moved" => "302 Found\r\nLocation: /there",
                    _ => "200 OK",
                };
                heads.lock().unwrap()[index].push(path);
                write!(s, "HTTP/1.1 {reply}\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        let origin = origin.address();
        let c = client(ProxyConnector::new(resolver));
        for path in ["a", "b", "moved"] {
            let request = Request::get(&format!("http://{origin}/{path}"))
                .redirects(Redirect::Follow(std::num::NonZeroUsize::MIN))
                .build()
                .unwrap();
            let response = c.send(request).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.text().unwrap(), "");
        }
        let expected = [["/a", "/b", "/moved", "/there"]];
        assert_eq!(*log.lock().unwrap(), expected, "{case}");
    }
}

#[test]
#[ignore = "requires public Internet and trusted roots"]
fn public_https_through_local_tunnels() {
    use straumr_dial::HttpProtocol;
    use straumr_http::ProtocolPolicy;
    let (addr, log) = proxy(Rules::default());
    for scheme in ["http", "socks5h"] {
        for (url, policy, protocol) in [
            (
                "https://example.com/",
                ProtocolPolicy::Http1,
                HttpProtocol::Http1,
            ),
            (
                "https://www.cloudflare.com/",
                ProtocolPolicy::NegotiateHttp2OverTls,
                HttpProtocol::Http2,
            ),
        ] {
            let connector =
                HttpConnector::new(ProxyConnector::new(explicit(&format!("{scheme}://{addr}"))))
                    .forward_http();
            let c = BlockingClient::try_new(Config {
                connector: straumr_base::Shared::new(Arc::new(connector)),
                protocol: policy,
                ..Config::default()
            })
            .unwrap();
            let r = c.send(Request::get(url).build().unwrap()).unwrap();
            eprintln!("{scheme} {url} {:?} {}", r.protocol, r.status);
            assert_eq!(r.protocol, protocol);
            assert!(!r.bytes().unwrap().is_empty());
        }
    }
    assert_eq!(log.lock().unwrap().len(), 4);
}

#[test]
fn node_forward_and_curl_through_local_routes() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
    };
    let Some(node) = straumr_test_base::test_peer(straumr_test_base::HostTool::Node) else {
        return;
    };
    // Our client goes the same ways without it.
    let curl = straumr_test_base::test_peer(straumr_test_base::HostTool::Curl);
    let mut node = node
        .command()
        .args([
            "-e",
            r#"
const http = require('node:http')
const origin = http.createServer((req,res) => {
    res.end(req.headers['proxy-authorization'] ? 'leaked' : req.url)
})
origin.listen(0,'127.0.0.1',()=>{
    const base = 'http://127.0.0.1:'+origin.address().port
    const proxy = http.createServer((req,res)=>{
        if(req.url !== base+'/test?q=1' || req.headers['proxy-authorization'] !== 'Basic dTpw') {
            res.writeHead(407).end()
            return
        }
        http.get(req.url,up=>up.pipe(res))
    })
    proxy.listen(0,'127.0.0.1',()=>console.log(base+' '+proxy.address().port))
})
process.stdin.resume()
process.stdin.on('end',()=>process.exit(0))
"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(node.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (origin, port) = line.trim().split_once(' ').unwrap();
    let url = format!("{origin}/test?q=1");
    let (addr, log) = proxy(Rules::default());
    for (route, tunnel) in [
        (format!("http://u:p@127.0.0.1:{port}"), false),
        (format!("http://{addr}"), true),
        (format!("socks5h://{addr}"), true),
    ] {
        let routes = ProxyConnector::new(explicit(&route));
        let c = if tunnel {
            client(routes)
        } else {
            forward(routes)
        };
        let r = c.send(Request::get(&url).build().unwrap()).unwrap();
        assert_eq!(r.text().unwrap(), "/test?q=1");
        let Some(curl) = &curl else {
            continue;
        };
        let mut curl = curl.command();
        curl.args(["-q", "-fsS", "--noproxy", "", "--proxy", &route]);
        if tunnel && route.starts_with("http:") {
            curl.arg("--proxytunnel");
        }
        let output = curl.arg(&url).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"/test?q=1");
    }
    drop(node.stdin.take());
    assert!(node.wait().unwrap().success());
    let clients = 1 + usize::from(curl.is_some());
    assert_eq!(log.lock().unwrap().len(), 2 * clients);
}

/// The same trouble has the same name whether there is a proxy in between or not.
#[test]
fn a_dial_that_fails_is_named_as_without_a_proxy() {
    use straumr_dial::Direct;
    use straumr_http::{ConnectStage, ErrorKind};
    let closed = straumr_test_host::ClosedPort::new();
    let url = format!("http://{}/", closed.address());
    let through = |route: Option<String>| -> Arc<dyn straumr_dial::Connector> {
        match route {
            None => Arc::new(Direct::default()),
            Some(route) => Arc::new(HttpConnector::new(ProxyConnector::new(explicit(&route)))),
        }
    };
    for connector in [
        through(None),
        // No proxy for this target, one that is down, and one that has to be asked
        // for an address found here.
        through(Some(String::new())),
        through(Some(format!("http://{}", closed.address()))),
        through(Some(format!("socks5://{}", closed.address()))),
    ] {
        let c = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(connector),
            ..Config::default()
        })
        .unwrap();
        let error = c.send(Request::get(&url).build().unwrap()).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    }
}

/// A connector without any time left has nothing to say of TLS where there is
/// none.
#[test]
fn plain_http_never_runs_out_of_time_in_tls() {
    use straumr_proxy::{ConnectFailure, ConnectStep};
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(
            ProxyConnector::new(explicit("http://127.0.0.1:9")).with_timeout(
                straumr_base::time::Timeout::After(std::time::Duration::ZERO),
            ),
        ))),
        ..Config::default()
    })
    .unwrap();
    for (url, expected) in [
        ("http://o.test/", ConnectStep::Routes),
        ("https://o.test/", ConnectStep::OriginTls),
    ] {
        let error = c.send(Request::get(url).build().unwrap()).err().unwrap();
        let failure = connection(&error).unwrap().error();
        let named = matches!(
            failure,
            ConnectFailure::LookupTimeout(_) | ConnectFailure::OriginSetupTimeout(_)
        ) && failure.step() == Some(expected);
        assert!(named, "{url} {error:?}");
    }
}

/// Whoever asks which group a response came over is told of the origin's TLS, through
/// a proxy too, and never of the proxy's own.
#[test]
fn a_response_has_the_handshake_of_its_origin() {
    use straumr_dial::Direct;
    let (plain, _) = http_origin();
    let plain = plain.address();
    let (secure, _, trust) = https_origin();
    let secure = secure.address();
    let (server, proxy_trust) = identity(&[b"http/1.1"]);
    let (outer, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let routes = ProxyConnector::new(explicit(&format!("https://localhost:{}", outer.port())))
        .with_proxy_tls(proxy_trust)
        .with_origin_tls(trust.clone());
    let connectors: [Arc<dyn straumr_dial::Connector>; 2] = [
        Arc::new(Direct(trust)),
        Arc::new(HttpConnector::new(routes)),
    ];
    for connector in connectors {
        let c = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(connector),
            ..Config::default()
        })
        .unwrap();
        let get = |url: String| c.send(Request::get(&url).build().unwrap()).unwrap();
        let response = get(format!("http://localhost:{}/", plain.port()));
        assert_eq!(response.handshake, None);
        assert_eq!(response.text().unwrap(), "origin");
        // The second is on the same connection.
        for _ in 0..2 {
            let response = get(format!("https://localhost:{}/", secure.port()));
            let settled = response.handshake.unwrap();
            assert_eq!(
                settled.version(),
                straumr_tls::tls::ProtocolVersion::TLSv1_3
            );
            assert!(!settled.retried());
            assert_eq!(response.text().unwrap(), "origin");
        }
    }
}

#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn a_script_picks_the_proxy() {
    use crate::discovery::{ok, script_server};
    let (https, _, policy) = https_origin();
    let https = https.address();
    let (addr, log) = proxy(Rules::default());
    let body = format!(
        "function FindProxyForURL(url, host) {{
                if (url.indexOf('secret') >= 0) return 'PROXY leak:1';
                return host == 'localhost' ? 'PROXY {addr}' : 'DIRECT';
            }}"
    );
    let (_script, url) = script_server(ok(&body));
    let resolver = Resolver::pac_url(&url);
    let c = client(ProxyConnector::new(resolver).with_origin_tls(policy));
    let url = format!("https://localhost:{}/secret", https.port());
    let page = c.send(Request::get(&url).build().unwrap()).unwrap();
    assert_eq!(page.text().unwrap(), "origin");
    assert_eq!(log.lock().unwrap().len(), 1);
}
