//! The connector that a process has in common. Each test runs again in a process of its own,
//! since the proxy settings and the roots are named by the environment.
#![cfg(feature = "http-connector")]
#[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
#[path = "../shared/files.rs"]
mod files;
use crate::support;
use std::sync::Arc;
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{ConnectError, HttpConnector, ProxyConnector, Resolver, Target};
use straumr_test_support::{child, child_with_environment};
use support::*;

fn is_application(test: &str) -> bool {
    child::enter(test, "application")
}

fn run_application(test: &str, environment: &[(&str, &str)], changes: &[&dyn Fn()]) {
    let mut run = child_with_environment(
        test,
        "application",
        straumr_proxy::proxy_variables(),
        environment,
    );
    if let Some((_, file)) = environment
        .iter()
        .find(|(name, _)| *name == "SSL_CERT_FILE")
    {
        straumr_test_support::bundle(&mut run, std::path::Path::new(file));
    }
    child::run_steps(&mut run, test, "application", changes);
}

#[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
use child::step as change_roots;

#[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
#[test]
fn inherited_paths_are_untouched_by_root_changes() {
    const TEST: &str = "shared::inherited_paths_are_untouched_by_root_changes";
    if is_application(TEST) {
        change_roots();
        change_roots();
        child::complete(TEST, "application");
        return;
    }
    let home = straumr_test_support::Scratch::new("shared-changes");
    let unrelated = straumr_test_support::Scratch::new("shared-unrelated");
    files::decoys(&unrelated);
    let path = unrelated.path().join("roots.pem");
    let later = unrelated.path().join("later.pem");
    run_application(
        TEST,
        &[
            ("SSL_CERT_FILE", path.to_str().unwrap()),
            ("SHARED_CONNECTOR_ROOTS", later.to_str().unwrap()),
        ],
        &[&|| files::install(&home, b"new"), &|| files::remove(&home)],
    );
    files::assert_untouched(&unrelated);
}

/// What a client that is made for this request alone gets.
fn get(connector: HttpConnector, url: &str) -> straumr_http::Result<String> {
    let client = BlockingClient::try_new(Config {
        connector: Arc::new(connector),
        ..Config::default()
    })?;
    client.send(Request::get(url).build()?)?.text()
}

/// Whether the proxy's refusal was known, so that no password went out.
fn remembered(error: &ConnectError) -> bool {
    match error.route_error().unwrap() {
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered },
        ) => *remembered,
        error => panic!("{error:?}"),
    }
}

#[test]
fn a_refused_password_is_sent_once_by_the_whole_process() {
    const TEST: &str = "shared::a_refused_password_is_sent_once_by_the_whole_process";
    if !is_application(TEST) {
        let (addr, log) = proxy(Rules {
            login: Some("another".into()),
            ..Rules::default()
        });
        run_application(
            TEST,
            &[("HTTP_PROXY", &format!("http://user:wrong@{addr}"))],
            &[],
        );
        let log = log.lock().unwrap();
        let logins = log.iter().filter(|head| {
            let head = String::from_utf8_lossy(head).to_lowercase();
            head.contains("\r\nproxy-authorization: basic ")
        });
        // The first, that of the connector with its own memory, and the one after the user
        // had dealt with it.
        assert_eq!((logins.count(), log.len()), (3, 3));
        return;
    }
    let known = |connector: HttpConnector| {
        let error = get(connector, "http://origin.test/").unwrap_err();
        let source = std::error::Error::source(&error).unwrap();
        remembered(source.downcast_ref().unwrap())
    };
    let target = Target::parse("http://origin.test/").unwrap();
    let tunnel_known = |connector: ProxyConnector| {
        let error = connector.connect_blocking(&target).unwrap_err();
        remembered(&error)
    };
    // Each is made anew, as by a program that reconnects.
    assert!(!known(HttpConnector::shared()));
    let all_know = || {
        assert!(known(HttpConnector::shared()));
        assert!(known(HttpConnector::shared().forward_http()));
        assert!(known(HttpConnector::shared_without_roots()));
        assert!(tunnel_known(ProxyConnector::shared()));
        #[cfg(all(feature = "system-trust", any(windows, target_os = "macos")))]
        {
            assert!(known(HttpConnector::shared_system().unwrap())); // machine trust
            assert!(tunnel_known(ProxyConnector::shared_system().unwrap())); // machine trust
        }
    };
    all_know();

    let own = ProxyConnector::new(Resolver::default());
    assert!(!tunnel_known(own.clone()));
    assert!(tunnel_known(own.clone()));
    own.clear_refusals();
    all_know();

    HttpConnector::shared().proxies().clear_refusals();
    assert!(!known(HttpConnector::shared_without_roots()));
    all_know();
    child::complete(TEST, "application");
}

/// The desktop names a script on a server that only this machine trusts. Each connector fetches
/// it by its own trust, and every call finds what the first one got.
#[cfg(all(
    feature = "system-trust",
    feature = "pac",
    not(any(windows, target_os = "macos"))
))]
#[test]
fn the_trust_of_the_machine_is_for_its_script_too() {
    use std::io::Write;
    const TEST: &str = "shared::the_trust_of_the_machine_is_for_its_script_too";
    if !is_application(TEST) {
        let scratch = straumr_test_support::Scratch::new("shared-script");
        let home = scratch.path().to_str().unwrap();
        let (config, own) = certified(&[b"http/1.1"]);
        let roots = scratch.path().join("roots.pem");
        files::install(&scratch, own.certificate().to_pem().as_bytes());
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&fetches);
        let server = serve(move |s| {
            let server = straumr_tls::tls::Connection::server(&config);
            if let Ok(mut s) = straumr_dial::TlsStream::new(s, server) {
                head_so_far(&mut s);
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = "function FindProxyForURL() { return 'PROXY office:1'; }";
                let length = body.len();
                let sent = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}"
                );
                drop(sent.and_then(|()| s.close()));
            }
        });
        let server = server.address();
        let script = format!("https://localhost:{}/proxy.pac", server.port());
        let settings = format!("[Proxy Settings]\nProxyType=2\nProxy Config Script={script}\n");
        files::settings(&scratch, &settings);
        run_application(
            TEST,
            &[
                ("XDG_CURRENT_DESKTOP", "KDE"),
                ("XDG_CONFIG_HOME", home),
                ("XDG_CONFIG_DIRS", home),
                ("SSL_CERT_FILE", roots.to_str().unwrap()),
            ],
            &[&|| files::remove(&scratch)],
        );
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
        return;
    }
    let target = Target::parse("https://origin.test/").unwrap();
    let first = ProxyConnector::shared_system().unwrap(); // machine trust
    // It has read them. The default policy could too, with the feature `native-roots`, and
    // does not find them any more.
    change_roots();
    let later = ProxyConnector::shared_system().unwrap(); // machine trust
    for connector in [first, later] {
        let without = ProxyConnector::shared().resolver().lookup(&target);
        assert!(without.is_err(), "{without:?}");
        let routes = connector.resolver().lookup(&target).unwrap();
        assert!(
            matches!(&routes[..], [straumr_proxy::Route::Proxy(p)] if p.host() == "office"),
            "{routes:?}"
        );
    }
    child::complete(TEST, "application");
}

/// The roots are missing at first. What works without them, and what with them, once for the
/// origin's TLS and once for the proxy's.
#[cfg(all(feature = "system-trust", not(any(windows, target_os = "macos"))))]
#[test]
fn the_trust_of_the_machine_or_none() {
    use straumr_http::ErrorKind;
    const TEST: &str = "shared::the_trust_of_the_machine_or_none";
    /// The proxy decides about the HTTP slot alone, so HTTPS origins are reached directly.
    const ORIGINS: &str = "SHARED_CONNECTOR_ORIGINS";
    if !is_application(TEST) {
        let scratch = straumr_test_support::Scratch::new("shared-trust");
        let path = |name: &str| scratch.path().join(name).to_str().unwrap().to_owned();
        let (config, own) = certified(&[b"http/1.1"]);
        let (plain, _) = http_origin();
        let plain = plain.address();
        let (secure, _) = https_origin_as(config.clone());
        let secure = secure.address();
        let (addr, tunnels) = proxy(Rules {
            tls: Some(config),
            ..Rules::default()
        });
        run_application(
            TEST,
            &[
                ("HTTP_PROXY", &format!("https://localhost:{}", addr.port())),
                ("NO_PROXY", "<-loopback>"),
                ("SSL_CERT_FILE", &path("roots.pem")),
                (
                    ORIGINS,
                    &format!(
                        "http://localhost:{} https://localhost:{}",
                        plain.port(),
                        secure.port()
                    ),
                ),
            ],
            &[
                &|| files::install(&scratch, own.certificate().to_pem().as_bytes()),
                &|| files::remove(&scratch),
            ],
        );
        assert_eq!(tunnels.lock().unwrap().len(), 1);
        return;
    }
    let origins = std::env::var(ORIGINS).unwrap();
    let (through_proxy, direct) = origins.split_once(' ').unwrap();
    // On this side, and before anybody is dialled.
    let refused = |connector: fn() -> HttpConnector| {
        for url in [through_proxy, direct] {
            let error = get(connector(), url).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::TlsSetup, "{url}");
        }
        let unvisited = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        unvisited.set_nonblocking(true).unwrap();
        let url = format!("https://{}", unvisited.local_addr().unwrap());
        let error = get(connector(), &url).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TlsSetup);
        let nobody = unvisited.accept().unwrap_err();
        assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
    };

    let missing = HttpConnector::shared_system().unwrap_err(); // machine trust
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{missing}");
    refused(HttpConnector::shared_without_roots);

    change_roots();
    let trusted = || {
        for url in [through_proxy, direct] {
            let page = get(HttpConnector::shared_system().unwrap(), url); // machine trust
            assert_eq!(page.unwrap(), "origin", "{url}");
        }
    };
    // Whoever does without TLS still does, and the bundle is read once.
    get(HttpConnector::shared_system().unwrap(), direct).unwrap(); // machine trust
    refused(HttpConnector::shared_without_roots);
    change_roots();
    trusted();
    child::complete(TEST, "application");
}
