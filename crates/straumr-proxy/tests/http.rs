//! The connector under a straumr-http client, and PAC scripts over HTTP.
#![cfg(feature = "http")]
mod support;
use std::sync::{Arc, Mutex};
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver, TlsPolicy, straumr_tls};
use support::*;

fn client(c: ProxyConnector) -> BlockingClient {
    BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(c)),
        ..Config::default()
    })
}
fn explicit(proxy: &str) -> Resolver {
    Resolver::explicit(&ProxyConfig {
        all: proxy.into(),
        ..Default::default()
    })
    .unwrap()
}
fn contains(log: &Log, text: &str) -> bool {
    let text = text.as_bytes();
    log.lock()
        .unwrap()
        .iter()
        .any(|l| l.windows(text.len()).any(|w| w.eq_ignore_ascii_case(text)))
}

#[test]
fn requests_through_every_proxy() {
    let (http, http_log) = http_origin();
    let (https, https_log, origin_tls) = https_origin();
    let (server, proxy_tls) = identity(&[b"http/1.1"]);
    let rules = |login: &str| Rules {
        login: Some(login.into()),
        tls: None,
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
                let request = Request::get(&url).unwrap().bearer("hunter2").unwrap();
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
        tls: None,
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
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
    let e = client(connector).send(Request::get("https://o.x/secret?token").unwrap());
    assert!(matches!(e.err(), Some(straumr_http::Error::Connect)));
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 3 && seen[0].contains("refused the credentials"));
    for text in seen.iter() {
        for secret in ["hunter2", "alice", "YWxpY2", "sesame", "secret", "token"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
#[test]
fn origin_certificates_and_address_overrides() {
    let (https, log, policy) = https_origin();
    let (addr, proxy_log) = proxy(Rules::default());
    let route = format!("http://{addr}");
    let url = format!("https://localhost:{}/", https.port());
    let (_, other) = identity(&[]);
    for trust in [other, TlsPolicy::default()] {
        let c = client(ProxyConnector::new(explicit(&route)).with_origin_tls(trust));
        assert!(c.send(Request::get(&url).unwrap()).is_err());
    }
    assert!(log.lock().unwrap().is_empty());
    // The address goes to the proxy while the certificate still has to match
    // the name.
    proxy_log.lock().unwrap().clear();
    let c = BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(
            ProxyConnector::new(explicit(&route)).with_origin_tls(policy),
        )),
        addresses: [("localhost".to_string(), https)].into(),
        ..Config::default()
    });
    let page = c.send(Request::get(&url).unwrap()).unwrap().text();
    assert_eq!(page.unwrap(), "origin");
    assert!(contains(&proxy_log, &format!("CONNECT {https} ")));
}
#[test]
fn http2_is_negotiated_with_the_origin() {
    // This server offers only HTTP/1.1, which a client that prefers version 2
    // has to fall back to.
    let (https, _, policy) = https_origin();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = BlockingClient::new(Config {
        protocol: straumr_http::Protocol::Http2,
        connector: Arc::new(HttpConnector::new(connector)),
        ..Config::default()
    });
    let url = format!("https://localhost:{}/", https.port());
    match c.send(Request::get(&url).unwrap()) {
        Ok(r) => assert_eq!(r.protocol, straumr_http::Protocol::Http1),
        Err(e) => panic!("{e}"),
    }
    let _ = straumr_tls::tls::ProtocolVersion::TLSv1_3;
}
#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread")]
async fn the_tokio_client() {
    let (https, _, policy) = https_origin();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = straumr_http::Client::tokio(Config {
        connector: Arc::new(HttpConnector::new(connector)),
        ..Config::default()
    });
    let url = format!("https://localhost:{}/", https.port());
    let page = c.send(Request::get(&url).unwrap()).await.unwrap();
    assert_eq!(page.text().await.unwrap(), "origin");
}

#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
mod pac {
    use super::*;
    use std::{io::Write, time::Duration};
    use straumr_proxy::{Error, Origin, PacFailure, Route, SystemSettings, Target};

    fn script_server(reply: String) -> String {
        let addr = serve(move |mut s| {
            head(&mut s);
            let _ = s.write_all(reply.as_bytes());
        });
        format!("http://{addr}/proxy.pac")
    }
    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
    fn system(url: &str, failure: PacFailure) -> Resolver {
        let mut s = SystemSettings::new(Origin::Application);
        s.pac_url = Some(url.into());
        s.https = Some(straumr_proxy::Proxy::parse("manual:1").unwrap());
        Resolver::builder()
            .environment([("", ""); 0])
            .settings(s)
            .pac_failure(failure)
            .pac_timeout(Duration::from_secs(1))
            .build()
    }
    #[test]
    fn a_script_picks_the_proxy() {
        let (https, _, policy) = https_origin();
        let (addr, log) = proxy(Rules::default());
        let body = format!(
            "function FindProxyForURL(url, host) {{
                if (url.indexOf('secret') >= 0) return 'PROXY leak:1';
                return host == 'localhost' ? 'PROXY {addr}' : 'DIRECT';
            }}"
        );
        let resolver = Resolver::pac_url(&script_server(ok(&body)));
        let c = client(ProxyConnector::new(resolver).with_origin_tls(policy));
        let url = format!("https://localhost:{}/secret", https.port());
        let page = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(page.text().unwrap(), "origin");
        assert_eq!(log.lock().unwrap().len(), 1);
    }
    #[test]
    fn scripts_that_cannot_be_had() {
        let target = Target::parse("https://a.x/").unwrap();
        let gone = format!("http://{}/proxy.pac", dead());
        let manual = system(&gone, PacFailure::NextSource).lookup(&target);
        assert!(matches!(&manual.unwrap()[..], [Route::Proxy(p)] if p.host() == "manual"));
        let strict = system(&gone, PacFailure::Error).lookup(&target);
        assert!(matches!(strict, Err(Error::Pac(_))));
        assert!(Resolver::pac_url(&gone).lookup(&target).is_err());
        // A server that answers and a script that is broken are never passed
        // over, whatever the policy.
        for reply in [
            "HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n".to_string(),
            ok("not a script"),
            ok("function FindProxyForURL() { return 'CARRIER pigeon'; }"),
            ok("function FindProxyForURL() { throw 1; }"),
            ok(&" ".repeat(2 << 20)),
        ] {
            let url = script_server(reply);
            let result = system(&url, PacFailure::NextSource).lookup(&target);
            assert!(matches!(result, Err(Error::Pac(_))), "{result:?}");
        }
        // Nor is one whose server cannot prove who it is.
        let (https, _, _) = https_origin();
        let url = format!("https://localhost:{}/p", https.port());
        let result = system(&url, PacFailure::NextSource).lookup(&target);
        assert!(matches!(result, Err(Error::Pac(_))));
    }
    #[test]
    fn scripts_from_files_and_text() {
        let target = Target::parse("https://a.x/").unwrap();
        let text = "function FindProxyForURL(u, h) { return 'SOCKS5 s:1; DIRECT'; }";
        let path = format!("{}/proxy-test.pac", env!("CARGO_TARGET_TMPDIR"));
        std::fs::write(&path, text).unwrap();
        for r in [
            Resolver::pac_script(text),
            Resolver::pac_url(&format!("file://{path}")),
        ] {
            let routes = r.lookup(&target).unwrap();
            assert!(matches!(&routes[..], [Route::Proxy(p), Route::Direct]
                if p.to_string() == "socks5h://s:1"));
        }
        assert!(
            Resolver::pac_url("file:///no/such.pac")
                .lookup(&target)
                .is_err()
        );
    }
}
