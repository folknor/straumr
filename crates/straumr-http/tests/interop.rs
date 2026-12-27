#![cfg(all(feature = "high-level-client", feature = "blocking"))]
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Cursor},
    process::{Child, Stdio},
    time::Duration,
};
use straumr_http::*;

struct Peer {
    child: Child,
    base: String,
    protocol: Protocol,
}
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        drop(self.child.wait());
    }
}
impl Peer {
    fn new(node: &straumr_test_support::HostProgram, protocol: Protocol) -> Self {
        let mut child = node
            .command()
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer.js"))
            .arg(if protocol == Protocol::Http2 {
                "h2"
            } else {
                "h1"
            })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            base: format!("http://127.0.0.1:{}", line.trim()),
            protocol,
        }
    }
    fn get(&self, path: &str) -> Request {
        Request::get(&(self.base.clone() + path)).unwrap()
    }
    fn config(&self) -> Config {
        Config {
            protocol: match self.protocol {
                Protocol::Http1 => ProtocolPolicy::Http1,
                Protocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            },
            total_timeout: Duration::from_secs(5),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(3).unwrap()),
            ..Config::default()
        }
    }
    fn post(&self, path: &str) -> Request {
        Request::new(Method::POST, &(self.base.clone() + path)).unwrap()
    }
}
fn both(f: impl Fn(&Peer)) {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    for p in [Protocol::Http1, Protocol::Http2] {
        f(&Peer::new(&node, p));
    }
}
#[test]
fn interop_streams() {
    both(|p| {
        let c = BlockingClient::new(p.config());
        for length in [None, Some(400000)] {
            let data = vec![42; 400000];
            let request = p
                .post("/echo")
                .body(Body::reader(Cursor::new(data.clone()), length));
            let r = c.send(request).unwrap();
            assert_eq!(r.protocol, p.protocol);
            assert_eq!(r.bytes().unwrap(), data);
        }
        let r = c.send(p.get("/connections")).unwrap().text().unwrap();
        assert_eq!(r, "1");
        let r = c
            .send(p.post("/redirect").json(&[1, 2]).unwrap())
            .unwrap()
            .json::<Value>()
            .unwrap();
        assert_eq!(r["method"], "GET");
        assert_eq!(r["body"], "");
        assert!(r["headers"]["content-type"].is_null());
        let r = c.send(p.get("/progress")).unwrap();
        assert_eq!(r.status, 308);
        assert_eq!(resume::acknowledged(&r.headers, 100).unwrap(), 43);
        let r = c
            .send(resume::download(&(p.base.clone() + "/range"), 3, "\"v1\"").unwrap())
            .unwrap();
        assert_eq!(r.text().unwrap(), "defg");
    });
}
#[test]
fn interop_payloads() {
    both(|p| {
        let c = BlockingClient::new(p.config());
        let part = Body::reader(Cursor::new(vec![65; 50000]), Some(50000));
        let form =
            Multipart::new()
                .text("field", "yo")
                .part("upload", Some("a.txt"), "text/plain", part);
        let req = p
            .post("/details")
            .multipart(form)
            .unwrap()
            .query(&[("q", "a b")])
            .unwrap();
        let result = c.send(req).unwrap().json::<Value>().unwrap();
        let body = result["body"].as_str().unwrap();
        assert!(body.contains("filename=\"a.txt\"") && body.contains(&"A".repeat(50000)));
        assert_eq!(result["headers"]["content-length"], body.len().to_string());
        assert_eq!(result["url"], "/details?q=a+b");
        let r = c
            .send(
                resume::upload(&(p.base.clone() + "/details"), 3, 7, Body::bytes(b"defg")).unwrap(),
            )
            .unwrap()
            .json::<Value>()
            .unwrap();
        assert_eq!(r["headers"]["content-range"], "bytes 3-6/7");
        assert_eq!(r["body"], "defg");
    });
}
#[test]
fn interop_compression() {
    both(|p| {
        let c = BlockingClient::new(p.config());
        for encoding in ["gzip", "br", "zstd"] {
            let r = c.send(p.get(&format!("/{encoding}"))).unwrap();
            assert!(!r.headers.contains_key("content-length"));
            assert_eq!(r.bytes().unwrap(), vec![90; 100000]);
            let r = c.send(p.get(&format!("/{encoding}/bad"))).unwrap();
            assert!(r.bytes().is_err(), "accepted truncated {encoding}");
            let r = c.send(p.get(&format!("/{encoding}/junk"))).unwrap();
            assert!(
                r.bytes().is_err(),
                "accepted trailing junk after {encoding}"
            );
            let mut req = p.get(&format!("/{encoding}"));
            req.decoded_limit = Some(DecodedBytes(1024));
            assert_eq!(
                c.send(req).unwrap().bytes().unwrap_err().kind(),
                ErrorKind::Limit(LimitKind::DecodedBody)
            );
        }
        assert_eq!(
            c.send(p.get("/gzip/multi")).unwrap().bytes().unwrap().len(),
            200000
        );
        let mut req = p.get("/br");
        req.decoded_limit = Some(DecodedBytes(1024));
        assert_eq!(
            c.send(req).unwrap().bytes().unwrap_err().kind(),
            ErrorKind::Limit(LimitKind::DecodedBody)
        );
    });
}
#[test]
fn interop_pool_race_keepalive() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    let p = Peer::new(&node, Protocol::Http2);
    let c = BlockingClient::new(Config {
        ping_interval: straumr_http::NonZeroDuration::new(Duration::from_millis(30)),
        ..p.config()
    });
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        let mut threads = Vec::new();
        for _ in 0..8 {
            threads.push(s.spawn(|| {
                barrier.wait();
                c.send(p.get("/connections")).unwrap().text().unwrap()
            }));
        }
        for t in threads {
            assert_eq!(t.join().unwrap(), "1");
        }
    });
    let held = c.send(p.get("/large")).unwrap();
    assert_eq!(
        c.send(p.get("/large")).unwrap().bytes().unwrap().len(),
        1 << 20
    );
    drop(held);
    assert_ne!(c.send(p.get("/slow")).unwrap().text().unwrap(), "0");
    assert_eq!(c.send(p.get("/connections")).unwrap().text().unwrap(), "1");
}
#[test]
#[cfg(feature = "tokio")]
fn interop_tokio() {
    both(|p| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let c = Client::tokio(p.config());
                let r = c
                    .send(
                        p.post("/echo")
                            .body(Body::tokio(Cursor::new(vec![1; 200000]), Some(200000))),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.bytes().await.unwrap(), vec![1; 200000]);
                let r = c.send(p.get("/connections")).await.unwrap();
                assert_eq!(r.text().await.unwrap(), "1");
            });
    });
}

#[test]
#[cfg(feature = "tokio")]
fn interop_byte_streams() {
    use futures_lite::StreamExt;
    both(|p| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let client = Client::tokio(p.config());
                let body = Body::chunks(
                    futures_lite::stream::iter([
                        Ok(Bytes::from_static(b"one")),
                        Ok(Bytes::from_static(b"two")),
                    ]),
                    Some(6),
                );
                let response = client.send(p.post("/echo").body(body)).await.unwrap();
                let mut stream = Box::pin(response.bytes_stream());
                let mut out = Vec::new();
                while let Some(data) = stream.next().await {
                    out.extend_from_slice(&data.unwrap());
                }
                assert_eq!(out, b"onetwo");
                let mut response = client.send(p.get("/large")).await.unwrap();
                let mut sink = tokio::io::sink();
                assert_eq!(
                    tokio::io::copy(&mut response, &mut sink).await.unwrap(),
                    1 << 20
                );
            });
    });
}

#[test]
#[ignore = "requires public Internet and trusted roots"]
fn interop_public_https() {
    for (host, policy, protocol) in [
        (
            "https://example.com/",
            ProtocolPolicy::Http1,
            Protocol::Http1,
        ),
        (
            "https://www.cloudflare.com/",
            ProtocolPolicy::NegotiateHttp2OverTls,
            Protocol::Http2,
        ),
    ] {
        let cfg = Config {
            protocol: policy,
            total_timeout: Duration::from_secs(20),
            ..Config::default()
        };
        let response = BlockingClient::new(cfg.clone())
            .send(Request::get(host).unwrap())
            .unwrap();
        eprintln!(
            "blocking {host} {:?} {}",
            response.protocol, response.status
        );
        assert_eq!(response.protocol, protocol);
        assert!(!response.bytes().unwrap().is_empty());
        #[cfg(feature = "tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let r = Client::tokio(cfg)
                    .send(Request::get(host).unwrap())
                    .await
                    .unwrap();
                eprintln!("tokio {host} {:?} {}", r.protocol, r.status);
                assert_eq!(r.protocol, protocol);
                assert!(!r.bytes().await.unwrap().is_empty());
            });
    }
}

#[test]
fn interop_curl_and_node() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    let Some(curl) = straumr_test_support::test_peer("curl") else {
        return;
    };
    // A curl without nghttp2 (the one Windows ships, for one) refuses
    // `--http2-prior-knowledge`; its `Features:` line says so up front.
    let version = curl.command().args(["-q", "--version"]).output().unwrap();
    assert!(version.status.success(), "{version:?}");
    let said = String::from_utf8_lossy(&version.stdout);
    let features = said.lines().find_map(|line| line.strip_prefix("Features:"));
    let features = features.unwrap_or_else(|| panic!("no features: {version:?}"));
    let curl_h2 = features
        .split_whitespace()
        .any(|feature| feature == "HTTP2");
    for (protocol, option) in [
        (Protocol::Http1, "--http1.1"),
        (Protocol::Http2, "--http2-prior-knowledge"),
    ] {
        if protocol == Protocol::Http2 && !curl_h2 {
            straumr_test_support::lacking("curl has no HTTP/2 support");
            continue;
        }
        let peer = Peer::new(&node, protocol);
        let output = curl
            .command()
            .args([
                "-q",
                "--noproxy",
                "*",
                option,
                "-fsS",
                "--data-binary",
                "hello",
                &format!("{}/echo", peer.base),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let r = BlockingClient::new(peer.config())
            .send(peer.post("/echo").body(Body::bytes(b"hello")))
            .unwrap();
        assert_eq!(r.bytes().unwrap(), output.stdout);
    }
}

#[test]
fn interop_node_https() {
    use std::{io::Write, sync::Arc};
    use straumr_crypto::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        rng::OsRng,
    };
    use straumr_tls::{
        tls::{AlertDescription, RootCertStore},
        x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
    };
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("localhost"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2045, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["localhost"],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    for protocol in [Protocol::Http1, Protocol::Http2] {
        let mut child = node
            .command()
            .args([
                "-e",
                r#"
const lines = require("node:readline").createInterface({input:process.stdin})
lines.once("line", line => {
    const options = JSON.parse(line)
    const reply = (req,res) => res.end("hello")
    const server = options.h2 ? require("node:http2").createSecureServer(options,reply)
                              : require("node:https").createServer(options,reply)
    server.listen(0,"127.0.0.1",()=>console.log(server.address().port))
})
lines.on("close",()=>process.exit(0))
"#,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.as_mut().unwrap(),"{}",serde_json::json!({"h2":protocol == Protocol::Http2, "key":key.to_pkcs8_pem().as_str(),"cert":cert.to_pem()})).unwrap();
        let mut port = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let peer = Peer {
            child,
            protocol,
            base: format!("https://localhost:{}", port.trim()),
        };
        let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
        let mut cfg = Config {
            protocol: ProtocolPolicy::NegotiateHttp2OverTls,
            addresses: [
                ("localhost".into(), address),
                ("wrong.invalid".into(), address),
            ]
            .into(),
            ..peer.config()
        };
        // Not the default policy: with `native-roots` that depends on the root
        // bundle of the host, whose absence can be another failure.
        let mozilla = TlsPolicy::with_trust(
            straumr_tls::tls::Trust::roots(RootCertStore::mozilla()).unwrap(),
        );
        cfg.connector = Arc::new(Direct(mozilla));
        let refused = BlockingClient::new(cfg.clone()).send(peer.get("/"));
        let alert = |error: Error| {
            assert_eq!(error.kind(), ErrorKind::OriginCertificate);
            error.tls().unwrap().1.certificate().unwrap().alert()
        };
        assert_eq!(refused.err().map(alert), Some(AlertDescription::UnknownCa));
        cfg.connector = Arc::new(Direct(TlsPolicy::with_trust(
            straumr_tls::tls::Trust::roots(roots.clone()).unwrap(),
        )));
        let c = BlockingClient::new(cfg.clone());
        let wrong = c.send(Request::get("https://wrong.invalid/").unwrap());
        assert_eq!(
            wrong.err().map(alert),
            Some(AlertDescription::BadCertificate)
        );
        let r = c.send(peer.get("/")).unwrap();
        assert_eq!(r.protocol, protocol);
        assert_eq!(r.text().unwrap(), "hello");
        #[cfg(feature = "tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let r = Client::tokio(cfg).send(peer.get("/")).await.unwrap();
                assert_eq!(r.protocol, protocol);
                assert_eq!(r.text().await.unwrap(), "hello");
            });
    }
}
