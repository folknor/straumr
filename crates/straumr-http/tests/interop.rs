use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Cursor},
    process::{Child, Stdio},
    time::Duration,
};
use straumr_dial::*;
use straumr_http::ErrorKind;
use straumr_http::*;

struct Peer {
    child: Child,
    base: String,
    protocol: HttpProtocol,
}
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        drop(self.child.wait());
    }
}
impl Peer {
    fn new(node: &straumr_test_base::HostProgram, protocol: HttpProtocol) -> Self {
        let mut child = node
            .command()
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/peer.js"))
            .arg(if protocol == HttpProtocol::Http2 {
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
        Request::get(&(self.base.clone() + path)).build().unwrap()
    }
    fn config(&self) -> Config {
        Config {
            protocol: match self.protocol {
                HttpProtocol::Http1 => ProtocolPolicy::Http1,
                HttpProtocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
                other => unreachable!("{other:?}"),
            },
            total_timeout: straumr_base::time::Timeout::After(Duration::from_secs(5)),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(3).unwrap()),
            ..Config::default()
        }
    }
    fn post(&self, path: &str) -> Request {
        Request::builder(Method::POST, &(self.base.clone() + path))
            .build()
            .unwrap()
    }
}
fn both(f: impl Fn(&Peer)) {
    let Some(node) = straumr_test_base::test_peer(straumr_test_base::HostTool::Node) else {
        return;
    };
    for p in [HttpProtocol::Http1, HttpProtocol::Http2] {
        f(&Peer::new(&node, p));
    }
}
#[test]
fn interop_streams() {
    both(|p| {
        let c = BlockingClient::try_new(p.config()).unwrap();
        for length in [None, Some(400000)] {
            let data = vec![42; 400000];
            let request = p
                .post("/echo")
                .into_builder()
                .body(Body::reader(Cursor::new(data.clone()), length))
                .build()
                .unwrap();
            let r = c.send(request).unwrap();
            assert_eq!(r.protocol, p.protocol);
            assert_eq!(r.bytes().unwrap(), data);
        }
        let r = c.send(p.get("/connections")).unwrap().text().unwrap();
        assert_eq!(r, "1");
        let r = c
            .send(
                p.post("/redirect")
                    .into_builder()
                    .json(&[1, 2])
                    .build()
                    .unwrap(),
            )
            .unwrap()
            .json::<Value>()
            .unwrap();
        assert_eq!(r["method"], "GET");
        assert_eq!(r["body"], "");
        assert!(r["headers"]["content-type"].is_null());
        let r = c.send(p.get("/progress")).unwrap();
        assert_eq!(r.status, 308);
        assert_eq!(
            resume::drive::acknowledged(&r, resume::CompleteLength(100))
                .unwrap()
                .next_offset(),
            resume::ByteOffset(43)
        );
        let r = c
            .send(
                resume::download(
                    &(p.base.clone() + "/range"),
                    resume::ByteOffset(3),
                    "\"v1\"",
                )
                .build()
                .unwrap(),
            )
            .unwrap();
        assert_eq!(r.text().unwrap(), "defg");
    });
}
#[test]
fn interop_payloads() {
    both(|p| {
        let c = BlockingClient::try_new(p.config()).unwrap();
        let part = Body::reader(Cursor::new(vec![65; 50000]), Some(50000));
        let form =
            Multipart::new()
                .text("field", "yo")
                .part("upload", Some("a.txt"), "text/plain", part);
        let req = p
            .post("/details")
            .into_builder()
            .multipart(form)
            .query(&[("q", "a b")])
            .build()
            .unwrap();
        let result = c.send(req).unwrap().json::<Value>().unwrap();
        let body = result["body"].as_str().unwrap();
        assert!(body.contains("filename=\"a.txt\"") && body.contains(&"A".repeat(50000)));
        assert_eq!(result["headers"]["content-length"], body.len().to_string());
        assert_eq!(result["url"], "/details?q=a+b");
        let r = c
            .send(
                resume::upload(
                    &(p.base.clone() + "/details"),
                    resume::ByteOffset(3),
                    resume::CompleteLength(7),
                    Body::bytes("defg"),
                )
                .build()
                .unwrap(),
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
        let c = BlockingClient::try_new(p.config()).unwrap();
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
            let req = p
                .get(&format!("/{encoding}"))
                .into_builder()
                .decoded_limit(DecodedBytes(1024))
                .build()
                .unwrap();
            assert_eq!(
                c.send(req).unwrap().bytes().unwrap_err().kind(),
                ErrorKind::Limit(LimitKind::DecodedBody)
            );
        }
        assert_eq!(
            c.send(p.get("/gzip/multi")).unwrap().bytes().unwrap().len(),
            200000
        );
        let req = p
            .get("/br")
            .into_builder()
            .decoded_limit(DecodedBytes(1024))
            .build()
            .unwrap();
        assert_eq!(
            c.send(req).unwrap().bytes().unwrap_err().kind(),
            ErrorKind::Limit(LimitKind::DecodedBody)
        );
    });
}
#[test]
fn interop_pool_race_keepalive() {
    let Some(node) = straumr_test_base::test_peer(straumr_test_base::HostTool::Node) else {
        return;
    };
    let p = Peer::new(&node, HttpProtocol::Http2);
    let c = BlockingClient::try_new(Config {
        ping_interval: straumr_base::time::Timeout::After(
            NonZeroDuration::new(Duration::from_millis(30)).unwrap(),
        ),
        ..p.config()
    })
    .unwrap();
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
                let c = Client::try_tokio(p.config()).unwrap();
                let r = c
                    .send(
                        p.post("/echo")
                            .into_builder()
                            .body(Body::tokio(Cursor::new(vec![1; 200000]), Some(200000)))
                            .build()
                            .unwrap(),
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
                let client = Client::try_tokio(p.config()).unwrap();
                let body = Body::chunks(
                    futures_lite::stream::iter([
                        Ok(Bytes::from_static(b"one")),
                        Ok(Bytes::from_static(b"two")),
                    ]),
                    Some(6),
                );
                let response = client
                    .send(p.post("/echo").into_builder().body(body).build().unwrap())
                    .await
                    .unwrap();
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
            HttpProtocol::Http1,
        ),
        (
            "https://www.cloudflare.com/",
            ProtocolPolicy::NegotiateHttp2OverTls,
            HttpProtocol::Http2,
        ),
    ] {
        let cfg = Config {
            protocol: policy,
            total_timeout: straumr_base::time::Timeout::After(Duration::from_secs(20)),
            ..Config::default()
        };
        let response = BlockingClient::try_new(cfg.clone())
            .unwrap()
            .send(Request::get(host).build().unwrap())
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
                let r = Client::try_tokio(cfg)
                    .unwrap()
                    .send(Request::get(host).build().unwrap())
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
    let Some(node) = straumr_test_base::test_peer(straumr_test_base::HostTool::Node) else {
        return;
    };
    let Some(curl) = straumr_test_base::test_peer(straumr_test_base::HostTool::Curl) else {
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
        (HttpProtocol::Http1, "--http1.1"),
        (HttpProtocol::Http2, "--http2-prior-knowledge"),
    ] {
        if protocol == HttpProtocol::Http2 && !curl_h2 {
            straumr_test_base::lacking("curl has no HTTP/2 support");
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
        let r = BlockingClient::try_new(peer.config())
            .unwrap()
            .send(
                peer.post("/echo")
                    .into_builder()
                    .body(Body::bytes("hello"))
                    .build()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(r.bytes().unwrap(), output.stdout);
    }
}

#[test]
fn interop_node_https() {
    use std::{io::Write, sync::Arc};
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::AlertDescription;
    let Some(node) = straumr_test_base::test_peer(straumr_test_base::HostTool::Node) else {
        return;
    };
    let own = straumr_test_tls::ServerCertificate::localhost();
    for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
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
        writeln!(child.stdin.as_mut().unwrap(),"{}",serde_json::json!({"h2":protocol == HttpProtocol::Http2, "key":own.key().to_pkcs8_pem().as_str(),"cert":own.certificate().to_pem()})).unwrap();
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
            addresses: [("localhost", address), ("wrong.invalid", address)]
                .try_into()
                .unwrap(),
            ..peer.config()
        };
        // Not the default policy: with `native-roots` that depends on the root
        // bundle of the host, whose absence can be another failure.
        let mozilla = TlsPolicy::with_trust(
            straumr_tls::tls::Trust::roots(RootCertStore::mozilla()).unwrap(),
        );
        cfg.connector = straumr_base::Shared::new(Arc::new(Direct(mozilla)));
        let refused = BlockingClient::try_new(cfg.clone())
            .unwrap()
            .send(peer.get("/"));
        let alert = |error: Error| {
            assert_eq!(error.kind(), ErrorKind::OriginCertificate);
            error.tls().unwrap().1.certificate().unwrap().alert()
        };
        assert_eq!(refused.err().map(alert), Some(AlertDescription::UnknownCa));
        cfg.connector =
            straumr_base::Shared::new(Arc::new(Direct(TlsPolicy::with_trust(own.trust()))));
        let c = BlockingClient::try_new(cfg.clone()).unwrap();
        let wrong = c.send(Request::get("https://wrong.invalid/").build().unwrap());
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
                let r = Client::try_tokio(cfg)
                    .unwrap()
                    .send(peer.get("/"))
                    .await
                    .unwrap();
                assert_eq!(r.protocol, protocol);
                assert_eq!(r.text().await.unwrap(), "hello");
            });
    }
}
