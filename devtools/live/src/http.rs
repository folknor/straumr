//! Each case uses a real Node server. The driver suite checks the same
//! exchanges with independent frame and header readers on loopback.
use crate::{Evidence, Run};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Cursor, Read},
    process::{Command, Stdio},
    time::Duration,
};
use straumr_http::ErrorKind;
use straumr_http::straumr_dial::*;
use straumr_http::*;
use straumr_test_wait::{
    child::{self, Running},
    patience, watched,
};

fn version(program: &str, prefix: &str) -> std::io::Result<String> {
    let bytes = child::checked(Command::new(program).arg("--version"), 4096);
    let line = str::from_utf8(&bytes)
        .map_err(std::io::Error::other)?
        .lines()
        .next()
        .unwrap_or_default();
    assert!(
        line.strip_prefix(prefix)
            .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())),
        "{program}: {line}"
    );
    Ok(line.to_owned())
}

fn run(case: fn(), curl: bool) -> std::io::Result<Evidence> {
    let mut versions = format!("Node {}", version("node", "v")?);
    if curl {
        versions.push_str(", ");
        versions.push_str(&version("curl", "curl ")?);
    }
    case();
    Ok(Evidence {
        version: versions,
        recording: None,
    })
}

pub const CASES: &[(&str, Run)] = &[
    ("http.interop_streams", || run(interop_streams, false)),
    ("http.interop_payloads", || run(interop_payloads, false)),
    ("http.interop_compression", || {
        run(interop_compression, false)
    }),
    ("http.interop_pool_race_keepalive", || {
        run(interop_pool_race_keepalive, false)
    }),
    ("http.interop_tokio", || run(interop_tokio, false)),
    ("http.interop_byte_streams", || {
        run(interop_byte_streams, false)
    }),
    ("http.interop_curl_and_node", || {
        run(interop_curl_and_node, true)
    }),
    ("http.interop_node_https", || run(interop_node_https, false)),
];

fn port(child: &mut Running) -> u16 {
    let stdout = child.stdout.take().unwrap();
    watched(patience(), move || {
        let mut line = String::new();
        BufReader::new(stdout.take(16))
            .read_line(&mut line)
            .unwrap();
        line.trim().parse().unwrap()
    })
}
struct Peer {
    child: Running,
    base: String,
    protocol: HttpProtocol,
}
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if !std::thread::panicking() {
            assert!(self.child.wait(patience()).unwrap().success());
        }
    }
}
impl Peer {
    fn new(protocol: HttpProtocol) -> Self {
        let mut child = Running::spawn(
            Command::new("node")
                .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/src/http.cjs"))
                .arg(if protocol == HttpProtocol::Http2 {
                    "h2"
                } else {
                    "h1"
                })
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null()),
        )
        .unwrap();
        let port = port(&mut child);
        Self {
            child,
            base: format!("http://127.0.0.1:{port}"),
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
    for p in [HttpProtocol::Http1, HttpProtocol::Http2] {
        f(&Peer::new(p));
    }
}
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
fn interop_pool_race_keepalive() {
    let p = Peer::new(HttpProtocol::Http2);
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

fn interop_curl_and_node() {
    for (protocol, option) in [
        (HttpProtocol::Http1, "--http1.1"),
        (HttpProtocol::Http2, "--http2-prior-knowledge"),
    ] {
        let peer = Peer::new(protocol);
        let output = child::checked(
            Command::new("curl").args([
                "-q",
                "--noproxy",
                "*",
                option,
                "-fsS",
                "--data-binary",
                "hello",
                &format!("{}/echo", peer.base),
            ]),
            64,
        );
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
        assert_eq!(r.bytes().unwrap(), output);
    }
}

fn interop_node_https() {
    use std::{io::Write, sync::Arc};
    use straumr_tls::straumr_pki::RootCertStore;
    use straumr_tls::tls::AlertDescription;
    let own = straumr_test_tls::ServerCertificate::localhost();
    for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
        let mut child = Running::spawn(
            Command::new("node")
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
                .stderr(Stdio::null()),
        )
        .unwrap();
        writeln!(child.stdin.as_mut().unwrap(),"{}",serde_json::json!({"h2":protocol == HttpProtocol::Http2, "key":own.key().to_pkcs8_pem().as_str(),"cert":own.certificate().to_pem()})).unwrap();
        let port = port(&mut child);
        let peer = Peer {
            child,
            protocol,
            base: format!("https://localhost:{port}"),
        };
        let address = format!("127.0.0.1:{port}").parse().unwrap();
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
