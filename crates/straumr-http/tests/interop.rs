use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Cursor},
    process::{Child, Command, Stdio},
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
        let _ = self.child.wait();
    }
}
impl Peer {
    fn new(protocol: Protocol) -> Self {
        let mut child = Command::new("node")
            .arg("tests/peer.js")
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
            protocol: self.protocol,
            total_timeout: Duration::from_secs(5),
            redirects: Redirect::Follow(3),
            ..Config::default()
        }
    }
    fn post(&self, path: &str) -> Request {
        Request::new(Method::POST, &(self.base.clone() + path)).unwrap()
    }
}
fn both(f: impl Fn(&Peer)) {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("Node unavailable");
        return;
    }
    for p in [Protocol::Http1, Protocol::Http2] {
        f(&Peer::new(p))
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
        assert_eq!(resume::acknowledged(&r.headers, 100), Ok(43));
        let r = c
            .send(resume::download(&(p.base.clone() + "/range"), 3, "\"v1\"").unwrap())
            .unwrap();
        assert_eq!(r.text().unwrap(), "defg");
    })
}
#[test]
fn interop_payloads() {
    both(|p| {
        let c = BlockingClient::new(p.config());
        let part = Body::reader(Cursor::new(vec![65; 50000]), Some(50000));
        let form = Multipart::new()
            .text("field", "yo")
            .unwrap()
            .part("upload", Some("a.txt"), "text/plain", part)
            .unwrap();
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
    })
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
        }
        assert_eq!(
            c.send(p.get("/gzip/multi")).unwrap().bytes().unwrap().len(),
            200000
        );
        let mut req = p.get("/br");
        req.limit = Some(1024);
        assert_eq!(c.send(req).unwrap().bytes().unwrap_err(), Error::Limit);
    })
}
#[test]
fn interop_pool_race_keepalive() {
    if Command::new("node").arg("--version").output().is_err() {
        return;
    }
    let p = Peer::new(Protocol::Http2);
    let c = BlockingClient::new(Config {
        ping_interval: Some(Duration::from_millis(30)),
        ..p.config()
    });
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        let mut threads = Vec::new();
        for _ in 0..8 {
            threads.push(s.spawn(|| {
                barrier.wait();
                c.send(p.get("/connections")).unwrap().text().unwrap()
            }))
        }
        for t in threads {
            assert_eq!(t.join().unwrap(), "1")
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
                assert_eq!(r.text().await.unwrap(), "1")
            })
    })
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
                    out.extend_from_slice(&data.unwrap())
                }
                assert_eq!(out, b"onetwo");
                let mut response = client.send(p.get("/large")).await.unwrap();
                let mut sink = tokio::io::sink();
                assert_eq!(
                    tokio::io::copy(&mut response, &mut sink).await.unwrap(),
                    1 << 20
                );
            })
    })
}
