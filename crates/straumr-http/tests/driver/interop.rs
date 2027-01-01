//! The live http.interop_* cases use Node and curl. Here a scripted peer
//! reads the client's actual requests with test-wire, including HPACK state
//! across requests. All exchanges in a script must share one connection.
use super::*;
use std::io::{BufRead, BufReader, Cursor};
use straumr_test_wire::{
    hpack,
    http1::{self, Framing, NameValue, Seen},
    http2::{ACK, DATA, END_HEADERS, END_STREAM, HEADERS, PING, RESET, SETTINGS, WINDOW, number},
};

struct Upload {
    method: Vec<u8>,
    path: Vec<u8>,
    fields: Vec<NameValue>,
    body: Vec<u8>,
}
impl Upload {
    fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

struct Script {
    socket: BufReader<Peer>,
    headers: Option<hpack::Reader>,
    id: u32,
}

impl Script {
    fn write(&mut self, bytes: &[u8]) {
        self.socket.get_mut().write_all(bytes).unwrap();
    }

    fn receive(&mut self) -> (u8, u8, u32, Vec<u8>) {
        loop {
            let (kind, flags, id, bytes) = peer::read_flags(&mut self.socket);
            match kind {
                SETTINGS if flags == 0 => self.write(&frame(SETTINGS, ACK, 0, &[])),
                SETTINGS => (),
                PING if flags == 0 => self.write(&frame(PING, ACK, 0, &bytes)),
                _ => return (kind, flags, id, bytes),
            }
        }
    }

    fn request(&mut self, method: &str, path: &str) -> Upload {
        let request = if self.headers.is_some() {
            self.h2()
        } else {
            self.h1()
        };
        assert_eq!(request.method, method.as_bytes());
        assert_eq!(request.path, path.as_bytes());
        if let Some(n) = request.header(b"content-length") {
            assert_eq!(n, request.body.len().to_string().as_bytes());
        }
        request
    }

    fn h1(&mut self) -> Upload {
        let head = read_head(&mut self.socket);
        let Some(Seen::Head {
            method,
            target: path,
            fields,
            framing,
            http11: true,
            ..
        }) = http1::request_head(head.as_bytes(), 1 << 20)
        else {
            panic!("{head}")
        };
        let mut body = Vec::new();
        match framing {
            Framing::Length(n) => {
                body.resize(usize::try_from(n).unwrap(), 0);
                self.socket.read_exact(&mut body).unwrap();
            }
            Framing::Chunked => loop {
                let mut line = String::new();
                self.socket.read_line(&mut line).unwrap();
                let size =
                    http1::chunk_size(line.strip_suffix("\r\n").unwrap().as_bytes()).unwrap();
                let start = body.len();
                assert!(size <= 1 << 20);
                body.resize(start + usize::try_from(size).unwrap(), 0);
                self.socket.read_exact(&mut body[start..]).unwrap();
                let mut end = [0; 2];
                self.socket.read_exact(&mut end).unwrap();
                assert_eq!(&end, b"\r\n");
                if size == 0 {
                    break;
                }
            },
        }
        Upload {
            method,
            path,
            fields,
            body,
        }
    }

    fn h2(&mut self) -> Upload {
        let (flags, block) = loop {
            let (kind, flags, id, bytes) = self.receive();
            if matches!(kind, WINDOW | RESET) {
                continue;
            }
            assert_eq!(kind, HEADERS);
            assert_ne!(flags & END_HEADERS, 0);
            self.id = id;
            break (flags, bytes);
        };
        let fields = self.headers.as_mut().unwrap().read(&block, 65536).unwrap();
        let mut request = Upload {
            fields: fields.into_iter().map(|f| (f.name, f.value)).collect(),
            method: Vec::new(),
            path: Vec::new(),
            body: Vec::new(),
        };
        request.method = request.header(b":method").unwrap().to_vec();
        request.path = request.header(b":path").unwrap().to_vec();
        if flags & END_STREAM == 0 {
            loop {
                let (kind, flags, id, bytes) = self.receive();
                if kind == WINDOW {
                    continue;
                }
                assert_eq!((kind, id), (DATA, self.id));
                request.body.extend(bytes);
                if flags & END_STREAM != 0 {
                    break;
                }
            }
        }
        request
    }

    fn reply(&mut self, status: &str, fields: &[(&str, &str)], body: &[u8]) {
        let len = body.len().to_string();
        let fields = fields
            .iter()
            .copied()
            .chain([("content-length", len.as_str())]);
        if self.headers.is_none() {
            self.write(format!("HTTP/1.1 {status} Reply\r\n").as_bytes());
            for (key, value) in fields {
                self.write(format!("{key}: {value}\r\n").as_bytes());
            }
            self.write(b"\r\n");
            self.write(body);
            return;
        }
        // Literal fields without indexing, short names and values only.
        let mut block = Vec::new();
        for (key, value) in [(":status", status)].into_iter().chain(fields) {
            block.push(0);
            for text in [key, value] {
                assert!(text.len() < 127);
                block.push(u8::try_from(text.len()).unwrap());
                block.extend(text.as_bytes());
            }
        }
        self.write(&frame(HEADERS, END_HEADERS, self.id, &block));
        let mut credit = 65535;
        let mut rest = body;
        while rest.len() > credit {
            for part in rest[..credit].chunks(16384) {
                self.write(&frame(DATA, 0, self.id, part));
            }
            rest = &rest[credit..];
            loop {
                let (kind, _, id, bytes) = self.receive();
                if kind == WINDOW && id == self.id {
                    credit = usize::try_from(number(&bytes).unwrap()).unwrap();
                    break;
                }
            }
        }
        while rest.len() > 16384 {
            self.write(&frame(DATA, 0, self.id, &rest[..16384]));
            rest = &rest[16384..];
        }
        self.write(&frame(DATA, END_STREAM, self.id, rest));
    }
}

fn run(
    protocol: HttpProtocol,
    serve: impl FnOnce(&mut Script) + Send + 'static,
    call: impl FnOnce(String, Config),
) {
    let (url, handle) = server(move |mut socket| {
        let headers = (protocol == HttpProtocol::Http2).then(|| {
            peer::preface(&mut socket);
            // Enough upload credit for the whole script.
            socket
                .write_all(&frame(SETTINGS, 0, 0, &[0, 4, 0, 16, 0, 0]))
                .unwrap();
            socket
                .write_all(&frame(WINDOW, 0, 0, &(1u32 << 20).to_be_bytes()))
                .unwrap();
            hpack::Reader::default()
        });
        let mut script = Script {
            socket: BufReader::new(socket),
            headers,
            id: 0,
        };
        serve(&mut script);
        until_closed(script.socket.get_mut());
    });
    call(
        url,
        Config {
            protocol: spoken(protocol),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(3).unwrap()),
            ..setup()
        },
    );
    straumr_test_wait::joined("interop", patience(), handle);
}

#[test]
fn streams_and_curl_echo() {
    for &protocol in PROTOCOLS {
        run(
            protocol,
            |s| {
                for size in [400000, 400000, 5] {
                    let req = s.request("POST", "/echo");
                    assert_eq!(req.body.len(), size);
                    s.reply("200", &[], &req.body);
                }
                let req = s.request("POST", "/redirect");
                assert_eq!(req.body, b"[1,2]");
                s.reply("303", &[("location", "/details")], b"");
                let req = s.request("GET", "/details");
                assert!(req.body.is_empty() && req.header(b"content-type").is_none());
                s.reply("200", &[], b"ok");
                s.request("GET", "/progress");
                s.reply("308", &[("range", "bytes=0-42")], b"");
                let req = s.request("GET", "/range");
                assert_eq!(req.header(b"range").unwrap(), b"bytes=3-");
                s.reply(
                    "206",
                    &[("etag", "\"v1\""), ("content-range", "bytes 3-6/7")],
                    b"defg",
                );
            },
            |url, cfg| {
                let c = BlockingClient::try_new(cfg).unwrap();
                let bytes = vec![42; 400000];
                for (data, body) in [
                    (
                        bytes.as_slice(),
                        Body::reader(Cursor::new(bytes.clone()), None),
                    ),
                    (
                        bytes.as_slice(),
                        Body::reader(Cursor::new(bytes.clone()), Some(400000)),
                    ),
                    (b"hello".as_slice(), Body::bytes("hello")),
                ] {
                    let r = c
                        .send(
                            Request::builder(Method::POST, &format!("{url}echo"))
                                .body(body)
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                    assert_eq!(r.protocol, protocol);
                    assert_eq!(r.bytes().unwrap(), data);
                }
                let r = c
                    .send(
                        Request::builder(Method::POST, &format!("{url}redirect"))
                            .json(&[1, 2])
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                assert_eq!(r.text().unwrap(), "ok");
                let r = c
                    .send(Request::get(&format!("{url}progress")).build().unwrap())
                    .unwrap();
                assert_eq!(r.status, 308);
                assert_eq!(
                    resume::drive::acknowledged(&r, resume::CompleteLength(100))
                        .unwrap()
                        .next_offset(),
                    resume::ByteOffset(43)
                );
                r.bytes().unwrap();
                let r = c
                    .send(
                        resume::download(&format!("{url}range"), resume::ByteOffset(3), "\"v1\"")
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                assert_eq!(r.text().unwrap(), "defg");
            },
        );
    }
}

#[test]
fn payloads() {
    for &protocol in PROTOCOLS {
        run(
            protocol,
            |s| {
                let req = s.request("POST", "/details?q=a+b");
                assert!(req.header(b"content-length").is_some());
                use straumr_test_wire::multipart::{End, Limits, read};
                let boundary = str::from_utf8(req.header(b"content-type").unwrap())
                    .unwrap()
                    .strip_prefix("multipart/form-data; boundary=")
                    .unwrap();
                let form = read(
                    &req.body,
                    boundary,
                    Limits {
                        parts: 2,
                        header: 1024,
                        part: 50000,
                        total: 65536,
                    },
                    |_| Default::default(),
                );
                assert_eq!(form.end, End::Good);
                let [field, upload] = form.parts.as_slice() else {
                    panic!("expected two parts")
                };
                assert_eq!(field.head.name, "field");
                assert_eq!(field.content, b"yo");
                assert_eq!(upload.head.name, "upload");
                assert_eq!(upload.head.filename.as_deref(), Some("a.txt"));
                assert_eq!(upload.head.content_type.as_deref(), Some("text/plain"));
                assert_eq!(upload.content, vec![65; 50000]);
                s.reply("200", &[], b"ok");
                let req = s.request("PUT", "/details");
                assert_eq!(req.header(b"content-range").unwrap(), b"bytes 3-6/7");
                assert_eq!(req.body, b"defg");
                s.reply("200", &[], b"ok");
            },
            |url, cfg| {
                let c = BlockingClient::try_new(cfg).unwrap();
                let url = format!("{url}details");
                let part = Body::reader(Cursor::new(vec![65; 50000]), Some(50000));
                let form = Multipart::new().text("field", "yo").part(
                    "upload",
                    Some("a.txt"),
                    "text/plain",
                    part,
                );
                let req = Request::builder(Method::POST, &url)
                    .multipart(form)
                    .query(&[("q", "a b")])
                    .build()
                    .unwrap();
                assert_eq!(c.send(req).unwrap().text().unwrap(), "ok");
                let req = resume::upload(
                    &url,
                    resume::ByteOffset(3),
                    resume::CompleteLength(7),
                    Body::bytes("defg"),
                )
                .build()
                .unwrap();
                assert_eq!(c.send(req).unwrap().text().unwrap(), "ok");
            },
        );
    }
}

#[cfg(feature = "tokio")]
#[test]
fn tokio_and_byte_streams() {
    use futures_lite::StreamExt;
    for &protocol in PROTOCOLS {
        run(
            protocol,
            |s| {
                for _ in 0..2 {
                    let req = s.request("POST", "/echo");
                    s.reply("200", &[], &req.body);
                }
                s.request("GET", "/large");
                s.reply("200", &[], &vec![47; 1 << 20]);
            },
            |url, cfg| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let c = Client::try_tokio(cfg).unwrap();
                        let post = |body| {
                            Request::builder(Method::POST, &format!("{url}echo"))
                                .body(body)
                                .build()
                                .unwrap()
                        };
                        let body = Body::tokio(Cursor::new(vec![1; 200000]), Some(200000));
                        let r = c.send(post(body)).await.unwrap();
                        assert_eq!(r.bytes().await.unwrap(), vec![1; 200000]);
                        let body = Body::chunks(
                            futures_lite::stream::iter([
                                Ok(Bytes::from_static(b"one")),
                                Ok(Bytes::from_static(b"two")),
                            ]),
                            Some(6),
                        );
                        let r = c.send(post(body)).await.unwrap();
                        let mut stream = Box::pin(r.bytes_stream());
                        let mut out = Vec::new();
                        while let Some(data) = stream.next().await {
                            out.extend_from_slice(&data.unwrap());
                        }
                        assert_eq!(out, b"onetwo");
                        let mut r = c
                            .send(Request::get(&format!("{url}large")).build().unwrap())
                            .await
                            .unwrap();
                        assert_eq!(
                            tokio::io::copy(&mut r, &mut tokio::io::sink())
                                .await
                                .unwrap(),
                            1 << 20
                        );
                    });
            },
        );
    }
}

#[test]
fn pool_race_keepalive() {
    run(
        HttpProtocol::Http2,
        |s| {
            for _ in 0..8 {
                s.request("GET", "/");
                s.reply("200", &[], b"1");
            }
            s.request("GET", "/held");
            let held = s.id;
            s.write(&frame(HEADERS, END_HEADERS, held, b"\x88"));
            s.write(&frame(DATA, 0, held, &[47; 16384]));
            s.request("GET", "/large");
            s.reply("200", &[], &vec![47; 1 << 20]);
            s.request("GET", "/slow");
            loop {
                let (kind, flags, id, data) = peer::read_flags(&mut s.socket);
                match kind {
                    PING => {
                        assert_eq!((flags, id, data.len()), (0, 0, 8));
                        s.write(&frame(PING, ACK, 0, &data));
                        break;
                    }
                    RESET => assert_eq!(id, held),
                    WINDOW => (),
                    _ => panic!("unexpected frame {kind}"),
                }
            }
            s.reply("200", &[], b"ping");
            s.request("GET", "/");
            s.reply("200", &[], b"1");
        },
        |url, mut cfg| {
            cfg.ping_interval =
                Timeout::After(NonZeroDuration::new(Duration::from_millis(30)).unwrap());
            let client = BlockingClient::try_new(cfg).unwrap();
            let get = |path: &str| {
                client
                    .send(Request::get(&format!("{url}{path}")).build().unwrap())
                    .unwrap()
            };
            let barrier = std::sync::Barrier::new(8);
            thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        barrier.wait();
                        assert_eq!(get("").text().unwrap(), "1");
                    });
                }
            });
            let held = get("held");
            assert_eq!(get("large").bytes().unwrap().len(), 1 << 20);
            drop(held);
            assert_eq!(get("slow").text().unwrap(), "ping");
            assert_eq!(get("").text().unwrap(), "1");
        },
    );
}

fn members() -> [(&'static str, Vec<u8>); 3] {
    let plain = vec![90; 100000];
    let mut encoder = mbrotli::Compressor::new(Default::default()).unwrap();
    let br = encoder.compress(&plain).unwrap();
    // Single segment with a four-byte size and one final run-length block.
    let zstd = vec![
        0x28, 0xb5, 0x2f, 0xfd, 0xa0, 0xa0, 0x86, 1, 0, 3, 0x35, 0x0c, 90,
    ];
    let mut deflate = zlib_rs::Deflate::new(6, false, 15);
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    gz.resize(1024, 0);
    deflate
        .compress(&plain, &mut gz[10..], zlib_rs::DeflateFlush::Finish)
        .unwrap();
    gz.truncate(10 + usize::try_from(deflate.total_out()).unwrap());
    gz.extend(crc32fast::hash(&plain).to_le_bytes());
    gz.extend(100000u32.to_le_bytes());
    [("br", br), ("zstd", zstd), ("gzip", gz)]
}

#[test]
fn compression() {
    enum Expect {
        Plain(usize),
        Malformed,
        Limited,
    }
    use Expect::{Limited, Malformed, Plain};
    for (coding, member) in members() {
        let mut junk = member.clone();
        junk.extend(b"junk");
        let mut variants = vec![
            (member.clone(), Plain(100000)),
            (member[..member.len() - 1].to_vec(), Malformed),
            (junk, Malformed),
            (member.clone(), Limited),
        ];
        if coding == "gzip" {
            variants.push((member.repeat(2), Plain(200000)));
        }
        for (body, expected) in variants {
            for &protocol in PROTOCOLS {
                let bytes = body.clone();
                run(
                    protocol,
                    move |s| {
                        s.request("GET", "/");
                        s.reply("200", &[("content-encoding", coding)], &bytes);
                    },
                    |url, cfg| {
                        let mut req = Request::get(&url);
                        if matches!(expected, Limited) {
                            req = req.decoded_limit(DecodedBytes(1024));
                        }
                        let r = BlockingClient::try_new(cfg)
                            .unwrap()
                            .send(req.build().unwrap())
                            .unwrap();
                        assert!(!r.headers.contains_key("content-length"));
                        match expected {
                            Malformed => assert!(r.bytes().is_err(), "accepted malformed {coding}"),
                            Limited => assert_eq!(
                                r.bytes().unwrap_err().kind(),
                                ErrorKind::Limit(LimitKind::DecodedBody)
                            ),
                            Plain(n) => assert_eq!(r.bytes().unwrap(), vec![90; n]),
                        }
                    },
                );
            }
        }
    }
}
