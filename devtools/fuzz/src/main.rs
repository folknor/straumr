//! `straumr-fuzz TARGET SECONDS [SEED]`, or `replay TARGET FILE`.
//!
//! What takes bytes from the network, beyond straumr-ws (which has its own
//! package): the parsers, and the encoder of replies. The list of parsers to
//! cover follows rama's `fuzz/fuzz_targets` (MIT OR Apache-2.0), mapped onto
//! straumr's; DER and X.509 have no rama target and are designed here. Every target must
//! not panic on any input, and most check a property besides. The HTTP/1.1
//! ones are in [`http1`], those for heads that no connection reads in [`heads`], the encoder's in [`gzip`], that for the bodies of the HTTP client in [`bodies`], those for certificates and what is signed
//! like one in [`x509`], for paths of certificates in [`path`] and for keys in [`keys`]. `readers.rs` has the list of the public
//! readers of DER and of SCTs, with what shows that a target gets something into each. The four
//! handshakes of TLS are in [`tls_handshake`], and the stream over them in [`tls_stream`]. A whole
//! connection of the server is in [`server`], and the multipart forms that it reads in [`forms`].

mod accept_encoding;
mod basic;
mod bodies;
mod challenge;
mod date;
mod fields;
mod fixtures;
mod forms;
mod gzip;
mod heads;
mod http1;
mod keys;
mod path;
mod pq;
#[cfg(test)]
mod readers;
mod server;
mod tls_handshake;
mod tls_peers;
mod tls_stream;
mod tls_wire;
mod tree;
mod x509;

use std::time::{Duration, Instant};

use straumr_crypto::der::{self, Oid, OidBuf, Reader};
use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::h2::{
    conn::{self, ClientConn, Event, RequestMarks, RequestParts, Scheme, ServerConn},
    hpack::{Decoder, HeaderList},
};
use straumr_proxy::{Bypass, Dialect, Handshake, Proxy, Route, Step, parse_pac_result};
use straumr_tls::tls::peek_client_hello;

fn text(data: &[u8]) -> &str {
    let end = std::str::from_utf8(data).map_or_else(|e| e.valid_up_to(), str::len);
    std::str::from_utf8(&data[..end]).unwrap_or_default()
}

/// Numbers and contents are two views of one identifier.
fn identifier(body: &[u8], marks: &mut Marks) {
    let Ok(oid) = Oid::from_body(body) else {
        return;
    };
    drop(oid.to_string());
    if let Some(arcs) = oid.arcs() {
        assert_eq!(OidBuf::from_arcs(&arcs).expect("they were read"), oid);
        marks.reached("identifier");
    }
}

/// Walks every element, into constructed ones, as deep as DER nests.
fn der_walk(data: &[u8], marks: &mut Marks) {
    let mut pending = vec![Reader::new(data)];
    while let Some(mut r) = pending.pop() {
        while !r.is_empty() {
            // The typed readers take the tag and length too. Compare how much
            // they consume with the generic reader, even with siblings after.
            let mut typed = r.clone();
            let Ok((tag, body)) = r.read_any() else {
                break;
            };
            match tag {
                der::tag::INTEGER => {
                    assert_eq!(typed.read_integer_bytes(), Ok(body));
                    assert_eq!(typed.remaining().len(), r.remaining().len());
                    marks.reached("integer");
                }
                der::tag::BOOLEAN => {
                    let expected = match body {
                        [0] => Ok(false),
                        [0xff] => Ok(true),
                        _ => Err(der::Error::Malformed),
                    };
                    assert_eq!(typed.read_boolean(), expected);
                    if let Ok(value) = expected {
                        assert_eq!(typed.remaining().len(), r.remaining().len());
                        marks.reached(if value { "true" } else { "false" });
                    }
                }
                der::tag::OID => identifier(body, marks),
                _ if tag & 0x20 != 0 => pending.push(Reader::new(body)),
                _ => {}
            }
        }
    }
    if let Ok(contents) = Reader::only_sequence(data) {
        assert_eq!(der::encode_sequence(contents.remaining()), data);
        marks.reached("whole");
    }
}

/// Base64 that decodes encodes back to something that decodes the same.
fn pem(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    if let Ok(body) = der::pem_decode(s, "CERTIFICATE") {
        let again = der::pem_encode("CERTIFICATE", &body);
        assert_eq!(der::pem_decode(&again, "CERTIFICATE").as_ref(), Ok(&body));
        let mut blocks = der::pem_blocks(s).filter(|block| block.label() == Some("CERTIFICATE"));
        assert_eq!(blocks.next().map(|block| block.decode()), Some(Ok(body)));
        assert!(blocks.next().is_none());
        marks.reached("document");
    }
    if let Ok(bytes) = der::base64_decode(s)
        && !bytes.is_empty()
    {
        assert_eq!(
            der::base64_decode(&der::base64_encode(&bytes)).ok(),
            Some(bytes)
        );
        marks.reached("base64");
    }
}

/// A ClientHello that is complete stays complete with more bytes behind it,
/// and no prefix of it is an error: a split never changes the verdict.
fn client_hello(data: &[u8], marks: &mut Marks) {
    let Ok(Some(_)) = peek_client_hello(data) else {
        return;
    };
    let mut more = data.to_vec();
    more.extend_from_slice(&[0x17, 3, 3, 0, 0]);
    assert!(matches!(peek_client_hello(&more), Ok(Some(_))));
    for cut in 0..data.len() {
        assert!(peek_client_hello(&data[..cut]).is_ok(), "prefix {cut}");
    }
    marks.reached("hello");
}

/// One table across blocks, so a block can poison the next one's state. A
/// decoded list stays within its budget in RFC 9113 terms. (An empty name is
/// HPACK-legal; the connection's field checks refuse it.) The first byte says where to
/// cut and is in neither block.
fn hpack(data: &[u8], marks: &mut Marks) {
    const BUDGET: usize = 16 * 1024;
    let mut decoder = Decoder::new(4096);
    let mut list = HeaderList::new(BUDGET);
    let Some((&split, data)) = data.split_first() else {
        return;
    };
    let (first, second) = data.split_at(usize::from(split).min(data.len()));
    for block in [first, second] {
        list.clear();
        if decoder.decode(block, &mut list).is_err() {
            return;
        }
        let size: usize = list.iter().map(|f| f.name.len() + f.value.len() + 32).sum();
        assert!(size <= BUDGET, "{size}");
        if !list.is_empty() {
            marks.reached("fields");
        }
    }
}

use straumr_http_core::h2::{
    ErrorCode,
    frame::{self, StreamId},
};

// Keep control bytes off the wire so a mutation can change the application's
// timing without corrupting a frame. Zero drains everything.
fn application<R: conn::Role>(c: &mut conn::Connection<R>, action: u8, stream: StreamId) {
    if action & 0x40 != 0 {
        c.reset(stream, ErrorCode::CANCEL);
    }
    if action & 0x80 != 0 {
        c.shutdown();
    }
    let available = c.output().len();
    let take = match action & 63 {
        0 => available,
        n => available.min(usize::from(n - 1)),
    };
    c.consume_output(take);
}

fn pieces(mut rest: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let [size, action, tail @ ..] = rest else {
            return None;
        };
        let (piece, next) = tail.split_at(tail.len().min(1 + usize::from(*size) * 7));
        rest = next;
        Some((*action, piece))
    })
}

fn drive(c: &mut ClientConn, data: &[u8], marks: &mut Marks) {
    // It has to move, or no sample of the round trip can grow a window.
    let mut now = Instant::now();
    let mut settled = false;
    for (action, mut piece) in pieces(data) {
        now += Duration::from_millis(1 + u64::from(action));
        while !piece.is_empty() {
            let n = c.feed(piece);
            piece = &piece[n..];
            loop {
                match c.poll_at(now) {
                    Ok(Some(Event::Response { .. })) => marks.reached("response"),
                    Ok(Some(Event::Data { stream, data, .. })) => {
                        let n = data.len();
                        c.release(stream, n);
                        if n > 0 {
                            marks.reached("data");
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            // Only a window that grows makes a client send SETTINGS again.
            if settled && !c.settings_acked() {
                marks.reached("grown");
            }
            settled = c.settings_acked();
            let id = if action & 32 == 0 { 1 } else { 3 };
            application(c, action, StreamId::new(id).unwrap());
            if n == 0 {
                return;
            }
        }
    }
}

fn h2_client(data: &[u8], marks: &mut Marks) {
    let small = conn::Config::new()
        .try_stream_window(frame::INITIAL_WINDOW_SIZE)
        .unwrap();
    let mut c = ClientConn::new(small);
    let get = RequestParts {
        method: straumr_http_core::Method::GET,
        scheme: Scheme::Https,
        authority: straumr_http_core::Authority::parse("example.com").unwrap(),
        path: straumr_http_core::OriginForm::parse("/"),
        fields: &[],
        marks: RequestMarks::default(),
    };
    let _outcome = c.send_request(&get, true);
    let _outcome = c.send_request(&get, false);
    drive(&mut c, data, marks);
}

fn h2_server(data: &[u8], marks: &mut Marks) {
    let mut s = ServerConn::new(conn::Config::new().connect_protocol(true));
    let preface = straumr_http_core::H2_PREFACE;
    assert_eq!(s.feed(preface), preface.len());
    let mut stream_to_reset = StreamId::new(1).unwrap();
    for (action, mut piece) in pieces(data) {
        while !piece.is_empty() {
            let n = s.feed(piece);
            piece = &piece[n..];
            loop {
                match s.poll() {
                    Ok(Some(Event::Request {
                        stream,
                        request: Err(oversized),
                        ..
                    })) => {
                        stream_to_reset = stream;
                        let status = oversized.error().status().as_status();
                        assert!(matches!(status.as_u16(), 414 | 431));
                        let refused =
                            s.send_headers(stream, straumr_http_core::status::OK, &[], false);
                        assert_eq!(refused, Err(conn::SendError::Status));
                        assert!(s.send_headers(stream, status, &[], false).is_ok());
                        let _outcome = s.send_data(stream, b"no", true);
                        marks.reached("oversized");
                    }
                    Ok(Some(Event::Request {
                        stream,
                        request: Ok(conn::ReceivedRequest { head, fields, .. }),
                        ..
                    })) => {
                        stream_to_reset = stream;
                        // The section lent is the one the head was made from:
                        // pseudo-fields first, then the head's fields, besides
                        // those the rendering makes itself.
                        let rendered = |name: &[u8]| {
                            matches!(name, b"host" | b"cookie" | b"transfer-encoding")
                        };
                        let lent = fields
                            .iter()
                            .skip_while(|f| f.name.starts_with(b":"))
                            .map(|f| (f.name, f.value))
                            .filter(|f| !rendered(f.0));
                        let view = head.view();
                        let read = view
                            .headers()
                            .map(|(name, value)| (name.as_bytes(), value))
                            .filter(|f| !rendered(f.0));
                        assert!(lent.eq(read));
                        marks.reached("request");
                        let plan =
                            s.send_headers(stream, straumr_http_core::status::OK, &[], false);
                        let sent = s.send_data(stream, b"hello", true);
                        if plan == Ok(conn::ResponsePlan::Ended) {
                            assert!(matches!(
                                sent,
                                Err(conn::SendError::Ended | conn::SendError::UnknownStream)
                            ));
                        }
                    }
                    Ok(Some(Event::Data { stream, data, .. })) => {
                        let n = data.len();
                        stream_to_reset = stream;
                        s.release(stream, n);
                        if n > 0 {
                            marks.reached("data");
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            application(&mut s, action, stream_to_reset);
            if n == 0 {
                return;
            }
        }
    }
}

/// A proxy's replies, for each scheme, read as the driver would: never more
/// than the handshake asks for.
fn proxy_reply(data: &[u8], marks: &mut Marks) {
    let Some((&which, mut reply)) = data.split_first() else {
        return;
    };
    let (proxy, target) = match which % 5 {
        0 => ("http://p.example:3128", "https://t.example/"),
        1 => ("http://u:pw@p.example:3128", "https://t.example/"),
        2 => ("socks4://p.example:1080", "https://192.0.2.1/"),
        3 => ("socks5h://p.example:1080", "https://t.example/"),
        _ => ("socks5h://u:pw@p.example:1080", "https://t.example/"),
    };
    let (Ok(proxy), Ok(target)) = (Proxy::parse(proxy), straumr_proxy::Target::parse(target))
    else {
        return;
    };
    let Ok(mut h) = Handshake::new(&proxy, &target) else {
        return;
    };
    for _ in 0..10_000 {
        match h.step() {
            Step::Send(bytes) => {
                let n = bytes.len();
                h.sent(n);
            }
            Step::Flush => h.flushed(),
            Step::Login => {
                if h.log_in().is_err() {
                    return;
                }
            }
            Step::Receive(max) => {
                assert!(max > 0);
                if reply.is_empty() {
                    let _ = h.eof();
                    return;
                }
                let n = max.min(reply.len());
                if h.received(&reply[..n]).is_err() {
                    return;
                }
                reply = &reply[n..];
            }
            Step::Reconnect => h.reconnected(),
            Step::Open => {
                marks.reached("open");
                return;
            }
            Step::Failed => return,
        }
    }
}

/// A proxy URL that parses prints as one that parses to the same proxy.
fn proxy_url(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    if let Ok(p) = Proxy::parse(s) {
        let shown = p.to_string();
        let again = Proxy::parse(&shown).expect("a printed proxy parses");
        assert_eq!(again.to_string(), shown);
        marks.reached("proxy");
    }
    // Nothing at all is an answer too.
    let proxy = |route: &Route| !matches!(route, Route::Direct);
    if parse_pac_result(s).is_ok_and(|routes| routes.iter().any(proxy)) {
        marks.reached("pac");
    }
}

/// Bypass lists from the environment and the OS settings, matched against a
/// target named by the same bytes.
fn bypass(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    let (list, host) = s.split_once('\n').unwrap_or((s, "a.example"));
    let Ok(target) = straumr_proxy::Target::new("https", host, 443) else {
        return;
    };
    for dialect in [
        Dialect::NoProxy,
        Dialect::WinInet,
        Dialect::MacOs,
        Dialect::GSettings,
    ] {
        if Bypass::parse(list, dialect).matches(&target) {
            marks.reached("bypassed");
        }
    }
}

const DER_WORDS: &[&[u8]] = &[
    b"\x30\x80",
    b"\x30\x81\xff",
    b"\x30\x82\x01\x00",
    b"\x02\x01\x00",
    b"\x06\x03\x55\x1d\x11",
    b"\x04\x00",
    b"\x03\x01\x00",
    b"\x05\x00",
    b"\xa0\x03",
    b"\x17\x0d",
    b"\x18\x0f",
    b"\x0c\x00",
    b"\x13\x00",
    b"\x01\x01\xff",
];
const B64_WORDS: &[&[u8]] = &[
    b"-----BEGIN CERTIFICATE-----\n",
    b"-----END CERTIFICATE-----\n",
    b"=",
    b"==",
    b"\r\n",
];
const TLS_WORDS: &[&[u8]] = &[
    b"\x16\x03\x01",
    b"\x16\x03\x03",
    b"\x01\x00\x00",
    b"\x00\x00",
    b"\x00\x10",
    b"\x00\x2b",
    b"\x00\x0d",
    b"\x00\x0a",
    b"\x03\x04",
    b"\x13\x01",
    b"\x02h2",
];
const H2_WORDS: &[&[u8]] = &[
    b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
    b"\x00\x00\x08\x06\x00\x00\x00\x00\x00",
    // The answer to the PING that measures the round trip.
    b"\x00\x00\x08\x06\x01\x00\x00\x00\x00straum\x00\x02",
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x00",
    b"\x01\x04\x00\x00\x00\x01",
    b"\x00\x00\x09\x01\x05\x00\x00\x00\x01",
    b"\x00\x00\x00\x09\x04\x00\x00\x00\x01",
    b"\x00\x00\x08\x07\x00\x00\x00\x00\x00",
    b"\x88",
    b"\x82",
    b"\x00\x00\x03\x01\x05\x00\x00\x00\x01\x82\x87\x84",
    b"\x00\x00\x0a\x01\x05\x00\x00\x00\x03\x82\x87\x84\x10\x03x-a\x011",
    b"\x3f\xe1\x1f",
    b"\x40\x0a",
    b"\x7f\xff\xff\xff\x0f",
];
const PROXY_WORDS: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\n\r\n",
    b"HTTP/1.1 407 x\r\n",
    b"Proxy-Authenticate: Basic\r\n",
    b"Content-Length: 5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"\r\n",
    b"\x05\x00",
    b"\x05\x02",
    b"\x01\x00",
    b"\x00\x5a",
    b"\x05\x00\x00\x01",
    b"\x05\x00\x00\x03",
];
const URL_WORDS: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"socks5h://",
    b"socks4a://",
    b"@",
    b":",
    b"[::1]",
    b"%40",
    b"PROXY ",
    b"DIRECT",
    b";",
    b"*",
    b".",
    b"<local>",
    b"<-loopback>",
    b"/8",
    b"\n",
];

/// A frame of HTTP/2.
fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let [_, len @ ..] = u32::try_from(payload.len())
        .expect("a short frame")
        .to_be_bytes();
    [&len[..], &[kind, flags, 0, 0, 0, stream], payload].concat()
}

/// All of the frames at once, or as much of them as a script can say, with the output drained
/// after each part.
fn h2_script(frames: &[Vec<u8>]) -> Vec<u8> {
    let settings = frame(4, 0, 0, &[]);
    let wire = [settings, frames.concat()].concat();
    wire.chunks(1 + 255 * 7)
        .flat_map(|part| [&[255, 0][..], part].concat())
        .collect()
}

fn h2_responses() -> Vec<Seed> {
    let empty = frame(1, 5, 1, &[0x88]);
    let whole = [frame(1, 4, 3, &[0x88]), frame(0, 1, 3, b"hello")];
    let block = frame(0, 0, 3, &[0; 16_384]);
    let large = [
        frame(4, 1, 0, &[]),
        frame(1, 4, 3, &[0x88]),
        block.repeat(3),
        frame(6, 1, 0, b"straum\x00\x02"),
    ];
    vec![
        Seed::new("without a body", h2_script(&[empty]), &["response"]),
        Seed::new("with a body", h2_script(&whole), &["response", "data"]),
        Seed::new(
            "a window that grows",
            h2_script(&large),
            &["response", "data", "grown"],
        ),
    ]
}

fn h2_requests() -> Vec<Seed> {
    let get = b"\x82\x87\x84\x41\x0bexample.com";
    let post = b"\x83\x87\x84\x41\x0bexample.com";
    // A field of 3000 bytes that goes into the table, and then six more of it.
    let mut large = get.to_vec();
    large.extend(b"\x40\x01x\x7f\xb9\x16");
    large.extend([b'v'; 3000]);
    large.extend([0xbe; 6]);
    vec![
        Seed::new("get", h2_script(&[frame(1, 5, 1, get)]), &["request"]),
        Seed::new(
            "post",
            h2_script(&[frame(1, 4, 1, post), frame(0, 1, 1, b"hello")]),
            &["request", "data"],
        ),
        Seed::new(
            "large fields",
            h2_script(&[frame(1, 5, 1, &large)]),
            &["oversized"],
        ),
    ]
}

/// One reply that opens the tunnel for each of the ways to ask.
fn proxy_replies() -> Vec<Seed> {
    let replies: [(_, &[u8]); 5] = [
        ("HTTP", b"\x00HTTP/1.1 200 OK\r\n\r\n"),
        ("HTTP with a password", b"\x01HTTP/1.1 200 OK\r\n\r\n"),
        ("SOCKS4", b"\x02\x00\x5a\0\0\0\0\0\0"),
        ("SOCKS5", b"\x03\x05\x00\x05\x00\x00\x01\0\0\0\0\0\0"),
        (
            "SOCKS5 with a password",
            b"\x04\x05\x02\x01\x00\x05\x00\x00\x03\x01a\0\0",
        ),
    ];
    replies
        .into_iter()
        .map(|(name, reply)| Seed::new(name, reply, &["open"]))
        .collect()
}

const TARGETS: &[Target] = &[
    Target {
        name: "der",
        run: der_walk,
        words: DER_WORDS,
        seeds: || {
            let der = b"\x30\x0b\x02\x01\x05\x01\x01\xff\x06\x03\x55\x1d\x11";
            let mut deep = der::encode_boolean(false);
            for _ in 0..65 {
                deep = der::encode_sequence(&deep);
            }
            vec![
                Seed::new("sequence", der, &["whole", "integer", "true", "identifier"]),
                Seed::new("nested", deep, &["whole", "false"]),
                Seed::new("noncanonical boolean", [1, 1, 1], &[]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "pem",
        run: pem,
        words: B64_WORDS,
        seeds: || {
            let document = b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
            vec![
                Seed::new("document", document, &["document"]),
                Seed::new("base64", b"MAA=", &["base64"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "client_hello",
        run: client_hello,
        words: TLS_WORDS,
        seeds: || vec![Seed::new("RFC 8448", fixtures::client_hello(), &["hello"])],
        mutate: None,
    },
    Target {
        name: "hpack",
        run: hpack,
        words: H2_WORDS,
        seeds: || {
            let blocks = b"\x02\x82\x86\x84\x41\x0bexample.com";
            vec![Seed::new("request", blocks, &["fields"])]
        },
        mutate: None,
    },
    Target {
        name: "h2_client",
        run: h2_client,
        words: H2_WORDS,
        seeds: h2_responses,
        mutate: None,
    },
    Target {
        name: "h2_server",
        run: h2_server,
        words: H2_WORDS,
        seeds: h2_requests,
        mutate: None,
    },
    Target {
        name: "proxy_reply",
        run: proxy_reply,
        words: PROXY_WORDS,
        seeds: proxy_replies,
        mutate: None,
    },
    Target {
        name: "proxy_url",
        run: proxy_url,
        words: URL_WORDS,
        seeds: || {
            vec![
                Seed::new("URL", b"socks5h://u:p@[::1]:1080", &["proxy"]),
                Seed::new("PAC", b"PROXY p.example:8080; DIRECT", &["pac"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "bypass",
        run: bypass,
        words: URL_WORDS,
        seeds: || {
            let list = b".example.com, 10.0.0.0/8, *.corp\na.corp";
            vec![Seed::new("list", list, &["bypassed"])]
        },
        mutate: None,
    },
];

fn targets() -> Vec<Target> {
    [
        TARGETS,
        x509::TARGETS,
        path::TARGETS,
        keys::TARGETS,
        http1::TARGETS,
        heads::TARGETS,
        pq::TARGETS,
        tls_stream::TARGETS,
        tls_handshake::TARGETS,
        gzip::TARGETS,
        server::TARGETS,
        bodies::TARGETS,
        forms::TARGETS,
        date::TARGETS,
        challenge::TARGETS,
        basic::TARGETS,
        accept_encoding::TARGETS,
    ]
    .concat()
}

fn main() -> std::io::Result<()> {
    straumr_fuzz_engine::main(&targets(), std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}

#[test]
fn seeds_and_regressions() -> std::io::Result<()> {
    straumr_fuzz_engine::smoke(&targets(), std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}
