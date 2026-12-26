//! `straumr-fuzz TARGET SECONDS [SEED]`, or `replay TARGET FILE`.
//!
//! What takes bytes from the network, beyond straumr-ws (which has its own
//! package): the parsers, and the encoder of replies. The list of parsers to
//! cover follows rama's `fuzz/fuzz_targets` (MIT OR Apache-2.0), mapped onto
//! straumr's; DER and X.509 have no rama target and are designed here. Every target must
//! not panic on any input, and some check a property besides. The HTTP/1.1
//! ones are in [`http1`], and the encoder's in [`gzip`].

mod gzip;
mod http1;
mod pq;

use std::time::Instant;

use straumr_crypto::{
    der::{self, Oid, OidBuf, Reader},
    keys::{AnyPrivateKey, AnyPublicKey, Pkcs8ReadOptions},
};
use straumr_fuzz_engine::Target;
use straumr_http_core::h2::{
    conn::{self, ClientConn, Event, RequestMarks, RequestParts, Scheme, ServerConn},
    hpack::{Decoder, HeaderList},
};
use straumr_proxy::{Bypass, Dialect, Handshake, Proxy, Step, parse_pac_result};
use straumr_tls::{
    tls::peek_client_hello,
    x509::{
        Certificate, CertificateRevocationList, CertificationRequest, Name, OcspResponse,
        SignatureAlgorithmIdentifier,
    },
};

fn text(data: &[u8]) -> &str {
    let end = std::str::from_utf8(data).map_or_else(|e| e.valid_up_to(), str::len);
    std::str::from_utf8(&data[..end]).unwrap_or_default()
}

/// Numbers and contents are two views of one identifier.
fn identifier(body: &[u8]) {
    let Ok(oid) = Oid::from_body(body) else {
        return;
    };
    drop(oid.to_string());
    if let Some(arcs) = oid.arcs() {
        assert_eq!(OidBuf::from_arcs(&arcs).expect("they were read"), oid);
    }
}

/// Walks every element, into constructed ones, as deep as DER nests.
fn der_walk(data: &[u8]) {
    fn walk(mut r: Reader<'_>, depth: u32) {
        while !r.is_empty() {
            let Ok((tag, body)) = r.read_any() else {
                return;
            };
            let mut inner = Reader::new(body);
            match tag {
                der::tag::INTEGER => drop(inner.read_integer_bytes()),
                der::tag::BOOLEAN => drop(inner.read_boolean()),
                der::tag::OID => identifier(body),
                _ if tag & 0x20 != 0 && depth < 64 => walk(inner, depth + 1),
                _ => {}
            }
        }
    }
    walk(Reader::new(data), 0);
    let mut r = Reader::new(data);
    let _outcome = r.read_sequence().map(Reader::finish);
}

fn x509(data: &[u8]) {
    let Ok(c) = Certificate::parse_der(data) else {
        return;
    };
    // It checks less, by the same rules.
    assert_eq!(c.check_well_formed(), Ok(()));
    drop((c.validity(), c.spki_der()));
    // What reads as a certificate has names that can be listed and read again.
    for name in [c.issuer(), c.subject()] {
        let name = name.expect("checked when parsed");
        for attribute in name.attributes() {
            drop((attribute.value(), attribute.oid().to_string()));
        }
        assert_eq!(Name::from_der(name.to_der()), Ok(name));
    }
    drop((
        c.subject_alt_names(),
        c.subject_alt_ips(),
        c.subject_alt_emails(),
    ));
    drop((c.subject_alt_uris(), c.subject_alt_directory_names()));
    drop((c.ca_status(), c.name_constraints(), c.key_usage()));
    drop((
        c.certificate_policies(),
        c.policy_mappings(),
        c.policy_constraints(),
    ));
    drop((
        c.inhibit_any_policy(),
        c.extended_key_usages(),
        c.extensions(),
    ));
    drop((c.sct_list_extension(), c.signature_algorithm()));
    drop(c.subject_public_key_with_rsa_policy(&straumr_crypto::rsa::RsaPolicy::LEGACY));
    // What parsed re-parses from its own encoding.
    assert!(Certificate::parse_der(c.to_der()).is_ok());
}

fn crl(data: &[u8]) {
    if let Ok(l) = CertificateRevocationList::from_der(data.to_vec()) {
        drop((l.issuer(), l.this_update(), l.next_update(), l.crl_number()));
        let one = straumr_tls::x509::SerialNumber::from_magnitude(&[1]);
        let _answers = (l.contains_serial(&one), l.signature_algorithm());
        // A CRL that was made has readable entries, and the lookup index
        // answers for exactly them.
        let entries = l.entries();
        for entry in &entries {
            assert!(l.contains_serial(&entry.serial));
        }
        if entries.is_empty() {
            assert!(!l.contains_serial(&one));
        }
    }
}

fn ocsp(data: &[u8]) {
    if let Ok(o) = OcspResponse::from_der(data.to_vec()) {
        drop((
            o.response_status(),
            o.responses(),
            o.nonce(),
            o.produced_at(),
        ));
        drop((o.delegated_responder_cert(), o.signature_algorithm()));
    }
}

/// Keys and the other DER objects a peer or a file hands over.
fn keys(data: &[u8]) {
    drop(AnyPublicKey::from_spki_der_with_rsa_policy(
        data,
        &straumr_crypto::rsa::RsaPolicy::LEGACY,
    ));
    drop(AnyPublicKey::from_spki_der(data));
    drop(AnyPrivateKey::from_pkcs8_der(
        data,
        Pkcs8ReadOptions::default(),
    ));
    let _algorithm = SignatureAlgorithmIdentifier::from_der(data);
    drop(CertificationRequest::from_der(data.to_vec()));
}

/// Base64 that decodes encodes back to something that decodes the same.
fn pem(data: &[u8]) {
    let s = text(data);
    drop(der::pem_decode(s, "CERTIFICATE"));
    if let Ok(bytes) = der::base64_decode(s) {
        assert_eq!(
            der::base64_decode(&der::base64_encode(&bytes)).ok(),
            Some(bytes)
        );
    }
}

/// A ClientHello that is complete stays complete with more bytes behind it,
/// and no prefix of it is an error: a split never changes the verdict.
fn client_hello(data: &[u8]) {
    let Ok(Some(_)) = peek_client_hello(data) else {
        return;
    };
    let mut more = data.to_vec();
    more.extend_from_slice(&[0x17, 3, 3, 0, 0]);
    assert!(matches!(peek_client_hello(&more), Ok(Some(_))));
    for cut in 0..data.len() {
        assert!(peek_client_hello(&data[..cut]).is_ok(), "prefix {cut}");
    }
}

/// One table across blocks, so a block can poison the next one's state. A
/// decoded list stays within its budget in RFC 9113 terms. (An empty name is
/// HPACK-legal; the connection's field checks refuse it.)
fn hpack(data: &[u8]) {
    const BUDGET: usize = 16 * 1024;
    let mut decoder = Decoder::new(4096);
    let mut list = HeaderList::new(BUDGET);
    let split = usize::from(data.first().copied().unwrap_or(0)).min(data.len());
    for block in [&data[..split], &data[split..]] {
        list.clear();
        if decoder.decode(block, &mut list).is_err() {
            return;
        }
        let size: usize = list.iter().map(|f| f.name.len() + f.value.len() + 32).sum();
        assert!(size <= BUDGET, "{size}");
    }
}

use straumr_http_core::h2::{ErrorCode, frame::StreamId};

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

fn drive(c: &mut ClientConn, data: &[u8]) {
    for (action, mut piece) in pieces(data) {
        while !piece.is_empty() {
            let n = c.feed(piece);
            piece = &piece[n..];
            loop {
                match c.poll() {
                    Ok(Some(Event::Data { stream, data, .. })) => {
                        let n = data.len();
                        c.release(stream, n);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            let id = if action & 32 == 0 { 1 } else { 3 };
            application(c, action, StreamId::new(id).unwrap());
            if n == 0 {
                return;
            }
        }
    }
}

fn h2_client(data: &[u8]) {
    let mut c = ClientConn::new(conn::Config::new().adaptive_window(true));
    c.set_time(Instant::now());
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
    drive(&mut c, data);
}

fn h2_server(data: &[u8]) {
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
fn proxy_reply(data: &[u8]) {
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
            Step::Open | Step::Failed => return,
        }
    }
}

/// A proxy URL that parses prints as one that parses to the same proxy.
fn proxy_url(data: &[u8]) {
    let s = text(data);
    if let Ok(p) = Proxy::parse(s) {
        let shown = p.to_string();
        let again = Proxy::parse(&shown).expect("a printed proxy parses");
        assert_eq!(again.to_string(), shown);
    }
    drop(parse_pac_result(s));
}

/// Bypass lists from the environment and the OS settings, matched against a
/// target named by the same bytes.
fn bypass(data: &[u8]) {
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
        let _ = Bypass::parse(list, dialect).matches(&target);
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

const TARGETS: &[Target] = &[
    (
        "der",
        der_walk,
        DER_WORDS,
        b"\x30\x06\x02\x01\x05\x01\x01\xff",
    ),
    ("x509", x509, DER_WORDS, b"\x30\x03\x30\x01\x00"),
    ("crl", crl, DER_WORDS, b"\x30\x03\x30\x01\x00"),
    ("ocsp", ocsp, DER_WORDS, b"\x30\x03\x0a\x01\x00"),
    ("keys", keys, DER_WORDS, b"\x30\x05\x30\x03\x06\x01\x00"),
    (
        "pem",
        pem,
        B64_WORDS,
        b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n",
    ),
    (
        "client_hello",
        client_hello,
        TLS_WORDS,
        b"\x16\x03\x01\x00\x04\x01\x00\x00\x00",
    ),
    (
        "hpack",
        hpack,
        H2_WORDS,
        b"\x02\x82\x86\x84\x41\x0bexample.com",
    ),
    (
        "h2_client",
        h2_client,
        H2_WORDS,
        b"\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    ),
    (
        "h2_server",
        h2_server,
        H2_WORDS,
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    ),
    (
        "proxy_reply",
        proxy_reply,
        PROXY_WORDS,
        b"\x00HTTP/1.1 200 OK\r\n\r\n",
    ),
    (
        "proxy_url",
        proxy_url,
        URL_WORDS,
        b"socks5h://u:p@[::1]:1080",
    ),
    (
        "bypass",
        bypass,
        URL_WORDS,
        b".example.com, 10.0.0.0/8, *.corp\na.corp",
    ),
];

fn targets() -> Vec<Target> {
    [TARGETS, http1::TARGETS, pq::TARGETS, gzip::TARGETS].concat()
}

fn main() -> std::io::Result<()> {
    straumr_fuzz_engine::main(&targets(), std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}

#[test]
fn seeds_and_regressions() -> std::io::Result<()> {
    straumr_fuzz_engine::smoke(&targets(), std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}
