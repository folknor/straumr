//! How the peer sees the end of a connection that nobody uses any more.
#![cfg(all(feature = "high-level-client", feature = "blocking"))]
use std::{
    io::{Read, Write},
    net::TcpListener,
    num::NonZeroUsize,
    sync::Arc,
    thread,
    time::Duration,
};
use straumr_http::*;
use straumr_test_support::{HandClock, Peer, eventually};
use straumr_tls::{
    tls::{
        Connection, Identity, ProtocolVersion, RootCertStore, ServerConfig, ServerPolicy,
        SigningKey,
    },
    x509::{Certificate, Time, Validity},
};

const LIMIT: Duration = Duration::from_secs(10);
/// No other limit is as long.
const IDLE: Duration = Duration::from_secs(77);

/// Reads the head of a request or, over HTTP/2, all frames up to its HEADERS, and
/// answers without content.
fn answer(stream: &mut (impl Read + Write), http2: bool) {
    let mut read = |n: usize| {
        let mut bytes = vec![0; n];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    };
    if !http2 {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.extend(read(1));
        }
        return stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
    }
    read(24);
    loop {
        let head = read(9);
        read(usize::from(head[1]) << 8 | usize::from(head[2]));
        if head[3] == 1 {
            break;
        }
    }
    // SETTINGS, and `:status: 204` with the end of the stream.
    let answer = [0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89];
    stream.write_all(&answer).unwrap();
}

/// A connection that times out in the pool is meant to end, and the peer can tell.
#[test]
fn an_expired_connection_says_goodbye_over_tls() {
    for (version, http2) in [
        (ProtocolVersion::TLSv1_2, false),
        (ProtocolVersion::TLSv1_3, false),
        (ProtocolVersion::TLSv1_3, true),
    ] {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let (cert, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
        let chain = vec![cert.to_der().to_vec()];
        let mut roots = RootCertStore::new();
        roots.add_der(chain[0].clone()).unwrap();
        let identity = Identity::new(chain, SigningKey::Ecdsa(key)).unwrap();
        let server = ServerConfig::builder(ServerPolicy::public().versions(&[version]), identity)
            .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .build()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = Peer::accept(&listener, LIMIT);
            let mut stream = TlsStream::new(socket, Connection::server(&server)).unwrap();
            answer(&mut stream, http2);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert!(stream.connection().received_close_notify());
            rest
        });
        let clock = HandClock::new();
        let client = BlockingClient::new(Config {
            connector: Arc::new(Direct(TlsPolicy::with_trust(
                straumr_tls::tls::Trust::roots(roots).unwrap(),
            ))),
            addresses: [("localhost".into(), address)].into(),
            protocol: if http2 {
                ProtocolPolicy::NegotiateHttp2OverTls
            } else {
                ProtocolPolicy::Http1
            },
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(IDLE).unwrap(),
                max_per_host: NonZeroUsize::MIN,
            }),
            // Nor does anything else happen on it meanwhile.
            ping_interval: NonZeroDuration::MAX,
            clock: Some(clock.handle()),
            ..Config::default()
        });
        let request = Request::get("https://localhost/").unwrap();
        drop(client.send(request).unwrap());
        eventually("the wait for the idle time", || clock.waits(IDLE));
        clock.advance(IDLE);
        let rest = peer.join().unwrap();
        // Over HTTP/2 the acknowledgement of the SETTINGS and no GOAWAY.
        let acknowledged: &[u8] = &[0, 0, 0, 4, 1, 0, 0, 0, 0];
        assert_eq!(rest, if http2 { acknowledged } else { b"" });
    }
}
