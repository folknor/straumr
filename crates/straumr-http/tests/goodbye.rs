//! How the peer sees the end of a connection that nobody uses any more.
use std::{
    io::{Read, Write},
    net::TcpListener,
    num::NonZeroUsize,
    sync::Arc,
    thread,
    time::Duration,
};
use straumr_dial::*;
use straumr_http::*;
use straumr_test_host::{Peer, read_head};
use straumr_test_support::HandClock;
use straumr_test_tls::ServerCertificate;
use straumr_test_wait::{eventually, patience};
use straumr_tls::tls::{Connection, ProtocolVersion, ServerConfig, ServerPolicy};

/// No other limit is as long.
const IDLE: Duration = Duration::from_secs(77);

/// Reads the head of a request or, over HTTP/2, all frames up to its HEADERS, and
/// answers without content.
fn answer(stream: &mut (impl Read + Write), http2: bool) {
    if !http2 {
        read_head(stream);
        return stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .unwrap();
    }
    let mut read = |n: usize| {
        let mut bytes = vec![0; n];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    };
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
        #[cfg(feature = "h2")]
        (ProtocolVersion::TLSv1_3, true),
    ] {
        let own = ServerCertificate::loopback(&["localhost"]);
        let server =
            ServerConfig::builder(ServerPolicy::public().versions(&[version]), own.identity())
                .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                .build()
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = Peer::accept(&listener, patience());
            let mut stream = TlsStream::new(socket, Connection::server(&server)).unwrap();
            answer(&mut stream, http2);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert!(stream.connection().received_close_notify());
            rest
        });
        let clock = HandClock::new();
        let client = BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(Arc::new(Direct(TlsPolicy::with_trust(
                own.trust(),
            )))),
            addresses: [("localhost", address)].try_into().unwrap(),
            #[cfg(feature = "h2")]
            protocol: if http2 {
                ProtocolPolicy::NegotiateHttp2OverTls
            } else {
                ProtocolPolicy::Http1
            },
            #[cfg(not(feature = "h2"))]
            protocol: ProtocolPolicy::Http1,
            idle_pool: Some(IdlePool {
                timeout: straumr_base::time::Timeout::After(NonZeroDuration::new(IDLE).unwrap()),
                max_per_host: NonZeroUsize::MIN,
            }),
            // Nor does anything else happen on it meanwhile.
            #[cfg(feature = "h2")]
            ping_interval: straumr_base::time::Timeout::Off,
            clock: Some(clock.handle()),
            ..Config::default()
        })
        .unwrap();
        let request = Request::get("https://localhost/").build().unwrap();
        drop(client.send(request).unwrap());
        eventually("the wait for the idle time", || {
            clock.waiting(straumr_test_support::Wait::One(IDLE))
        });
        clock.advance(IDLE);
        let rest = straumr_test_wait::joined("the peer", patience(), peer);
        // Over HTTP/2 the acknowledgement of the SETTINGS and no GOAWAY.
        let acknowledged: &[u8] = &[0, 0, 0, 4, 1, 0, 0, 0, 0];
        assert_eq!(rest, if http2 { acknowledged } else { b"" });
    }
}
