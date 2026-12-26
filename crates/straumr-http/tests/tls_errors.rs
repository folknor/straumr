//! What a failure is called over real TLS, beside the same one without it.
#![cfg(all(feature = "high-level-client", feature = "blocking"))]
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    thread,
    time::Duration,
};
use straumr_http::*;
use straumr_test_support::Peer;
use straumr_tls::{
    tls::{
        ClientAuth, ClientConfig, ClientPolicy, Connection, Error as TlsError, Identity,
        ProtocolVersion, RootCertStore, ServerConfig, ServerPolicy, SigningKey, Trust,
    },
    x509::{Certificate, Time, Validity},
};

/// An identity, and the trust in it.
fn identity() -> (Identity, RootCertStore) {
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let mut roots = RootCertStore::new();
    roots.add_der(chain[0].clone()).unwrap();
    (Identity::new(chain, SigningKey::Ecdsa(key)).unwrap(), roots)
}
fn serve(f: impl FnOnce(Peer) + Send + 'static) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        f(Peer::accept(&listener, Duration::from_secs(10)));
    });
    (address, peer)
}
fn config(connector: impl Connector + 'static, address: SocketAddr) -> Config {
    Config {
        connector: Arc::new(connector),
        addresses: [("localhost".into(), address)].into(),
        total_timeout: Duration::from_secs(10),
        ..Config::default()
    }
}
fn answer(stream: &mut (impl Read + Write), reply: &str) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    stream.write_all(reply.as_bytes()).unwrap();
    stream.flush().unwrap();
}

/// The connection ends without a `close_notify`, which only TLS can tell from
/// one that was meant to end.
#[test]
fn an_answer_cut_off_is_truncated_with_and_without_tls() {
    for secure in [false, true] {
        let mut replies = vec![
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi", "hi"),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n",
                "hi",
            ),
        ];
        if secure {
            // Even before the first byte, an unauthenticated end cannot
            // complete a close-delimited body.
            replies.push(("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", ""));
        }
        for (reply, expected) in replies {
            let (id, roots) = identity();
            let policy = TlsPolicy::with_trust(Trust::roots(roots).unwrap());
            let (address, peer) = serve(move |mut socket| {
                if !secure {
                    return answer(&mut socket, reply);
                }
                let server = ServerConfig::builder(ServerPolicy::public(), id)
                    .build()
                    .unwrap();
                let session = Connection::server(&server);
                answer(&mut TlsStream::new(socket, session).unwrap(), reply);
            });
            let client = BlockingClient::new(config(Direct(policy), address));
            let scheme = if secure { "https" } else { "http" };
            let request = Request::get(&format!("{scheme}://localhost/")).unwrap();
            let mut response = client.send(request).unwrap();
            let mut body = Vec::new();
            let error = response.read_to_end(&mut body).unwrap_err();
            assert_eq!(body, expected.as_bytes());
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let error = Error::from(error);
            assert_eq!(error.kind(), ErrorKind::Truncated);
            let cause = secure.then_some((TlsPeer::Origin, &TlsError::Truncated));
            assert_eq!(error.tls(), cause);
            peer.join().unwrap();
        }
    }
}

/// Over TLS 1.3 the client is done with the handshake before the server has
/// looked at its certificate.
#[test]
fn a_refused_client_certificate_is_the_same_failure_in_both_versions() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        for protocol in [ProtocolPolicy::Http1, ProtocolPolicy::NegotiateHttp2OverTls] {
            // Over TLS 1.2 a server of ours takes HTTP/1.1 from the offer for HTTP/2.
            let ((server, trusted), (client, _), (_, other)) = (identity(), identity(), identity());
            let ours =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(trusted).unwrap())
                    .server_name("localhost")
                    .identity(client)
                    .build()
                    .unwrap();
            let policy = TlsPolicy::custom(move |name, offer| {
                ours.to_builder()
                    .server_name(name)
                    .alpn(offer.iter().map(|p| p.to_vec()).collect())
                    .build()
                    .map_err(io::Error::other)
            });
            let (address, peer) = serve(move |socket| {
                let config =
                    ServerConfig::builder(ServerPolicy::public().versions(&[version]), server)
                        .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                        .client_auth(ClientAuth::new(other, true).unwrap())
                        .build()
                        .unwrap();
                // Closing the socket at once could discard the alert.
                let mut open = socket.try_clone().unwrap();
                let session = Connection::server(&config);
                assert!(TlsStream::new(socket, session).is_err());
                drop(io::copy(&mut open, &mut io::sink()));
            });
            let client = BlockingClient::new(Config {
                protocol,
                ..config(Direct(policy), address)
            });
            let request = Request::get("https://localhost/").unwrap();
            let error = client.send(request).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::OriginTls, "{version:?} {error:?}");
            let (owner, cause) = error.tls().unwrap();
            assert_eq!(owner, TlsPeer::Origin);
            assert!(matches!(cause, TlsError::AlertReceived(_)), "{cause:?}");
            drop(client);
            peer.join().unwrap();
        }
    }
}

/// The error of somebody else's TLS, in the reader of a request's body.
#[test]
fn an_upload_brings_no_tls_error_of_another_connection() {
    let (address, peer) = serve(|mut socket| {
        drop(io::copy(&mut socket, &mut io::sink()));
    });
    let foreign = io::Error::new(io::ErrorKind::InvalidData, TlsError::BadRecordMac);
    let download = Error::from_tls(TlsPeer::Origin, foreign);
    let chunks = futures_lite::stream::iter([
        Ok(Bytes::from_static(b"some")),
        Err(io::Error::from(download)),
    ]);
    let request = Request::new(Method::PUT, "http://localhost/")
        .unwrap()
        .body(Body::chunks(chunks, None));
    let client = BlockingClient::new(config(Direct::default(), address));
    let error = client.send(request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    assert_eq!(error.tls(), None);
    drop(client);
    peer.join().unwrap();
}
