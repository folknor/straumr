//! What a failure is called over real TLS, beside the same one without it.
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::Arc,
    thread,
};
use straumr_dial::*;
use straumr_http::ErrorKind;
use straumr_http::*;
use straumr_pki::RootCertStore;
use straumr_test_host::{Peer, read_head};
use straumr_test_tls::ServerCertificate;
use straumr_test_wait::patience;
use straumr_tls::tls::{
    ClientAuth, ClientConfig, ClientPolicy, Connection, Error as TlsError, Identity,
    ProtocolVersion, ServerConfig, ServerPolicy, Trust,
};

/// An identity, and the trust in it.
fn identity() -> (Identity, RootCertStore) {
    let own = ServerCertificate::loopback(&["localhost"]);
    (own.identity(), own.roots())
}
fn serve(f: impl FnOnce(Peer) + Send + 'static) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        f(Peer::accept(&listener, patience()));
    });
    (address, peer)
}
fn config(connector: impl Connector + 'static, address: SocketAddr) -> Config {
    Config {
        connector: straumr_base::Shared::new(Arc::new(connector)),
        addresses: [("localhost", address)].try_into().unwrap(),
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    }
}
fn answer(stream: &mut (impl Read + Write), reply: &str) {
    read_head(stream);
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
            let client = BlockingClient::try_new(config(Direct(policy), address)).unwrap();
            let scheme = if secure { "https" } else { "http" };
            let request = Request::get(&format!("{scheme}://localhost/"))
                .build()
                .unwrap();
            let mut response = client.send(request).unwrap();
            let mut body = Vec::new();
            let error = response.read_to_end(&mut body).unwrap_err();
            assert_eq!(body, expected.as_bytes());
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let error = Error::from(error);
            assert_eq!(error.kind(), ErrorKind::Truncated);
            let cause = secure.then_some((TlsPeer::Origin, &TlsError::Truncated));
            assert_eq!(error.tls(), cause);
            straumr_test_wait::joined("the peer", patience(), peer);
        }
    }
}

/// Over TLS 1.3 the client is done with the handshake before the server has
/// looked at its certificate.
#[test]
fn a_refused_client_certificate_is_the_same_failure_in_both_versions() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let policies = [
            ProtocolPolicy::Http1,
            #[cfg(feature = "h2")]
            ProtocolPolicy::NegotiateHttp2OverTls,
        ];
        for protocol in policies {
            // Over TLS 1.2 a server of ours takes HTTP/1.1 from the offer for HTTP/2.
            let ((server, trusted), (client, _), (_, other)) = (identity(), identity(), identity());
            let ours =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(trusted).unwrap())
                    .identity(client)
                    .build()
                    .unwrap();
            let policy = TlsPolicy::custom(move |_, offer| {
                ours.to_builder()
                    .alpn_offer(offer.clone())
                    .build()
                    .map_err(io::Error::other)
            });
            let (address, peer) = serve(move |socket| {
                let config =
                    ServerConfig::builder(ServerPolicy::public().versions(&[version]), server)
                        .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                        .client_auth(
                            ClientAuth::new(other, straumr_tls::tls::ClientAuthMode::Required)
                                .unwrap(),
                        )
                        .build()
                        .unwrap();
                // Closing the socket at once could discard the alert.
                let mut open = socket.try_clone().unwrap();
                let session = Connection::server(&config);
                assert!(TlsStream::new(socket, session).is_err());
                drop(io::copy(&mut open, &mut io::sink()));
            });
            let client = BlockingClient::try_new(Config {
                protocol,
                ..config(Direct(policy), address)
            })
            .unwrap();
            let request = Request::get("https://localhost/").build().unwrap();
            let error = client.send(request).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::OriginTls, "{version:?} {error:?}");
            let (owner, cause) = error.tls().unwrap();
            assert_eq!(owner, TlsPeer::Origin);
            assert!(matches!(cause, TlsError::AlertReceived(_)), "{cause:?}");
            drop(client);
            straumr_test_wait::joined("the peer", patience(), peer);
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
    let request = Request::builder(Method::PUT, "http://localhost/")
        .body(Body::chunks(chunks, None))
        .build()
        .unwrap();
    let client = BlockingClient::try_new(config(Direct::default(), address)).unwrap();
    let error = client.send(request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    assert_eq!(error.tls(), None);
    drop(client);
    straumr_test_wait::joined("the peer", patience(), peer);
}
