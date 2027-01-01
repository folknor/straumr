//! Opening connections from a URL, in both drivers, against local servers.

#[path = "dial/backpressure.rs"]
mod backpressure;
#[path = "dial/connector.rs"]
mod connector;
#[path = "dial/deadlines.rs"]
mod deadlines;

#[path = "dial/shared.rs"]
mod shared;
use shared::*;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use straumr_dial::{Connect, HttpProtocol, Target, TlsPeer, Transport};
use straumr_dial::{Connector, TlsPolicy};
use straumr_test_host::{ClosedPort, Peer, Server, read_head};
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, Trust},
};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, DialError, Dialer, Error, Message, ResponseRejected, Stage,
    WsError, blocking, tokio as ws,
};

const SHORT: Duration = Duration::from_millis(200);

/// A server that takes the connection and says nothing.
fn silent() -> Server {
    serve(|mut s| {
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

/// A server that reads the request and gives a fixed answer.
fn answers(reply: &'static [u8]) -> Server {
    serve(move |mut s| {
        read_head(&mut s);
        s.write_all(reply).unwrap();
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

fn works(url: &str, dialer: &Dialer) {
    works_blocking(url, dialer);
    works_tokio(url, dialer);
}

#[test]
fn test_ws_and_wss_direct() {
    let plain = serve(echo);
    works(&format!("ws://{plain}/ws?v=1"), &Dialer::new());
    let (secure, policy) = secure_echo();
    let url = format!("wss://localhost:{}/ws?v=1", secure.address().port());
    works(
        &url,
        &Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy.clone()))),
    );
    // The address is pinned and the certificate is still checked by name.
    works(
        &format!("wss://localhost:{}/ws?v=1", 1),
        &Dialer::new()
            .with_connector(Arc::new(straumr_dial::Direct(policy)))
            .with_address(secure.address()),
    );
}

#[test]
fn test_refusal_keeps_status_and_headers() {
    let addr = answers(
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nSet-Cookie: a=s3same\r\n\
          Set-Cookie: b=2\r\nContent-Length: 4\r\n\r\nbody",
    );
    fails(&format!("ws://{addr}/"), &request(), &Dialer::new(), |e| {
        let DialError::Refused(r) = e else {
            panic!("{e:?}");
        };
        assert_eq!(r.status(), 401);
        assert_eq!(r.header("www-authenticate"), Some(&b"Bearer"[..]));
        assert_eq!(r.header("x-none"), None);
        let all: Vec<_> = r.headers().collect();
        assert_eq!(all.len(), 4);
        assert_eq!(all[2], ("Set-Cookie", &b"b=2"[..]));
        assert!(!format!("{e:?} {e}").contains("s3same"));
    });
}

#[test]
fn test_interim_responses_precede_the_answer() {
    let addr = serve(|mut s| {
        let head = read_head(&mut s);
        s.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
            .unwrap();
        let (request, _) = straumr_ws::ServerHandshake::from_head(head.as_bytes())
            .unwrap()
            .unwrap();
        let mut reply = Vec::new();
        AcceptPolicy::new()
            .with_protocols(&["jmap"])
            .unwrap()
            .check(&request)
            .unwrap()
            .write_response(&mut reply)
            .unwrap();
        // The first frame comes along with the head.
        reply.extend_from_slice(&[0x81, 2, b'h', b'i']);
        s.write_all(&reply).unwrap();
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    });
    let url = format!("ws://{addr}/");
    let (mut ws, _) = blocking::dial(&url, &request(), &Dialer::new()).unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("hi"));
    runtime().block_on(async {
        let (mut socket, protocol) = ws::dial(&url, &request(), &Dialer::new()).await.unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        assert_eq!(
            socket.recv().await.transpose().unwrap(),
            Some(Message::text("hi"))
        );
    });
    // Without end, they hit the budget of a head.
    let addr = serve(|mut s| {
        read_head(&mut s);
        loop {
            if let Err(e) = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n") {
                assert!(disconnected(&e), "{e:?}");
                break;
            }
        }
    });
    fails(&format!("ws://{addr}/"), &request(), &Dialer::new(), |e| {
        assert!(
            matches!(e, DialError::Response(ResponseRejected::HeadTooLarge(_))),
            "{e:?}"
        );
    });
}

#[test]
fn test_bad_switch_and_broken_streams() {
    let wrong = answers(
        b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
    );
    fails(&format!("ws://{wrong}/"), &request(), &Dialer::new(), |e| {
        let mismatch = ResponseRejected::AcceptMismatch;
        assert!(
            matches!(e, DialError::Response(e) if *e == mismatch),
            "{e:?}"
        );
    });
    let hangs_up = serve(|mut s| {
        read_head(&mut s);
    });
    fails(
        &format!("ws://{hangs_up}/"),
        &request(),
        &Dialer::new(),
        |e| {
            let DialError::Io(_, e) = e else {
                panic!("{e:?}")
            };
            assert!(e.truncated());
        },
    );
    let gone = ClosedPort::new();
    let url = format!("ws://{}/", gone.address());
    fails(&url, &request(), &Dialer::new(), |e| {
        assert!(
            matches!(e, DialError::Connect(error) if error.stage()==straumr_dial::ConnectorStage::Dial),
            "{e:?}"
        );
    });
}

#[test]
fn test_untrusted_certificates_are_refused() {
    let (server, trusted) = secure_echo();
    let (_, other) = identity(&[]);
    let named = format!("wss://localhost:{}/", server.address().port());
    for (url, policy) in [
        (&named, other),
        // The right root, for another name.
        (&format!("wss://{server}/"), trusted),
    ] {
        let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy)));
        fails(url, &request(), &dialer, |e| {
            let untrusted = matches!(e, DialError::Certificate(error) if error.stage()==straumr_dial::ConnectorStage::Tls);
            assert!(untrusted, "{url} {e:?}");
        });
    }
    let anyone = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(anyone)));
    let (mut ws, _) = blocking::dial(&named, &request(), &dialer).unwrap();
    ws.shutdown().unwrap();
}

/// The server looks for our certificate after we are done with the handshake.
#[test]
fn test_a_missing_client_certificate_is_a_failure_of_tls() {
    missing_certificate(|policy| {
        Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy)))
    });
}

#[test]
fn test_a_tls_policy_that_cannot_be_used() {
    unusable_policy(|policy| Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy))));
}

/// TLS knows that the end was not meant, and says it of the server.
#[test]
fn test_an_upgrade_cut_off_over_tls_keeps_its_owner() {
    use straumr_tls::tls::Error as TlsError;
    let (server, policy) = identity(&[b"http/1.1"]);
    let server = serve(move |s| {
        let mut s = TlsStream::new(s, Connection::server(&server)).unwrap();
        read_head(&mut s);
    });
    let url = format!("wss://localhost:{}/", server.address().port());
    fails(
        &url,
        &request(),
        &Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy))),
        |e| {
            assert!(matches!(e, DialError::Io(_, _)), "{e:?}");
            assert_eq!(e.tls(), Some((TlsPeer::Origin, &TlsError::Truncated)));
        },
    );
}

/// The WebSocket is still there when the server hears of the end, so it is no drop.
#[test]
fn test_a_dialled_shutdown_ends_the_stream() {
    let (config, policy) = identity(&[b"http/1.1"]);
    for secure in [false, true] {
        let (told, heard) = mpsc::channel();
        let config = config.clone();
        let server = serve(move |s| {
            let s = s.into_timed();
            let ended = if secure {
                let tls = TlsStream::new(s, Connection::server(&config)).unwrap();
                let mut tls = echo_on(tls);
                tls.close().unwrap();
                tls.get_ref().shutdown(Shutdown::Write).unwrap();
                // Without the goodbye of the client this is an error.
                let ended = tls.read(&mut [0]);
                ended.and_then(|n| Ok(n + tls.get_mut().read(&mut [0])?))
            } else {
                let mut s = echo_on(s);
                s.shutdown(Shutdown::Write).unwrap();
                s.read(&mut [0])
            };
            told.send(ended.map_err(|e| e.kind())).unwrap();
        });
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://localhost:{}/", server.address().port());
        let dialer = Dialer::new()
            .with_connector(Arc::new(straumr_dial::Direct(policy.clone())))
            .with_address(server.address());
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        ws.shutdown().unwrap();
        assert_eq!(heard.recv_timeout(patience()).unwrap(), Ok(0));
        drop(ws);
    }
}

#[test]
fn test_both_closes_suffice_without_close_notify() {
    for blocking_shutdown in [None, Some(false), Some(true)] {
        let (config, policy) = identity(&[b"http/1.1"]);
        let server = serve(move |s| {
            let s = TlsStream::new(s.into_timed(), Connection::server(&config)).unwrap();
            drop(echo_on(s));
        });
        let url = format!("wss://localhost:{}/", server.address().port());
        let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy)));
        if let Some(shutdown) = blocking_shutdown {
            let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
            assert_eq!(ws.read().unwrap(), Message::text("/"));
            if shutdown {
                ws.shutdown().unwrap();
            } else {
                ws.finish().unwrap();
            }
        } else {
            runtime().block_on(async {
                let (mut ws, _) = ws::dial(&url, &request(), &dialer).await.unwrap();
                assert_eq!(
                    ws.recv().await.transpose().unwrap(),
                    Some(Message::text("/"))
                );
                ws.finish().await.unwrap();
            });
        }
    }
}

#[test]
fn test_a_dialled_stream_says_whose_tls_it_runs() {
    let plain = serve(echo);
    let (secure, policy) = secure_echo();
    for (url, peer) in [
        (format!("ws://{plain}/"), None),
        (
            format!("wss://localhost:{}/", secure.address().port()),
            Some(TlsPeer::Origin),
        ),
    ] {
        let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(policy.clone())));
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        assert_eq!(ws.get_ref().get_ref().tls_peer(), peer);
        assert_eq!(ws.get_ref().get_ref().handshake().is_some(), peer.is_some());
        assert!(Error::Closed.tls().is_none());
        ws.shutdown().unwrap();
    }
}

/// The forwarded `system-trust` feature: the machine does not know the test
/// server's certificate.
#[cfg(feature = "system-trust")]
#[test]
fn test_system_trust_refuses_a_private_server() {
    straumr_test_support::on_test_machine(
        "test_system_trust_refuses_a_private_server",
        |machine| {
            let (server, _) = secure_echo();
            let trust = straumr_test_tls::test_trust!(machine, []);
            let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(
                TlsPolicy::with_trust(Trust::system(&trust)),
            )));
            let url = format!("wss://localhost:{}/", server.address().port());
            fails(&url, &request(), &dialer, |e| {
                let untrusted = matches!(e, DialError::Certificate(error) if error.stage()==straumr_dial::ConnectorStage::Tls);
                assert!(untrusted, "{e:?}");
            });
        },
    );
}

#[test]
fn test_every_dial_sends_a_fresh_nonce() {
    let (keys, sent) = mpsc::channel();
    let addr = serve(move |mut s| {
        let head = read_head(&mut s);
        let key = head.lines().find(|l| l.starts_with("sec-websocket-key"));
        keys.send(key.unwrap().to_owned()).unwrap();
    });
    let request = ClientHandshake::template();
    let own = format!(
        "sec-websocket-key: {}",
        ClientHandshake::with_nonce([7; 16]).key()
    );
    fails(&format!("ws://{addr}/"), &request, &Dialer::new(), |e| {
        assert!(matches!(e, DialError::Io(_, _)), "{e:?}");
    });
    drop(addr);
    let (a, b) = (sent.recv().unwrap(), sent.recv().unwrap());
    assert!(a != b && a != own && b != own);
}

/// Each says something of its own, and the rest is in the source.
#[test]
fn test_a_dial_error_does_not_repeat_its_source() {
    use std::error::Error as _;
    let gone = ClosedPort::new();
    let down = format!("ws://{}/", gone.address());
    for url in ["http://a.test/", &down, "wss://localhost:9/"] {
        let unusable = TlsPolicy::custom(|_, _| Err(io::Error::other("no roots")));
        let dialer = Dialer::new().with_connector(Arc::new(straumr_dial::Direct(unusable)));
        fails(url, &request(), &dialer, |e| {
            let source = e.source().unwrap().to_string();
            assert!(!e.to_string().contains(&source), "{e} / {source}");
        });
    }
}
