//! Peers and assertions shared by direct dials and the family tests through a proxy.
use std::{
    io::{self, Read},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};
use straumr_base::time::Timeout;
use straumr_dial::{HttpProtocol, TlsPeer, TlsPolicy};
use straumr_test_host::{Peer, Server, read_head};
use straumr_test_support::HandClock;
use straumr_test_tls::{ServerCertificate, departed};
use straumr_test_wait::patience;
use straumr_tls::{
    TlsStream,
    tls::{ClientPolicy, Connection, ServerConfig, ServerPolicy, Trust},
};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, DialError, Dialer, Error, Message, Stage, blocking, tokio as ws,
};

pub fn serve(f: impl Fn(Peer) + Send + Sync + 'static) -> Server {
    Server::concurrent(TcpListener::bind("127.0.0.1:0").unwrap(), f)
}

/// Once the answer is out, a client may leave without reading the rest.
pub fn until_disconnect<T>(result: io::Result<T>) {
    if let Err(e) = result {
        assert!(departed(&e), "unexpected server error: {e:?}");
    }
}

pub fn greet<S: blocking::Punctual>(stream: S) -> blocking::WebSocket<S> {
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let (mut ws, request) = blocking::accept_with(stream, &policy).unwrap();
    ws.send_text(request.target()).unwrap();
    ws
}

/// Says which target was asked for, then echoes until the closing handshake.
pub fn echo_on<S: blocking::Punctual>(stream: S) -> S {
    let mut ws = greet(stream);
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).unwrap(),
            Ok(_) => {}
            Err(Error::Closed) => return ws.into_inner(),
            Err(e) => panic!("echo failed: {e:?}"),
        }
    }
}

pub fn echo(peer: Peer) {
    drop(echo_on(peer.into_timed()));
}

/// A server certificate for localhost and the policy that trusts only it.
pub fn identity(alpn: &[&[u8]]) -> (ServerConfig, TlsPolicy) {
    let own = ServerCertificate::localhost();
    let config = ServerConfig::builder(ServerPolicy::public(), own.identity())
        .alpn(alpn.iter().map(|p| p.to_vec()).collect())
        .build()
        .unwrap();
    (config, TlsPolicy::with_trust(own.trust()))
}

pub fn secure_echo() -> (Server, TlsPolicy) {
    // Prefers HTTP/2, which a client must not have offered.
    let (config, policy) = identity(&[HttpProtocol::Http2.alpn(), HttpProtocol::Http1.alpn()]);
    let server = serve(move |s| {
        use straumr_tls::tls::Error as TlsError;
        let s = match TlsStream::new(s.into_timed(), Connection::server(&config)) {
            Ok(s) => s,
            // The certificate tests refuse the server, with or without an alert.
            Err(e)
                if departed(&e)
                    || matches!(
                        TlsError::of(&e),
                        Some(TlsError::AlertReceived(_) | TlsError::Truncated)
                    ) =>
            {
                return;
            }
            Err(e) => panic!("server handshake failed: {e:?}"),
        };
        assert_eq!(
            s.connection().alpn_selected(),
            Some(HttpProtocol::Http1.alpn())
        );
        echo_on(s).close().unwrap();
    });
    (server, policy)
}

pub fn request() -> straumr_ws::ClientOptions {
    ClientHandshake::template()
        .with_protocols(&["jmap"])
        .unwrap()
        .with_header("authorization", b"Bearer t0k3n")
        .unwrap()
}

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Dials in both drivers and wants the same kind of failure from each.
pub fn fails(
    url: &str,
    request: &straumr_ws::ClientOptions,
    dialer: &Dialer,
    check: impl Fn(&DialError),
) {
    let first = blocking::dial(url, request, dialer).unwrap_err();
    check(&first.reason);
    let e = runtime().block_on(async { ws::dial(url, request, dialer).await.unwrap_err() });
    check(&e.reason);
    if matches!(first.reason, DialError::Url(_)) {
        assert!(first.connection.is_none() && e.connection.is_none());
    } else {
        assert_ne!(first.connection.unwrap(), e.connection.unwrap());
    }
}

/// Dials twice through the blocking route and exchanges messages.
pub fn works_blocking(url: &str, dialer: &Dialer) {
    let large = "x".repeat(200_000);
    let request = request();
    // Twice: the request and the dialer can be used again.
    for _ in 0..2 {
        let (mut ws, protocol) = blocking::dial(url, &request, dialer).unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
        ws.get_mut()
            .set_read_timeout(straumr_base::time::Timeout::After(Duration::from_millis(
                20,
            )));
        assert!(ws.read().unwrap_err().is_timeout());
        ws.get_mut()
            .set_read_timeout(straumr_base::time::Timeout::After(patience()));
        ws.send_text(&large).unwrap();
        assert_eq!(ws.read().unwrap(), Message::text(large.as_str()));
        ws.shutdown().unwrap();
    }
}

pub fn works_tokio(url: &str, dialer: &Dialer) {
    let large = "x".repeat(200_000);
    let request = request();
    runtime().block_on(async {
        let (ws, protocol) = ws::dial(url, &request, dialer).await.unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        let (mut recv, mut send) = ws.split();
        assert_eq!(
            recv.recv().await.unwrap().unwrap(),
            Message::text("/ws?v=1")
        );
        let (sent, got) = straumr_test_wait::join_woken!(send.send(large.as_str()), recv.recv());
        sent.unwrap();
        assert_eq!(got.unwrap().unwrap(), Message::text(large.as_str()));
        recv.finish().await.unwrap();
    });
}

/// The time there is to dial, on a clock that is moved once the dial waits.
pub const DIAL_TIME: Duration = Duration::from_secs(1);

/// Takes a request, or the first of a TLS handshake, and lets the time pass
/// instead of answering. The client does not wait for that before it has said all.
pub fn silent_while(clock: &Arc<HandClock>) -> Server {
    let clock = Arc::clone(clock);
    serve(move |mut s| {
        // However long either takes: only the clock counts.
        s.set_read_timeout(Timeout::Off);
        let mut start = [0; 5];
        s.read_exact(&mut start).unwrap();
        if start[0] == 22 {
            let length = u16::from_be_bytes([start[3], start[4]]);
            s.read_exact(&mut vec![0; length.into()]).unwrap();
        } else {
            read_head(&mut s);
        }
        // It stays until the client goes.
        clock.advance(DIAL_TIME);
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

pub fn deadline(clock: &Arc<HandClock>, url: &str, dialer: Dialer, stage: Stage) {
    let short = |d: Dialer| {
        d.with_timeout(Timeout::After(DIAL_TIME))
            .with_clock(clock.handle())
    };
    fails(url, &request(), &short(dialer), |e| {
        assert_eq!(
            std::error::Error::source(e).is_none(),
            stage == Stage::Upgrade
        );
        assert_eq!(e.timeout_stage(), Some(stage), "{url} {stage:?} {e:?}");
    });
}

/// The server looks for our certificate after we are done with the handshake.
pub fn missing_certificate(dial: impl FnOnce(TlsPolicy) -> Dialer) {
    use straumr_tls::tls::{ClientAuth, Error as TlsError};
    let (server, _) = identity(&[HttpProtocol::Http1.alpn()]);
    let roots = ServerCertificate::loopback(&[]).roots();
    // Every client needs a certificate, and these have none.
    let strict = server
        .to_builder()
        .client_auth(ClientAuth::new(roots, straumr_tls::tls::ClientAuthMode::Required).unwrap())
        .build()
        .unwrap();
    let server = serve(move |s| {
        let mut open = s.try_clone().unwrap();
        assert!(TlsStream::new(s, Connection::server(&strict)).is_err());
        until_disconnect(io::copy(&mut open, &mut io::sink()));
    });
    let anyone = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let url = format!("wss://localhost:{}/", server.address().port());
    let dialer = dial(anyone);
    fails(&url, &request(), &dialer, |e| {
        assert!(matches!(e, DialError::Tls(_)), "{e:?}");
        let (peer, cause) = e.tls().unwrap();
        assert_eq!(peer, TlsPeer::Origin);
        assert!(matches!(cause, TlsError::AlertReceived(_)), "{cause:?}");
    });
}

pub fn unusable_policy(dial: impl Fn(TlsPolicy) -> Dialer) {
    let unusable = || TlsPolicy::custom(|_, _| Err(io::Error::other("hunter2")));
    let dialer = dial(unusable());
    // A factory is not run before there is a name to run it for.
    assert!(dialer.check().is_ok());
    fails("wss://localhost:9/", &request(), &dialer, |e| {
        assert!(matches!(e, DialError::TlsSetup(_)), "{e:?}");
        assert!(e.tls().is_none() && !format!("{e:?}").contains("hunter2"));
    });
    // What is wrong with the settings themselves is said without a target.
    assert!(
        unusable()
            .with_client_policy(ClientPolicy::public())
            .is_err()
    );
    let at_odds = || {
        TlsPolicy::default()
            .with_client_policy(straumr_tls::tls::ClientPolicy::private())
            .unwrap()
            .require_extended_master_secret(false)
    };
    let dialer = dial(at_odds());
    assert!(matches!(dialer.check(), Err(DialError::TlsSetup(_))));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_abort_during_the_tls_handshake_is_a_departure() {
        struct Aborted;
        impl Read for Aborted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(straumr_test_host::socket_abort())
            }
        }
        impl io::Write for Aborted {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                panic!("no ClientHello")
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (config, _) = identity(&[]);
        let Err(error) = TlsStream::new(Aborted, Connection::server(&config)) else {
            panic!("handshake succeeded without a ClientHello")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        until_disconnect::<()>(Err(error.into()));
    }
}
