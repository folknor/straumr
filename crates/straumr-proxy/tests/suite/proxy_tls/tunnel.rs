use crate::tunnel::*;

#[test]
fn proxy_certificates() {
    let origin = greeter();
    let origin = origin.address();
    let (server, policy) = identity(&[]);
    let (_, other) = identity(&[]);
    let (addr, log) = proxy(Rules {
        tls: Some(server),
        rejects_certificate: true,
        ..Rules::default()
    });
    let name = format!("https://u:p@localhost:{}", addr.port());
    let address = format!("https://u:p@{addr}");
    // Not trusted, and trusted under another name. Neither goes on to the
    // direct route, and neither sends a request.
    for (route, trust) in [(&name, &other), (&address, &policy)] {
        let c = through(&[route, "direct"]).with_proxy_tls(trust.clone());
        let e = why(c.connect_blocking(&at(origin)));
        assert!(
            matches!(
                e,
                Error::ProxyTls(ref source) if TlsFault::of(source) == TlsFault::Certificate
            ),
            "{e:?}"
        );
    }
    assert!(log.lock().unwrap().is_empty());
    let any = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let c = through(&[&address]).with_proxy_tls(any);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
}
/// A TLS policy that cannot build a session (roots that fail to load, a
/// factory that fails) is a setting that cannot be used. It ends the lookup
/// without dialling the proxy, and never falls through to the direct route,
/// however often it is asked: it does not mark the proxy down either.
#[test]
fn an_unusable_proxy_tls_policy_never_falls_through() {
    let origin = greeter();
    let origin = origin.address();
    // Never accepted from while the connector runs: the kernel completes a
    // dial into the backlog anyway, so an empty queue after it means none.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let broken = TlsPolicy::custom(|_, _| Err(std::io::Error::other("no roots")));
    let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(broken);
    for _ in 0..2 {
        let e = why(c.connect_blocking(&at(origin)));
        assert!(matches!(e, Error::ProxyTlsSetup(_)), "{e:?}");
        let e = why(block_on(c.connect(&at(origin))));
        assert!(matches!(e, Error::ProxyTlsSetup(_)), "{e:?}");
    }
    listener.set_nonblocking(true).unwrap();
    let dialled = listener.accept().map(|(_, from)| from);
    assert_eq!(
        dialled.as_ref().map_err(std::io::Error::kind).unwrap_err(),
        std::io::ErrorKind::WouldBlock,
        "{dialled:?}"
    );
}

#[test]
fn a_proxy_that_fails_tls_after_answering_is_final() {
    let origin = greeter();
    let origin = origin.address();
    // As in `timeouts`: the handshake must be what fails, not the host's roots.
    let (_, policy) = identity(&[]);
    for reply in [
        &[21, 3, 3, 0, 2, 2, 40][..],
        &[22, 3],
        b"HTTP/1.1 400 Bad\r\n\r\n",
    ] {
        let addr = serve(move |mut s| {
            // The whole ClientHello record, which a post-quantum key share
            // makes larger than one small read. Closing with part of it
            // unread resets the connection on Windows, and the reset can
            // beat the reply to the client: the proxy then never answered,
            // and falling through would be right.
            let mut header = [0; 5];
            s.read_exact(&mut header).unwrap();
            let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            s.read_exact(&mut hello).unwrap();
            drop(s.write_all(reply));
        });
        let addr = addr.address();
        let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(policy.clone());
        let e = why(c.connect_blocking(&at(origin)));
        let expected = matches!(
            e,
            Error::ProxyTls(ref source) if TlsFault::of(source) != TlsFault::Certificate
        );
        assert!(expected, "{reply:?} {e:?}");
    }
}
