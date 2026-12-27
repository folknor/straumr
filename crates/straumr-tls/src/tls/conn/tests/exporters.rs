use super::*;

/// The exporter refuses until the handshake has completed: the server
/// derives `exporter_master_secret` when it sends its flight, before
/// the client's Finished is verified, and must not export then.
#[test]
fn tls_exporter_refused_before_handshake_complete() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"exp-early-c", b"nonce");
    let srng = crate::test_util::drbg(b"exp-early-s", b"nonce");
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    let mut out = [0u8; 32];
    assert_eq!(
        client.tls_exporter(b"EXPORTER-test", b"", &mut out),
        Err(crate::tls::Error::InappropriateState)
    );

    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    // Server flight sent: exporter secret exists, client Finished not
    // yet seen.
    assert!(server.exporter_master_secret().is_some());
    assert!(!server.is_handshake_complete());
    assert_eq!(
        server.tls_exporter(b"EXPORTER-test", b"", &mut out),
        Err(crate::tls::Error::InappropriateState)
    );

    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert!(client.is_handshake_complete());
    client
        .tls_exporter(b"EXPORTER-test", b"", &mut out)
        .unwrap();
    // Still refused server-side until the client's Finished arrives.
    assert_eq!(
        server.tls_exporter(b"EXPORTER-test", b"", &mut out),
        Err(crate::tls::Error::InappropriateState)
    );
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert!(server.is_handshake_complete());
    let mut s_out = [0u8; 32];
    server
        .tls_exporter(b"EXPORTER-test", b"", &mut s_out)
        .unwrap();
    assert_eq!(out, s_out);
}

/// After a successful handshake, both sides derive identical
/// application-layer keying material for the same `(label, context)`.
#[test]
fn tls_exporter_agrees_both_sides() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"exp-client", b"nonce");
    let srng = crate::test_util::drbg(b"exp-server", b"nonce");
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());

    let mut c_out = [0u8; 64];
    let mut s_out = [0u8; 64];
    client
        .tls_exporter(b"EXPORTER-test", b"some context", &mut c_out)
        .unwrap();
    server
        .tls_exporter(b"EXPORTER-test", b"some context", &mut s_out)
        .unwrap();
    assert_eq!(c_out, s_out);

    // A different context yields a different output (sanity).
    let mut c_out2 = [0u8; 64];
    client
        .tls_exporter(b"EXPORTER-test", b"other context", &mut c_out2)
        .unwrap();
    assert_ne!(c_out, c_out2);
}

/// RFC 5705 §4 - TLS 1.2 client and server derive identical keying
/// material for the same `(label, context)` after a fresh handshake,
/// and the `None` vs `Some(&[])` branches diverge as the RFC requires.
#[test]
fn tls12_exporter_agrees_both_sides() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"loopback12-exp-c", b"nonce");
    let srng = crate::test_util::drbg(b"loopback12-exp-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());

    // Both sides agree on the no-context branch.
    let mut c_out = [0u8; 48];
    let mut s_out = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-test", None, &mut c_out)
        .unwrap();
    server
        .tls_exporter(b"EXPERIMENTAL-test", None, &mut s_out)
        .unwrap();
    assert_eq!(c_out, s_out);

    // Both sides agree on the with-context branch.
    let mut c_ctx = [0u8; 48];
    let mut s_ctx = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-test", Some(b"binding"), &mut c_ctx)
        .unwrap();
    server
        .tls_exporter(b"EXPERIMENTAL-test", Some(b"binding"), &mut s_ctx)
        .unwrap();
    assert_eq!(c_ctx, s_ctx);

    // RFC 5705 §4 - `None` vs `Some(&[])` MUST differ.
    let mut c_empty = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-test", Some(&[]), &mut c_empty)
        .unwrap();
    assert_ne!(c_out, c_empty);

    // T12-F4 - the context carries a uint16 length: 65 535 bytes is the
    // largest encodable context, one more is refused on both sides
    // rather than silently truncated to a 0-length prefix.
    let max_ctx = alloc::vec![0x5au8; u16::MAX as usize];
    let mut c_max = [0u8; 48];
    let mut s_max = [0u8; 48];
    client
        .tls_exporter(b"EXPERIMENTAL-test", Some(&max_ctx), &mut c_max)
        .unwrap();
    server
        .tls_exporter(b"EXPERIMENTAL-test", Some(&max_ctx), &mut s_max)
        .unwrap();
    assert_eq!(c_max, s_max);
    let too_long = alloc::vec![0x5au8; u16::MAX as usize + 1];
    assert!(matches!(
        client.tls_exporter(b"EXPERIMENTAL-test", Some(&too_long), &mut c_max),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::ContextLength
        ))
    ));
    assert!(matches!(
        server.tls_exporter(b"EXPERIMENTAL-test", Some(&too_long), &mut s_max),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::ContextLength
        ))
    ));

    // What TLS 1.2 derives for itself under the same secret is no label for
    // an application, with a context or without.
    for label in [
        &b"client finished"[..],
        b"server finished",
        b"master secret",
        b"extended master secret",
        b"key expansion",
    ] {
        for context in [None, Some(&b"binding"[..])] {
            let mut out = [0u8; 48];
            let refused = Err(crate::tls::Error::Exporter(
                crate::tls::ExporterFault::ReservedLabel,
            ));
            assert_eq!(client.tls_exporter(label, context, &mut out), refused);
            assert_eq!(server.tls_exporter(label, context, &mut out), refused);
            assert_eq!(out, [0; 48]);
        }
    }
}
