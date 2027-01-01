use super::*;

/// RFC 8446 §7.5: the exporter is a function of the (shared) master secret,
/// so both peers MUST derive identical material for the same label/context,
/// and different material for a different label.
#[test]
fn tls_exporter_agrees_across_peers() {
    let server_cfg = tls13_server_cfg();
    let client_cfg = tls13_client_cfg();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg);
    drive_pair(&mut client, &mut server);

    let mut ce = [0u8; 32];
    let mut se = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-test", Some(b"ctx"), &mut ce)
        .unwrap();
    server
        .tls_exporter(b"EXPORTER-test", Some(b"ctx"), &mut se)
        .unwrap();
    assert_eq!(ce, se, "exporter material must match across peers");

    let mut ce2 = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-other", Some(b"ctx"), &mut ce2)
        .unwrap();
    assert_ne!(ce, ce2, "different label must derive different material");
}

#[test]
fn exporter_argument_errors_leave_the_connection_usable() {
    use crate::tls::ExporterFault as E;
    for (client, server, twelve) in [
        (tls12_client_cfg(), tls12_server_cfg(), true),
        (tls13_client_cfg(), tls13_server_cfg(), false),
    ] {
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        let label = if twelve { &b"master secret"[..] } else { b"" };
        let context = alloc::vec![0;65536];
        let refused = Error::Exporter(if twelve {
            E::ReservedLabel
        } else {
            E::LabelLength
        });
        let check = |conn: &Connection, expected: &Error| {
            let queued = conn.pending_output();
            let mut out = [0xa5; 16];
            assert_eq!(
                conn.tls_exporter(label, Some(&context), &mut out).as_ref(),
                Err(expected)
            );
            assert_eq!(out, [0xa5; 16]);
            assert_eq!(conn.pending_output(), queued);
        };
        check(&client, &Error::Exporter(E::Handshaking));
        drive_pair(&mut client, &mut server);
        for conn in [&mut client, &mut server] {
            check(conn, &refused);
            conn.tls_exporter(b"app", None, &mut [0; 16]).unwrap();
            let mut absent = [0; 32];
            let mut empty = [0; 32];
            conn.tls_exporter(b"app", None, &mut absent).unwrap();
            conn.tls_exporter(b"app", Some(&[]), &mut empty).unwrap();
            assert_eq!(absent != empty, twelve);
            conn.close().unwrap();
            check(conn, &refused);
            conn.tls_exporter(b"app", None, &mut [0; 16]).unwrap();
            conn.abort_with_alert(AlertDescription::InternalError);
            check(conn, &Error::Exporter(E::Ended));
        }
    }
}

/// The exporter refuses until the handshake has completed: the server
/// derives `exporter_master_secret` when it sends its flight, before
/// the client's Finished is verified, and must not export then.
#[test]
fn tls_exporter_refused_before_handshake_complete() {
    let (mut client, mut server) = ends(V13);
    let mut out = [0u8; 32];
    assert_eq!(
        client.tls_exporter(b"EXPORTER-test", None, &mut out),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::Handshaking
        ))
    );

    server.feed(&client.pop()).unwrap();
    // Server flight sent: exporter secret exists, client Finished not
    // yet seen.
    assert!(!server.is_handshake_complete());
    assert_eq!(
        server.tls_exporter(b"EXPORTER-test", None, &mut out),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::Handshaking
        ))
    );

    client.feed(&server.pop()).unwrap();
    assert!(client.is_handshake_complete());
    client
        .tls_exporter(b"EXPORTER-test", None, &mut out)
        .unwrap();
    // Still refused server-side until the client's Finished arrives.
    assert_eq!(
        server.tls_exporter(b"EXPORTER-test", None, &mut out),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::Handshaking
        ))
    );
    server.feed(&client.pop()).unwrap();
    assert!(server.is_handshake_complete());
    let mut s_out = [0u8; 32];
    server
        .tls_exporter(b"EXPORTER-test", None, &mut s_out)
        .unwrap();
    assert_eq!(out, s_out);
}

/// After a successful handshake, both sides derive identical
/// application-layer keying material for the same `(label, context)`.
#[test]
fn tls_exporter_agrees_both_sides() {
    let (client, server) = connected(V13);

    let mut c_out = [0u8; 64];
    let mut s_out = [0u8; 64];
    client
        .tls_exporter(b"EXPORTER-test", Some(b"some context"), &mut c_out)
        .unwrap();
    server
        .tls_exporter(b"EXPORTER-test", Some(b"some context"), &mut s_out)
        .unwrap();
    assert_eq!(c_out, s_out);

    // A different context yields a different output (sanity).
    let mut c_out2 = [0u8; 64];
    client
        .tls_exporter(b"EXPORTER-test", Some(b"other context"), &mut c_out2)
        .unwrap();
    assert_ne!(c_out, c_out2);
}

/// RFC 5705 §4 - TLS 1.2 client and server derive identical keying
/// material for the same `(label, context)` after a fresh handshake.
#[test]
fn tls12_exporter_agrees_both_sides() {
    let (client, server) = connected(V12);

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
        for context in [&b""[..], b"binding"] {
            let mut out = [0u8; 48];
            let refused = Err(crate::tls::Error::Exporter(
                crate::tls::ExporterFault::ReservedLabel,
            ));
            assert_eq!(client.tls_exporter(label, Some(context), &mut out), refused);
            assert_eq!(server.tls_exporter(label, Some(context), &mut out), refused);
            assert_eq!(out, [0; 48]);
        }
    }
}
