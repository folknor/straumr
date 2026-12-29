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
