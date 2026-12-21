use super::*;

/// RFC 8446 §7.5: the exporter is a function of the (shared) master secret,
/// so both peers MUST derive identical material for the same label/context,
/// and different material for a different label.
#[test]
fn tls_exporter_agrees_across_peers() {
    let server_cfg = tls13_server_cfg(false);
    let client_cfg = tls13_client_cfg(None);
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);

    let mut ce = [0u8; 32];
    let mut se = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-test", b"ctx", &mut ce)
        .unwrap();
    server
        .tls_exporter(b"EXPORTER-test", b"ctx", &mut se)
        .unwrap();
    assert_eq!(ce, se, "exporter material must match across peers");

    let mut ce2 = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-other", b"ctx", &mut ce2)
        .unwrap();
    assert_ne!(ce, ce2, "different label must derive different material");
}
