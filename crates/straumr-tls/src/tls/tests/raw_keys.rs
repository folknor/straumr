use super::*;

/// RFC 7250 through the public `Config`: a client that pins the server's
/// raw public key with `verify_certificates(false)` and is capped at
/// TLS 1.2 authenticates the server over TLS 1.2 exactly as it would
/// over 1.3 - a bare SPKI in the `Certificate`, checked against the pin
/// - and a wrong pin is refused instead of silently accepted.
#[test]
fn pinned_raw_public_key_authenticates_over_tls12() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        client.peer_certificates().unwrap().as_slice(),
        core::slice::from_ref(&spki)
    );
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }

    let mut wrong = spki;
    let last = wrong.len() - 1;
    wrong[last] ^= 0x01;
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, wrong)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    assert!(matches!(
        try_drive_pair(&mut client, &mut server),
        Err(Error::BadCertificate)
    ));
    assert!(!client.is_handshake_complete());
}

/// The same pinned client, allowed up to TLS 1.3, still negotiates 1.3
/// with the same server - wiring RFC 7250 into the 1.2 engine changed
/// nothing about version selection or the 1.3 raw-key path.
#[test]
fn pinned_raw_public_key_still_negotiates_tls13_when_available() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_3, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.peer_certificates().unwrap().as_slice(),
        core::slice::from_ref(&spki)
    );
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }
}
