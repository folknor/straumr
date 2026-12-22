use super::*;

/// `ConfigBuilder::key_shares` narrows the first ClientHello's
/// `key_share` list without narrowing `supported_groups`, so a server
/// preferring another offered group gets it through a HelloRetryRequest.
#[test]
fn key_shares_limits_the_first_hello_and_hrr_recovers() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .key_shares(&[NamedGroup::X25519])
        .build()
        .unwrap();
    let server_cfg = tls13_server_builder()
        .key_exchange_groups(&[NamedGroup::Secp256r1, NamedGroup::X25519])
        .build()
        .unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();

    drop(client.drive());
    let ch1 = client.pop().unwrap();
    // One plaintext handshake record: 5-byte record header, then the
    // 4-byte handshake header, then the ClientHello structure.
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
    )
    .expect("key shares");
    let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(groups, [NamedGroup::X25519.to_wire()]);
    let supported =
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).expect("supported_groups");
    assert!(
        supported
            .windows(2)
            .any(|w| w == NamedGroup::Secp256r1.to_wire().0.to_be_bytes())
    );

    server.feed(&ch1).unwrap();
    drive_pair(&mut client, &mut server);
    for side in [&client, &server] {
        let info = side.handshake_info().unwrap();
        assert_eq!((info.group, info.retried), (NamedGroup::Secp256r1, true));
    }
}
