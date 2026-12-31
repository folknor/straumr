use super::*;

/// `ClientPolicy::first_shares` narrows the first ClientHello's
/// `key_share` list without narrowing `supported_groups`, so a server
/// preferring another offered group gets it through a HelloRetryRequest.
#[test]
fn no_first_shares_cost_a_retry_and_nothing_else() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
    .server_name("tls.example")
    .policy(|p| p.first_shares(&[]))
    .build()
    .unwrap();
    let server_cfg = tls13_server_builder()
        .policy(|p| p.with_groups(&[NamedGroup::Secp256r1, NamedGroup::X25519]))
        .build()
        .unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg);

    let ch1 = client.pop();
    // One plaintext handshake record: 5-byte record header, then the
    // 4-byte handshake header, then the ClientHello structure.
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
    )
    .expect("key shares");
    let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(groups, []);
    let supported =
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).expect("supported_groups");
    assert!(
        supported
            .windows(2)
            .any(|w| w == NamedGroup::Secp256r1.to_wire().codepoint().to_be_bytes())
    );

    server.feed(&ch1).unwrap();
    drive_pair(&mut client, &mut server);
    for side in [&client, &server] {
        let info = side.handshake_info().unwrap();
        assert_eq!(
            (info.group(), info.retried()),
            (NamedGroup::Secp256r1, true)
        );
        // The numbers are those of the wire.
        let told = info.negotiated;
        assert_eq!(
            (
                told.version().as_u16(),
                told.group.codepoint(),
                told.retried
            ),
            (0x0304, 23, true)
        );
        assert_eq!(
            told.cipher_suite.codepoint(),
            info.cipher_suite().codepoint()
        );
    }
}
