use super::*;

/// mTLS with an **external client** key: the client's `CertificateVerify`
/// is produced out-of-band via the suspend/resume API, and the server (which
/// requires and verifies client auth) completes the handshake - proving the
/// externally-produced client signature verified.
#[test]
fn client_mtls_external_signing_round_trips() {
    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (server_key, server_leaf) = ecdsa_identity(b"mtls-server", "srv.example");
    let (client_key, client_leaf) = ecdsa_identity(b"mtls-client", "cli.example");

    // Server: inline identity; requires + verifies client auth against the
    // client's self-signed cert as trust anchor.
    let mut roots = crate::tls::RootCertStore::new();
    roots.add_der(client_leaf.clone()).unwrap();
    let server_cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![server_leaf],
            crate::tls::SigningKey::Ecdsa(server_key),
        )
        .unwrap(),
    )
    .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
    .client_auth(crate::tls::ClientAuth::new(roots, true))
    .build()
    .unwrap();

    // Client: external identity; does not verify the server here.
    let client_cfg = ClientConfig::builder(ClientPolicy::public())
        .policy(|p| p.between(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3))
        .verify_certificates(false)
        .server_name("srv.example")
        .identity(
            Identity::new(
                alloc::vec![client_leaf],
                crate::tls::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .unwrap(),
        )
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            let out = server.pop().unwrap();
            if out.is_empty() {
                break;
            }
            client.feed(&out).unwrap();
        }
        // The client suspends to sign its own CertificateVerify.
        if let Some(req) = client.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = client_key.sign::<Sha256>(&req.message).unwrap().to_der();
            client.provide_signature(sig).unwrap();
            signed = true;
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        signed,
        "the client must have requested an external signature"
    );
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "external-signed client mTLS handshake must complete and verify"
    );
}
