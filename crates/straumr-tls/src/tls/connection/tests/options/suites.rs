use super::*;
use crate::tls::{Mismatch, SupportedCipherSuite};

const TLS13_AES_128: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
const TLS13_AES_256: SupportedCipherSuite = SupportedCipherSuite::Aes256GcmSha384;
const TLS13_CHACHA20: SupportedCipherSuite = SupportedCipherSuite::ChaCha20Poly1305Sha256;
const ECDSA_AES_128: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes128GcmSha256;
const ECDSA_AES_256: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaAes256GcmSha384;
const ECDSA_CHACHA20: SupportedCipherSuite = SupportedCipherSuite::EcdheEcdsaChaCha20Poly1305Sha256;

/// Runs one handshake between `server_cfg` and `client_cfg` and returns
/// the suite both sides agreed on, or the server's error.
#[expect(
    clippy::unwrap_in_result,
    reason = "The fixture client must construct before negotiation can be checked"
)]
fn negotiate(
    server_cfg: &ServerConfig,
    client_cfg: &crate::tls::ClientTarget,
) -> Result<SupportedCipherSuite, Error> {
    let mut client = Connection::client(client_cfg).unwrap();
    let mut server = Connection::server(server_cfg);
    let out = run(&mut client, &mut server);
    out.server?;
    out.client.unwrap();
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    let suite = server.negotiated_cipher_suite().unwrap();
    assert_eq!(client.negotiated_cipher_suite(), Some(suite));
    Ok(suite)
}

/// TLS 1.3 and TLS 1.2 servers prefer their own cipher order by default.
/// `ServerPolicy::follow_client_cipher_order` selects the client's order
/// (OpenSSL's default, PHP's `honor_cipher_order = false`).
#[test]
fn server_can_follow_the_client_cipher_order() {
    let (chain, key) = ecdsa_identity();
    for (v, server_list, client_list) in [
        (
            ProtocolVersion::TLSv1_3,
            &[TLS13_AES_128, TLS13_AES_256, TLS13_CHACHA20][..],
            &[TLS13_AES_256, TLS13_CHACHA20, TLS13_AES_128][..],
        ),
        (
            ProtocolVersion::TLSv1_2,
            &[ECDSA_AES_128, ECDSA_AES_256, ECDSA_CHACHA20][..],
            &[ECDSA_AES_256, ECDSA_CHACHA20, ECDSA_AES_128][..],
        ),
    ] {
        let client_cfg = unverifying_client(v, v)
            .policy(|p| p.cipher_suites(client_list))
            .build()
            .unwrap();
        for (server_order, expect) in [(true, server_list[0]), (false, client_list[0])] {
            // With an explicit server list...
            let server_cfg = server_builder(v, v, chain.clone(), key.clone())
                .policy(|p| p.cipher_suites(server_list))
                .policy(|p| {
                    if server_order {
                        p
                    } else {
                        p.follow_client_cipher_order()
                    }
                })
                .build()
                .unwrap();
            assert_eq!(
                negotiate(&server_cfg, &client_cfg).unwrap(),
                expect,
                "{v:?} server_order={server_order}"
            );
        }
        // ...and with the engine's built-in order: the client's first choice
        // wins once the server follows the client.
        let server_cfg = server_builder(v, v, chain.clone(), key.clone())
            .policy(ServerPolicy::follow_client_cipher_order)
            .build()
            .unwrap();
        assert_eq!(negotiate(&server_cfg, &client_cfg).unwrap(), client_list[0]);
    }
    assert!(!ServerPolicy::default().follows_client_order());
}

/// The same switch through a version-spanning server (the deferred engine
/// that picks TLS 1.2 or 1.3 from the ClientHello).
#[test]
fn auto_server_follows_the_client_cipher_order() {
    let (chain, key) = ecdsa_identity();
    let server_cfg = server_builder(
        ProtocolVersion::TLSv1_2,
        ProtocolVersion::TLSv1_3,
        chain,
        key,
    )
    .policy(ServerPolicy::follow_client_cipher_order)
    .build()
    .unwrap();
    for (v, client_list) in [
        (
            ProtocolVersion::TLSv1_3,
            &[TLS13_CHACHA20, TLS13_AES_128][..],
        ),
        (
            ProtocolVersion::TLSv1_2,
            &[ECDSA_CHACHA20, ECDSA_AES_128][..],
        ),
    ] {
        let client_cfg = unverifying_client(v, v)
            .policy(|p| p.cipher_suites(client_list))
            .build()
            .unwrap();
        assert_eq!(negotiate(&server_cfg, &client_cfg).unwrap(), client_list[0]);
    }
}

/// The policy's cipher suites restrict the TLS 1.2 server too. It used
/// to ignore that restriction and negotiate AES-128-GCM with a client
/// offering both suites even when configured for AES-256-GCM only.
#[test]
fn tls12_server_honours_cipher_suites_restriction() {
    let (chain, key) = ecdsa_identity();
    let v = ProtocolVersion::TLSv1_2;
    let server_cfg = server_builder(v, v, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[ECDSA_AES_256]))
        .build()
        .unwrap();

    let both = unverifying_client(v, v)
        .policy(|p| p.cipher_suites(&[ECDSA_AES_128, ECDSA_AES_256]))
        .build()
        .unwrap();
    assert_eq!(negotiate(&server_cfg, &both).unwrap(), ECDSA_AES_256);

    // A client offering only an excluded suite is refused, and told so.
    let excluded = unverifying_client(v, v)
        .policy(|p| p.cipher_suites(&[ECDSA_AES_128]))
        .build()
        .unwrap();
    let mut client = Connection::client(&excluded).unwrap();
    let mut server = Connection::server(&server_cfg);
    let out = run(&mut client, &mut server);
    assert_eq!(
        out.server,
        Err(Error::NothingInCommon(Mismatch::CipherSuite))
    );
    // All that the client knows is the alert and what it had offered.
    let Err(Error::OfferRefused(refusal)) = out.client else {
        panic!("{:?}", out.client)
    };
    assert_eq!(refusal.alert(), AlertDescription::HandshakeFailure);
    assert_eq!(refusal.offer(), excluded.offer());
    assert_eq!(refusal.after_retry(), None);

    // Fail closed: a list naming no suite this engine implements.
    let tls13_only = server_builder(v, v, chain, key)
        .policy(|p| p.cipher_suites(&[TLS13_AES_128]))
        .build();
    assert_eq!(
        tls13_only.err(),
        Some(crate::tls::ConfigError::NoUsableCipherSuites)
    );
}

/// A version-spanning server whose suite list covers only one version
/// negotiates that version - without a TLS 1.3 downgrade sentinel when the
/// list has no TLS 1.3 suite, which a 1.3-capable client would otherwise
/// abort on - and a list covering neither fails at construction.
#[test]
fn version_spanning_server_follows_its_suite_list() {
    let (chain, key) = ecdsa_identity();
    let (lo, hi) = (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3);
    let default_client = unverifying_client(lo, hi).build().unwrap();

    let only12 = server_builder(lo, hi, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[ECDSA_AES_256]))
        .build()
        .unwrap();
    assert_eq!(only12.versions(), &[lo]);
    assert_eq!(only12.cipher_suites().collect::<Vec<_>>(), [ECDSA_AES_256]);
    assert!(
        only12
            .key_exchange_groups()
            .iter()
            .all(|g| g.tls12().is_some())
    );
    assert!(only12.requires_extended_master_secret());
    let mut client = Connection::client(&default_client).unwrap();
    let mut server = Connection::server(&only12);
    let out = run(&mut client, &mut server);
    out.client.unwrap();
    out.server.unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_cipher_suite(), Some(ECDSA_AES_256));

    let only13 = server_builder(lo, hi, chain.clone(), key.clone())
        .policy(|p| p.cipher_suites(&[TLS13_AES_256]))
        .build()
        .unwrap();
    assert_eq!(only13.versions(), &[hi]);
    assert_eq!(only13.cipher_suites().collect::<Vec<_>>(), [TLS13_AES_256]);
    assert_eq!(negotiate(&only13, &default_client).unwrap(), TLS13_AES_256);
    let client12 = unverifying_client(lo, lo).build().unwrap();
    assert!(negotiate(&only13, &client12).is_err());

    let neither = server_builder(lo, hi, chain, key)
        .policy(|p| p.cipher_suites(&[]))
        .build();
    assert_eq!(
        neither.err(),
        Some(crate::tls::ConfigError::NoUsableCipherSuites)
    );
}
