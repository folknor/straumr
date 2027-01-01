use straumr_test_tls::staples::{Chain, INPUTS};
use straumr_test_wire::replay::Replay;

#[test]
fn openssl_staples_for_the_whole_chain() {
    let mut replay = Replay::open(include_bytes!("../testdata/staples.wire"), INPUTS).unwrap();
    Chain::new(None).check(&mut replay);
    replay.finish().unwrap();
}

// The same suite numbers as the live matrix. The two local policies agree
// on P-384, while only the live peer can force a particular RSA scheme.
use straumr_crypto::{ec::CurveId, hash::HashId, mldsa::ParameterSet};
use straumr_test_tls::{KeyKind, identity_with, party};
use straumr_tls::tls::{
    ClientConfig, ClientPolicy, Identity, NamedGroup, PrivateAuthentication, PrivateExchange,
    ProtocolVersion::{TLSv1_2, TLSv1_3},
    RootTrust, ServerConfig, ServerPolicy, SupportedCipherSuite,
};

fn mutual(code: u16, kind: KeyKind, group: NamedGroup, retry: bool) {
    let suite = SupportedCipherSuite::from_codepoint(code).unwrap();
    let version = if code >> 8 == 0x13 { TLSv1_3 } else { TLSv1_2 };
    let (key, cert, _, roots) =
        identity_with(kind, &mut straumr_test_crypto::drbg(b"mutual", b"identity"));
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    let (mut client, server) = if matches!(kind, KeyKind::MlDsa(_)) {
        let exchange = match group {
            NamedGroup::Secp384r1MlKem1024 => PrivateExchange::Secp384r1MlKem1024,
            NamedGroup::X25519MlKem768 => PrivateExchange::X25519MlKem768,
            _ => unreachable!(),
        };
        let auth = PrivateAuthentication::MlDsa;
        (
            ClientPolicy::private_with(exchange, auth),
            ServerPolicy::private_with(exchange, auth),
        )
    } else {
        (ClientPolicy::public(), ServerPolicy::public())
    };
    if retry {
        client = client.first_shares(&[]);
    }
    // In 1.2 the certificate's curve must also appear in the client's groups.
    let groups = if version == TLSv1_2 && kind == KeyKind::Ec(CurveId::P256) {
        &[group, NamedGroup::Secp256r1][..]
    } else {
        &[group][..]
    };
    let client = ClientConfig::builder(
        client
            .versions(&[version])
            .cipher_suites(&[suite])
            .key_exchange_groups(groups),
        RootTrust::new(roots.clone())
            .unwrap()
            .verification_time(party::now()),
    )
    .alpn(vec![b"http/1.1".to_vec()])
    .rng(party::entropy(b"mutual", b"client"))
    .server_name("localhost")
    .identity(identity.clone())
    .build()
    .unwrap();
    let server = party::asking(
        ServerConfig::builder(
            server
                .versions(&[version])
                .cipher_suites(&[suite])
                .key_exchange_groups(&[group]),
            identity,
        )
        .rng(party::entropy(b"mutual", b"server"))
        .alpn(vec![b"http/1.1".to_vec()]),
        &roots,
    );
    let (mut client, mut server) = party::connect(&client, &server);
    for end in [&client, &server] {
        assert_eq!(end.peer_certificates().unwrap().leaf(), cert.to_der());
        assert_eq!(end.hello_retry_request_used(), retry);
        assert_eq!(end.negotiated_group(), Some(group));
        assert_eq!(end.negotiated_version(), Some(version));
        assert_eq!(end.negotiated_cipher_suite(), Some(suite));
        assert_eq!(end.alpn_selected(), Some(&b"http/1.1"[..]));
        assert_eq!(
            end.extended_master_secret(),
            (version == TLSv1_2).then_some(true)
        );
    }
    client.send(b"ping").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"ping");
    server.send(b"gnip").unwrap();
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"gnip");
}

#[test]
fn mutual_authentication_on_every_suite() {
    for (keys, codes) in [
        (
            &[
                KeyKind::Rsa,
                KeyKind::Pss(HashId::Sha256),
                KeyKind::Pss(HashId::Sha384),
                KeyKind::Pss(HashId::Sha512),
            ][..],
            [0xc02f, 0xc030, 0xcca8],
        ),
        (
            &[KeyKind::Ec(CurveId::P256), KeyKind::Ec(CurveId::P384)][..],
            [0xc02b, 0xc02c, 0xcca9],
        ),
    ] {
        for &key in keys {
            for code in codes {
                mutual(code, key, NamedGroup::Secp384r1, false);
            }
            for code in [0x1301, 0x1302, 0x1303] {
                mutual(code, key, NamedGroup::Secp384r1, true);
                mutual(code, key, NamedGroup::X25519MlKem768, false);
            }
        }
    }
}

#[test]
fn mutual_mldsa_with_either_hybrid() {
    for set in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ] {
        for retry in [false, true] {
            mutual(
                0x1302,
                KeyKind::MlDsa(set),
                NamedGroup::Secp384r1MlKem1024,
                retry,
            );
            mutual(
                0x1301,
                KeyKind::MlDsa(set),
                NamedGroup::X25519MlKem768,
                retry,
            );
        }
    }
}
