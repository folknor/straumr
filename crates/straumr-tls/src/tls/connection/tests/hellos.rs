//! What a client says first: the same for every server, and nothing that it did not choose.
use super::*;
use crate::tls::crypto::default_suites;

/// The hello of a client that connects to `name`.
fn hello_to(name: &str, versions: &[ProtocolVersion]) -> ClientHello {
    let config = client_offering(versions, RootCertStore::new()).server_name(name);
    let mut client = Peer::client(config);
    assert!(!client.is_handshake_complete());
    let wire = client.pop();
    assert_eq!(record_count(&wire), 1);
    client_hello(&wire)
}

fn default_offer(version: ProtocolVersion) -> Vec<CipherSuite> {
    let suites = default_suites(version);
    suites.iter().map(|suite| suite.id.wire()).collect()
}

#[test]
fn client_hello_is_well_formed() {
    let hello = hello_to("example.com", &[V13]);
    assert_eq!(hello.cipher_suites.len(), 3);
    assert_eq!(hello.cipher_suites, default_offer(V13));
    assert!(hello.session_id.is_empty());
    let find = |ty| ext::find(&hello.extensions, ty);
    for ty in [
        ExtensionType::SERVER_NAME,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionType::KEY_SHARE,
    ] {
        assert!(find(ty).is_some(), "{ty:?}");
    }
    // X25519 and P-256 are offered but not shared.
    let groups = find(ExtensionType::SUPPORTED_GROUPS).unwrap();
    assert_eq!(
        ext::parse_supported_groups(groups, Message::ClientHello).unwrap(),
        [
            GroupCode::X25519MLKEM768,
            GroupCode::SECP384R1MLKEM1024,
            GroupCode::SECP384R1,
            GroupCode::X25519,
            GroupCode::SECP256R1
        ]
    );
    let shares = ext::parse_client_key_shares(find(ExtensionType::KEY_SHARE).unwrap()).unwrap();
    let shared: Vec<_> = shares.iter().map(|(group, _)| *group).collect();
    assert_eq!(shared, [GroupCode::X25519MLKEM768, GroupCode::SECP384R1]);
}

/// The hello for TLS 1.2 alone has our six ECDHE-AEAD suites and the required extensions.
#[test]
fn client12_build_client_hello() {
    let hello = hello_to("example.com", &[V12]);
    // Six suites, in the default order of this CPU.
    assert_eq!(hello.cipher_suites.len(), 6);
    assert_eq!(hello.cipher_suites, default_offer(V12));
    assert!(hello.session_id.is_empty());
    let find = |ty| ext::find(&hello.extensions, ty);
    for ty in [
        ExtensionType::SERVER_NAME,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionType::EC_POINT_FORMATS,
    ] {
        assert!(find(ty).is_some(), "{ty:?}");
    }
    // An empty inner vector, and nothing (RFC 7627 §5.1).
    assert_eq!(find(ExtensionType::RENEGOTIATION_INFO), Some(&[0][..]));
    assert_eq!(find(ExtensionType::EXTENDED_MASTER_SECRET), Some(&[][..]));
    // It does not know of versions.
    assert_eq!(find(ExtensionType::SUPPORTED_VERSIONS), None);
}

const EVERY_OFFER: [&[ProtocolVersion]; 3] = [&[V13], &[V13, V12], &[V12]];

/// No hello asks for tickets or offers a PSK, and those with TLS 1.2 in them
/// leave out its `session_ticket` as well.
#[test]
fn client_hellos_ask_for_no_tickets() {
    for versions in EVERY_OFFER {
        let hello = hello_to("example.com", versions);
        assert!(hello.session_id.is_empty());
        for ty in [
            ExtensionType::PSK_KEY_EXCHANGE_MODES,
            ExtensionType::PRE_SHARED_KEY,
            ExtensionType::EARLY_DATA,
            ExtensionType::SESSION_TICKET,
            ExtensionType::SERVER_CERTIFICATE_TYPE,
            ExtensionType::CLIENT_CERTIFICATE_TYPE,
        ] {
            assert!(ext::find(&hello.extensions, ty).is_none(), "{ty:?}");
        }
    }
}

/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName." Connecting by IP omits `server_name` whatever the versions;
/// a DNS name still sends it.
#[test]
fn client_hello_omits_sni_for_ip_literals() {
    for versions in EVERY_OFFER {
        for (name, sni) in [
            ("example.com", true),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
            ("::ffff:192.0.2.1", false),
        ] {
            let hello = hello_to(name, versions);
            let named = ext::find(&hello.extensions, ExtensionType::SERVER_NAME).is_some();
            assert_eq!(named, sni, "{name} {versions:?}");
        }
    }
}
