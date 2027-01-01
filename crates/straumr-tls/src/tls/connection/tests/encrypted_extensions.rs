//! What a client of TLS 1.3 makes of the EncryptedExtensions.
use super::*;
use crate::tls::TlsLimit;

const EE: Message = Message::EncryptedExtensions;

/// The client has the ServerHello, and then hears this message.
fn hears_raw(config: ClientTargetBuilder, body: &[u8]) -> (Peer, Result<(), Error>) {
    let mut ends = answered(config, rsa_server(V13).0);
    ends.hear_through(hs_type::SERVER_HELLO).unwrap();
    let result = ends.say(&message(hs_type::ENCRYPTED_EXTENSIONS, body));
    (ends.client, result)
}

fn hears(
    config: ClientTargetBuilder,
    extensions: &[codec::RawExtension],
) -> (Peer, Result<(), Error>) {
    hears_raw(config, &extension_block(extensions))
}

fn plain() -> ClientTargetBuilder {
    client_of(V13, RootCertStore::new())
}

fn fault(ty: ExtensionType, rule: ExtensionRule) -> Result<(), Error> {
    Err(ProtocolFault::Extension(EE, ty, rule).into())
}

#[test]
fn alpn_is_unsettled_when_encrypted_extensions_are_refused() {
    // ALPN selects h2, but the SNI acknowledgement must be empty.
    let said = [
        ext::alpn_protocols(&[b"h2"]),
        (ExtensionType::SERVER_NAME, alloc::vec![0]),
    ];
    let (client, result) = hears(plain().alpn(names(&[b"h2"])), &said);
    let name = EE.extension(ExtensionType::SERVER_NAME);
    assert_eq!(result, Err(name.breaks(FormRule::NotEmpty)));
    assert_eq!(client.alpn_selected(), None);
}

/// RFC 8446 §4.2: a TLS 1.3 handshake message must not contain two
/// extensions with the same type. The one here was offered, so that nothing but the repetition
/// is wrong with it.
#[test]
fn client_rejects_duplicate_ee_extension() {
    let alpn = ext::alpn_protocols(&[b"h2"]);
    let (_, result) = hears(plain().alpn(names(&[b"h2"])), &[alpn.clone(), alpn]);
    assert_eq!(result, fault(ExtensionType::ALPN, ExtensionRule::Twice));
}

/// RFC 8446 §4.3.1: EncryptedExtensions is exactly one
/// extensions vector; bytes after it are a malformed message.
#[test]
fn client_rejects_trailing_bytes_after_ee_extensions() {
    let whole = EE.field(Field::Body);
    let (_, result) = hears_raw(plain(), &[0, 0, 0xff]);
    assert_eq!(result, Err(whole.breaks(FormRule::Trailing)));
    // Control: the same message without the stray byte.
    hears_raw(plain(), &[0, 0]).1.unwrap();
}

/// The number of extensions is capped so that the linear search for repeated ones cannot be
/// driven quadratic by an attacker stuffing tens of thousands of (distinct, otherwise-ignored)
/// extensions into the message. The over-limit case is rejected as our limit; exactly as many
/// as that are looked at, and then refused for what they are (RFC 8446 §4.2).
#[test]
fn client_caps_ee_extension_count() {
    let most = u16::try_from(crate::tls::limits::MAX_EXTENSIONS.max()).unwrap();
    let many = |n: u16| -> Vec<codec::RawExtension> {
        let ty = |i| ExtensionType::numbered(0x1a1a + i);
        (0..n).map(|i| (ty(i), Vec::new())).collect()
    };
    let unasked = fault(ExtensionType::numbered(0x1a1a), ExtensionRule::Unasked);
    assert_eq!(hears(plain(), &many(most)).1, unasked);
    let over = Err(Error::Limit(TlsLimit::Extensions));
    assert_eq!(hears(plain(), &many(most + 1)).1, over);
}

/// RFC 8446 §4.2: a server MUST NOT answer with an extension the client
/// did not offer, and the client MUST abort with `unsupported_extension`
/// when it does. That is decided by what this ClientHello actually offered.
#[test]
fn client_rejects_unsolicited_extensions() {
    use ExtensionRule::{Misplaced, Unasked};
    for (ty, body) in [
        (ExtensionType::numbered(0x0039), alloc::vec![0; 4]),
        (ExtensionType::numbered(0x0001), alloc::vec![1]), // max_fragment_length
        ext::alpn_protocols(&[b"h2"]),
        (ExtensionType::EARLY_DATA, Vec::new()),
        (ExtensionType::SERVER_CERTIFICATE_TYPE, alloc::vec![2]),
        (ExtensionType::CLIENT_CERTIFICATE_TYPE, alloc::vec![0]),
    ] {
        let (_, result) = hears(plain(), &[(ty, body)]);
        assert_eq!(result, fault(ty, Unasked));
    }
    // Offered, but without a place in the message, or malformed there.
    let form = |ty, rule| Err(EE.extension(ty).breaks(rule));
    for (ty, body, expected) in [
        (
            ExtensionType::KEY_SHARE,
            alloc::vec![0u8, 29],
            fault(ExtensionType::KEY_SHARE, Misplaced),
        ),
        (
            ExtensionType::SERVER_NAME,
            alloc::vec![0],
            form(ExtensionType::SERVER_NAME, FormRule::NotEmpty),
        ),
        (
            ExtensionType::SUPPORTED_GROUPS,
            alloc::vec![0, 3, 0, 29],
            form(ExtensionType::SUPPORTED_GROUPS, FormRule::Short),
        ),
    ] {
        assert_eq!(hears(plain(), &[(ty, body)]).1, expected, "{ty:?}");
    }
    // Whether all of them may be there comes before what is in any.
    let both = [
        (ExtensionType::SERVER_NAME, alloc::vec![0]),
        (ExtensionType::EARLY_DATA, Vec::new()),
    ];
    let early = fault(ExtensionType::EARLY_DATA, Unasked);
    assert_eq!(hears(plain(), &both).1, early);
    // Control: an offered extension is accepted.
    let groups = ext::supported_groups_list(&[GroupCode::X25519]);
    hears(plain(), &[groups]).1.unwrap();
}

/// RFC 6066 §3: an IP-literal reference identity never goes out as SNI,
/// so a server acknowledging `server_name` is answering an extension the client did not send.
#[test]
fn client_rejects_sni_ack_when_connecting_by_ip() {
    let taken = (ExtensionType::SERVER_NAME, Vec::new());
    let unasked = fault(ExtensionType::SERVER_NAME, ExtensionRule::Unasked);
    for (name, expected) in [
        ("example.com", Ok(())),
        ("192.0.2.1", unasked.clone()),
        ("2001:db8::1", unasked),
    ] {
        let config = plain().server_name(name);
        let taken = core::slice::from_ref(&taken);
        assert_eq!(hears(config, taken).1, expected, "{name}");
    }
}
