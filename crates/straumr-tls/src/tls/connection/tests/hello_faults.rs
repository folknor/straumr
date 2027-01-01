//! ClientHello grammar and the first fault reported on each server path.
use super::openings::{BOTH, answers, server};
use super::peer::record;
use crate::tls::codec::{
    CipherSuite as Suite, ClientHello, ExtensionType as Ty, GroupCode as Group, RawExtension,
    extension as ext, hs_type, with_len_u24,
};
use crate::tls::peek_client_hello;
use crate::tls::{
    ClientHelloInfo, ClientHelloPeeker, Connection, ContentType, Error, ExtensionRule, FormRule,
    HandshakeField as Field, HandshakeMessage as Message, ProtocolFault, ProtocolVersion, TlsLimit,
    VersionFault,
};
use FormRule as R;
use ProtocolFault as Fault;
use ProtocolVersion::{TLSv1_2, TLSv1_3};
use alloc::{vec, vec::Vec};

const X: Group = Group::X25519;
const P: Group = Group::SECP384R1;
const UNKNOWN: Ty = Ty::numbered(0xfafa);
const THIS: Message = Message::ClientHello;
/// What is reported, and the alert that has to go with it on the wire.
type Failure = (Error, u8);

/// The form of a part of the hello.
fn form(field: Field, rule: R) -> Failure {
    (THIS.field(field).breaks(rule), 50)
}

/// The form of an extension.
fn within(ty: Ty, rule: R) -> Failure {
    form(Field::Extension(ty), rule)
}

fn illegal(fault: Fault) -> Failure {
    (fault.into(), 47)
}

fn version(fault: VersionFault) -> Failure {
    (fault.into(), 70)
}

fn hello(version: ProtocolVersion) -> ClientHello {
    let (suite, fields) = if version == TLSv1_3 {
        (
            Suite::AES_128_GCM_SHA256,
            vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[X]),
                ext::client_key_shares(&[(X, vec![42; 32])]),
            ],
        )
    } else {
        (
            Suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            vec![
                ext::extended_master_secret_empty(),
                ext::supported_groups_list(&[P]),
            ],
        )
    };
    let mut extensions = vec![ext::signature_algorithms()];
    extensions.extend(fields);
    ClientHello {
        legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([7; 32]),
        session_id: Default::default(),
        cipher_suites: vec![suite],
        extensions,
    }
}

fn set(ch: &mut ClientHello, (ty, body): RawExtension) {
    if let Some(entry) = ch.extensions.iter_mut().find(|e| e.0 == ty) {
        entry.1 = body;
    } else {
        ch.extensions.push((ty, body));
    }
}

// Every input here is exactly one record. Neither peeker may decide before
// the record is complete, even when an inner vector is already invalid.
#[track_caller]
fn inspect(input: &[u8]) -> Result<Option<ClientHelloInfo>, Error> {
    let expected = peek_client_hello(input);
    let mut incremental = ClientHelloPeeker::default();
    let (last, prefix) = input.split_last().unwrap();
    assert_eq!(incremental.feed(prefix), Ok((prefix.len(), None)));
    assert_eq!(
        incremental.feed(core::slice::from_ref(last)),
        expected.clone().map(|view| (1, view))
    );
    expected
}

fn wire(ch: &ClientHello) -> Vec<u8> {
    record(ContentType::Handshake, &ch.encode())
}

// Recompute both enclosing lengths even for a deliberately short inner vector.
fn framed(body: &[u8]) -> Vec<u8> {
    let mut msg = vec![hs_type::CLIENT_HELLO];
    with_len_u24(&mut msg, |out| out.extend_from_slice(body));
    record(ContentType::Handshake, &msg)
}

fn compression(ch: &ClientHello, methods: &[u8]) -> Vec<u8> {
    record(
        ContentType::Handshake,
        &ClientHello::replace_compression(&ch.encode(), methods),
    )
}

#[track_caller]
fn refusal(mut conn: Connection, input: &[u8], (err, alert): Failure) {
    assert_eq!(conn.feed(input), Err(err), "{input:02x?}");
    assert_eq!(answers(&mut conn), [[2, alert]]);
}

#[track_caller]
fn rejects(version: ProtocolVersion, ch: &ClientHello, failure: Failure) {
    refusal(server(&[version]), &wire(ch), failure);
}

#[test]
fn selected_version_after_fragmented_offer() {
    for &version in BOTH {
        let input = wire(&hello(version));
        assert_eq!(inspect(&input), Ok(Some(ClientHelloInfo::default())));
        for versions in [BOTH, &[version][..]] {
            let mut conn = server(versions);
            for byte in &input[..input.len() - 1] {
                assert_eq!(conn.feed(core::slice::from_ref(byte)), Ok(1));
                assert!(conn.pop().is_empty());
            }
            assert_eq!(conn.feed(&input[input.len() - 1..]), Ok(1));
            assert_eq!(conn.negotiated_version(), Some(version));
            assert_eq!(conn.pop().first(), Some(&22));
        }
    }
}

#[track_caller]
fn accepts(version: ProtocolVersion, input: &[u8]) -> Connection {
    let mut conn = server(&[version]);
    assert_eq!(conn.feed(input), Ok(input.len()));
    assert_eq!(conn.pop().first(), Some(&22));
    conn
}

/// RFC 5246 §7.4.1.2 and RFC 8446 §4.1.2. Random is 32 bytes,
/// suites are whole u16s and nonempty, and compression must fit.
#[test]
fn fixed_fields_and_vectors() {
    for &v in BOTH {
        let ch = hello(v);
        let msg = ch.encode();
        let body = &msg[4..];
        let suites = 2 + 32 + 1;
        let methods = suites + 2 + 2;
        for (broken, field, rule) in [
            (body[..1].to_vec(), Field::LegacyVersion, R::Short),
            (body[..2 + 31].to_vec(), Field::Random, R::Short),
            (body[..2 + 32].to_vec(), Field::SessionId, R::Short),
            (
                [&body[..suites], &[0, 0], &body[methods..]].concat(),
                Field::CipherSuites,
                R::Empty,
            ),
            (
                [
                    &body[..suites],
                    &[0, 3],
                    &body[suites + 2..methods],
                    &[1],
                    &body[methods..],
                ]
                .concat(),
                Field::CipherSuites,
                R::CutEntry,
            ),
            (body[..methods - 1].to_vec(), Field::CipherSuites, R::Short),
            // A complete suite and all later fields are present, but
            // the declared suite vector extends past the entire hello.
            (
                [&body[..suites], &[0xff, 0xfe], &body[suites + 2..]].concat(),
                Field::CipherSuites,
                R::Short,
            ),
            (
                body[..methods + 1].to_vec(),
                Field::CompressionMethods,
                R::Short,
            ),
        ] {
            let input = framed(&broken);
            let failure = form(field, rule);
            assert_eq!(inspect(&input), Err(failure.0.clone()));
            let mut spanning = server(BOTH);
            let split = input.len() - 1;
            assert_eq!(spanning.feed(&input[..split]), Ok(split));
            assert_eq!(spanning.negotiated_version(), None);
            assert!(spanning.pop().is_empty());
            refusal(spanning, &input[split..], failure.clone());
            refusal(server(&[v]), &input, failure);
        }
    }
}

/// RFC 5246 §§7.4.1.2, 7.4.1.4 and RFC 8446 §§4.1.2, 4.2. An omitted
/// or empty block decodes identically. An encoded block and each entry
/// must fit exactly, including extensions the server does not recognize.
#[test]
fn extension_lengths() {
    for &v in BOTH {
        let mut ch = hello(v);
        ch.extensions.clear();
        let msg = ch.encode();
        let prefix = &msg[4..msg.len() - 2];
        for suffix in [&[][..], &[0, 0]] {
            let input = framed(&[prefix, suffix].concat());
            assert_eq!(inspect(&input).unwrap(), Some(Default::default()));
            let failure = if v == TLSv1_3 {
                version(VersionFault::NoTls13Offered)
            } else {
                (Error::ExtendedMasterSecretRequired, 40)
            };
            refusal(server(&[v]), &input, failure);
        }
        for (suffix, field, rule) in [
            (&[0][..], Field::Extensions, R::Short),
            // truncated block with no suffix to trip the outer check
            (&[0, 4], Field::Extensions, R::Short),
            (&[0, 4, 0xfa, 0xfa, 0], Field::Extensions, R::Short),
            (&[0, 0, 1], Field::Body, R::Trailing),
            (&[0, 1, 0xfa], Field::Extensions, R::CutEntry),
            (&[0, 3, 0xfa, 0xfa, 0], Field::Extension(UNKNOWN), R::Short),
            (
                &[0, 4, 0xfa, 0xfa, 0, 1],
                Field::Extension(UNKNOWN),
                R::Short,
            ),
        ] {
            let input = framed(&[prefix, suffix].concat());
            let failure = form(field, rule);
            assert_eq!(inspect(&input), Err(failure.0.clone()));
            let mut spanning = server(BOTH);
            let split = input.len() - 1;
            assert_eq!(spanning.feed(&input[..split]), Ok(split));
            assert_eq!(spanning.negotiated_version(), None);
            assert!(spanning.pop().is_empty());
            refusal(spanning, &input[split..], failure.clone());
            refusal(server(&[v]), &input, failure);
        }
    }
}

/// RFC 5246 §7.4.1.4 and RFC 8446 §4.2. Unknown types are also
/// unique. The local 64-entry cap precedes uniqueness, which precedes
/// checking for a suffix outside the block.
#[test]
fn duplicate_unknown_and_count() {
    let twice = illegal(Fault::Extension(THIS, UNKNOWN, ExtensionRule::Twice));
    for &v in BOTH {
        let mut ch = hello(v);
        ch.extensions.push((UNKNOWN, vec![1]));
        let duplicate = (UNKNOWN, vec![2]);
        ch.extensions.push(duplicate.clone());
        rejects(v, &ch, twice.clone());
        assert_eq!(inspect(&wire(&ch)), Err(twice.0.clone()));
        let mut msg = ch.encode();
        msg.push(0);
        refusal(server(&[v]), &framed(&msg[4..]), twice.clone());
        ch.extensions.pop();
        for i in ch.extensions.len()..64 {
            ch.extensions
                .push((Ty::numbered(0xe000 + u16::try_from(i).unwrap()), vec![]));
        }
        accepts(v, &wire(&ch));
        ch.extensions.push(duplicate);
        let over = Error::Limit(TlsLimit::Extensions);
        rejects(v, &ch, (over.clone(), 50));
        assert_eq!(inspect(&wire(&ch)), Err(over));
    }
}

/// RFC 8446 §4.2.1. Membership decides, even with repeated versions.
#[test]
fn version_membership() {
    for &v in BOTH {
        let mut ch = hello(v);
        let minor = v.as_u16().to_be_bytes()[1];
        set(
            &mut ch,
            (Ty::SUPPORTED_VERSIONS, vec![4, 3, minor, 3, minor]),
        );
        accepts(v, &wire(&ch));
        set(
            &mut ch,
            (
                Ty::SUPPORTED_VERSIONS,
                vec![2, 3, if v == TLSv1_2 { 4 } else { 3 }],
            ),
        );
        let fault = if v == TLSv1_2 {
            VersionFault::NoTls12Offered
        } else {
            VersionFault::NoTls13Offered
        };
        rejects(v, &ch, version(fault));
    }
}

/// RFC 6066 §3. A host name has at least one byte, and no type comes twice, also one
/// that is not known. The list is read to its end, whatever its first entry is. The
/// peeker and both engines agree.
#[test]
fn server_names() {
    const HOST: &[u8] = &[0, 0, 1, b'a'];
    const OTHER: &[u8] = &[9, 0, 0];
    let cut = || Err(within(Ty::SERVER_NAME, R::CutEntry));
    let empty = || Err(form(Field::HostName, R::Empty));
    let twice = || Err(illegal(Fault::DuplicateNameType));
    for &v in BOTH {
        for (entries, expected) in [
            (&[HOST][..], Ok(Some("a"))),
            (&[OTHER], Ok(None)),
            (&[OTHER, HOST, &[8, 0, 1, 7]], Ok(Some("a"))),
            (&[&[0, 0, 0]], empty()),
            (&[HOST, &[1]], cut()),
            (&[HOST, &[0, 0, 2, b'b']], cut()),
            // It is no name at all before it is one too many.
            (&[HOST, &[0, 0, 0]], empty()),
            (&[HOST, HOST], twice()),
            (&[HOST, &[0, 0, 1, b'b']], twice()),
            (&[HOST, OTHER, OTHER], twice()),
        ] {
            let list = entries.concat();
            let mut body = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
            body.extend(list);
            let mut ch = hello(v);
            set(&mut ch, (Ty::SERVER_NAME, body));
            let input = wire(&ch);
            let peeked = inspect(&input).map(|info| info.unwrap().server_name);
            match expected {
                Ok(host) => {
                    assert_eq!(peeked.unwrap().as_deref(), host);
                    assert_eq!(
                        accepts(v, &input)
                            .peer_server_name()
                            .map(crate::tls::OfferedName::as_str),
                        host
                    );
                }
                Err(failure) => {
                    assert_eq!(peeked, Err(failure.0.clone()));
                    refusal(server(&[v]), &input, failure);
                }
            }
        }
    }
}

/// RFC 6066 §3, RFC 7301 §3.1. Even with ALPN disabled, the list
/// must be nonempty and both levels must fit. Neither list permits a
/// suffix. If both fields are bad the name is told, by the peeker too, whatever their order.
#[test]
fn routing_fields() {
    for &v in BOTH {
        let sni = (Ty::SERVER_NAME, vec![0, 4, 0, 0, 1, b'a', 1]);
        let alpn = (Ty::ALPN, vec![0, 0]);
        for (fields, ty, rule) in [
            (vec![sni.clone()], Ty::SERVER_NAME, R::Trailing),
            (vec![alpn.clone()], Ty::ALPN, R::Empty),
            (vec![(Ty::ALPN, vec![0, 2, 2, b'a'])], Ty::ALPN, R::CutEntry),
            (vec![(Ty::ALPN, vec![0, 3, 1, b'a'])], Ty::ALPN, R::Short),
            (
                vec![(Ty::ALPN, vec![0, 2, 1, b'a', 1])],
                Ty::ALPN,
                R::Trailing,
            ),
            (
                vec![alpn.clone(), sni.clone()],
                Ty::SERVER_NAME,
                R::Trailing,
            ),
            (vec![sni, alpn], Ty::SERVER_NAME, R::Trailing),
        ] {
            let mut ch = hello(v);
            ch.extensions.extend(fields);
            let failure = within(ty, rule);
            assert_eq!(inspect(&wire(&ch)), Err(failure.0.clone()));
            rejects(v, &ch, failure);
        }
    }
}

/// RFC 6066 §8. Nothing follows the two OCSP vectors.
#[test]
fn ocsp_suffix() {
    for &v in BOTH {
        let mut ch = hello(v);
        set(&mut ch, (Ty::STATUS_REQUEST, vec![1, 0, 0, 0, 0, 1]));
        rejects(v, &ch, within(Ty::STATUS_REQUEST, R::Trailing));
    }
}

/// RFC 5246 §7.4.1.4.1, RFC 8422 §5.1.1 and RFC 8446 §§4.2.3,
/// 4.2.7. Lists contain whole u16s and consume the entire extension.
#[test]
fn groups_and_signatures() {
    for &v in BOTH {
        for ty in [
            Ty::SUPPORTED_GROUPS,
            Ty::SIGNATURE_ALGORITHMS,
            Ty::SIGNATURE_ALGORITHMS_CERT,
        ] {
            if v == TLSv1_2 && ty == Ty::SIGNATURE_ALGORITHMS_CERT {
                continue;
            }
            let [a, b] = if ty == Ty::SUPPORTED_GROUPS {
                (if v == TLSv1_2 { P } else { X }).codepoint().to_be_bytes()
            } else {
                [5, 3] // ecdsa_secp384r1_sha384
            };
            for (body, rule) in [
                (vec![0, 0], R::Empty),
                (vec![0, 3, a, b, 0], R::CutEntry),
                (vec![0, 4, a, b], R::Short),
                (vec![0, 2, a, b, 0], R::Trailing),
            ] {
                let mut ch = hello(v);
                set(&mut ch, (ty, body));
                rejects(v, &ch, within(ty, rule));
            }
        }
    }
}

/// RFC 5246 §7.4.1.2 and Appendix E.1 allow a higher client version
/// and extra methods alongside null. RFC 8446 §4.1.2 fixes both fields.
#[test]
fn legacy_fields() {
    for &v in BOTH {
        let mut ch = hello(v);
        let without_null = illegal(if v == TLSv1_2 {
            Fault::NoNullCompression
        } else {
            Fault::CompressionMethods
        });
        for methods in [&[][..], &[1]] {
            let input = compression(&ch, methods);
            refusal(server(&[v]), &input, without_null.clone());
        }
        let mixed = compression(&ch, &[1, 0]);
        ch.legacy_version = crate::tls::codec::VersionCode::from_u16(0x0302);
        let both = compression(&ch, &[1]);
        if v == TLSv1_2 {
            rejects(v, &ch, version(VersionFault::ClientHello));
            accepts(v, &mixed);
            ch.legacy_version = crate::tls::ProtocolVersion::TLSv1_3.into();
            accepts(v, &wire(&ch));
        } else {
            rejects(v, &ch, illegal(Fault::LegacyVersion));
            // The version comes before the compression.
            refusal(server(&[v]), &both, illegal(Fault::LegacyVersion));
            refusal(server(&[v]), &mixed, illegal(Fault::CompressionMethods));
        }
    }
}

/// RFC 7507 §3. A server supporting 1.3 refuses fallback to 1.2,
/// even before checking the legacy version.
#[test]
fn fallback() {
    let mut ch = hello(TLSv1_2);
    ch.cipher_suites.push(Suite::TLS_FALLBACK_SCSV);
    for version in [0x0303, 0x0302] {
        ch.legacy_version = crate::tls::codec::VersionCode::from_u16(version);
        refusal(server(BOTH), &wire(&ch), (Error::InappropriateFallback, 86));
    }
}

/// RFC 5246 §7.4.1.4 and RFC 8446 §4.2. The 1.2 path does not
/// apply the 1.3 body or dependency checks to these offers.
#[test]
fn ignored_in_tls12() {
    for ty in [
        Ty::KEY_SHARE,
        Ty::COOKIE,
        Ty::PADDING,
        Ty::EARLY_DATA,
        Ty::PRE_SHARED_KEY,
        Ty::PSK_KEY_EXCHANGE_MODES,
        Ty::SIGNATURE_ALGORITHMS_CERT,
        Ty::STAPLED_CRL,
    ] {
        let mut ch = hello(TLSv1_2);
        set(&mut ch, (ty, vec![1]));
        accepts(TLSv1_2, &wire(&ch));
    }
}

/// RFC 8422 §5.1.2. Point formats must fit exactly and include uncompressed.
#[test]
fn point_formats() {
    for (body, failure) in [
        (vec![2, 0], within(Ty::EC_POINT_FORMATS, R::Short)),
        (vec![1, 0, 1], within(Ty::EC_POINT_FORMATS, R::Trailing)),
        (vec![0], illegal(Fault::PointFormats(THIS))),
    ] {
        let mut ch = hello(TLSv1_2);
        set(&mut ch, (Ty::EC_POINT_FORMATS, body));
        rejects(TLSv1_2, &ch, failure);
    }
}

/// RFC 5746 §§3.2, 3.6. The initial renegotiated_connection must be
/// framed and empty, even alongside the signalling suite.
#[test]
fn renegotiation() {
    let another = Error::from(Fault::RenegotiatedConnection(THIS));
    for (body, failure) in [
        (vec![1], within(Ty::RENEGOTIATION_INFO, R::Short)),
        (vec![0, 1], within(Ty::RENEGOTIATION_INFO, R::Trailing)),
        (vec![1, 1], (another, 40)),
    ] {
        let mut ch = hello(TLSv1_2);
        set(&mut ch, (Ty::RENEGOTIATION_INFO, body));
        rejects(TLSv1_2, &ch, failure.clone());
        ch.cipher_suites.push(Suite::EMPTY_RENEGOTIATION_INFO_SCSV);
        rejects(TLSv1_2, &ch, failure);
    }
}

/// RFC 7627 §5.1. The EMS extension has no contents.
#[test]
fn extended_master_secret() {
    let mut ch = hello(TLSv1_2);
    set(&mut ch, (Ty::EXTENDED_MASTER_SECRET, vec![0]));
    rejects(
        TLSv1_2,
        &ch,
        within(Ty::EXTENDED_MASTER_SECRET, R::NotEmpty),
    );
}

/// RFC 8446 §4.2.2 forbids unsolicited cookies. RFC 7685 §3
/// requires every padding byte to be zero.
#[test]
fn cookie_and_padding() {
    for (field, fault) in [
        ((Ty::COOKIE, vec![0, 1, 1]), Fault::UnknownCookie),
        ((Ty::PADDING, vec![0, 1, 0]), Fault::PaddingContent),
    ] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, field);
        rejects(TLSv1_3, &ch, illegal(fault));
    }
    // With both it is the cookie, whatever their order.
    let mut ch = hello(TLSv1_3);
    set(&mut ch, (Ty::PADDING, vec![1]));
    set(&mut ch, (Ty::COOKIE, vec![0, 1, 1]));
    rejects(TLSv1_3, &ch, illegal(Fault::UnknownCookie));
}

/// RFC 8446 §4.2.8. Each key is nonempty and both vectors must fit.
/// Parse even the tail after an entry outside supported_groups.
#[test]
fn share_lengths() {
    for (body, rule) in [
        (vec![0, 4, 0, 29, 0, 0], R::EmptyEntry),
        (vec![0, 1, 0], R::CutEntry),
        (vec![0, 4, 0, 29, 0, 1], R::CutEntry),
        (vec![0, 1], R::Short),
        (vec![0, 0, 1], R::Trailing),
        (vec![0, 6, 0xfa, 0xfa, 0, 1, 1, 0], R::CutEntry),
    ] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, (Ty::KEY_SHARE, body));
        rejects(TLSv1_3, &ch, within(Ty::KEY_SHARE, rule));
    }
}

/// RFC 8446 §4.2.8. Repeated groups cannot license duplicate shares,
/// even for an unknown group. Unknown shares still need membership.
#[test]
fn share_membership() {
    let unknown = Group::numbered(0xfafa);
    for group in [X, unknown] {
        let mut ch = hello(TLSv1_3);
        let share = (group, vec![42; 32]);
        set(&mut ch, ext::supported_groups_list(&[group, group, X]));
        set(&mut ch, ext::client_key_shares(&[share.clone(), share]));
        rejects(TLSv1_3, &ch, illegal(Fault::DuplicateShare));
    }
    let mut ch = hello(TLSv1_3);
    set(&mut ch, ext::client_key_shares(&[(unknown, vec![1])]));
    rejects(TLSv1_3, &ch, illegal(Fault::ShareOrder));
    // The second share is both a repeated one and behind the end of the list.
    let share = (X, vec![42; 32]);
    let mut twice = hello(TLSv1_3);
    set(&mut twice, ext::client_key_shares(&[share.clone(), share]));
    rejects(TLSv1_3, &twice, illegal(Fault::DuplicateShare));
    set(&mut ch, ext::supported_groups_list(&[unknown, X]));
    accepts(TLSv1_3, &wire(&ch));
}

fn with_psk() -> ClientHello {
    let mut ch = hello(TLSv1_3);
    set(&mut ch, ext::psk_key_exchange_modes(&[1]));
    set(&mut ch, ext::client_pre_shared_key(&[(b"a", 32)]));
    ch
}

/// RFC 8446 §§4.2.9, 9.2. Even standalone modes must form a nonempty
/// vector. Only psk_ke permits omitting both groups and shares. A bad
/// certificate signature list (§4.2.3) is diagnosed first.
#[test]
fn modes_and_missing_exchange() {
    for (body, rule) in [
        (vec![0], R::Empty),
        (vec![2, 1], R::Short),
        (vec![1, 1, 1], R::Trailing),
    ] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, (Ty::PSK_KEY_EXCHANGE_MODES, body));
        rejects(TLSv1_3, &ch, within(Ty::PSK_KEY_EXCHANGE_MODES, rule));
    }
    let mut ch = with_psk();
    ch.extensions
        .retain(|e| !matches!(e.0, Ty::KEY_SHARE | Ty::SUPPORTED_GROUPS));
    let without = (Fault::NoKeyExchange.into(), 109);
    rejects(TLSv1_3, &ch, without);
    ch.extensions
        .insert(0, (Ty::SIGNATURE_ALGORITHMS_CERT, vec![0, 0]));
    rejects(
        TLSv1_3,
        &ch,
        within(Ty::SIGNATURE_ALGORITHMS_CERT, R::Empty),
    );
}

/// RFC 8446 §4.2.11. An age occupies four bytes. The binder list
/// must be nonempty and binder syntax precedes count agreement.
#[test]
fn identities_and_binders() {
    let one = ext::client_pre_shared_key(&[(b"a", 32)]).1;
    let two = ext::client_pre_shared_key(&[(b"a", 32), (b"b", 31)]).1;
    let empty = ext::mixed_psk_lists(&one, &[0, 0, 0, 0]);
    let extra = ext::mixed_psk_lists(&one, &two);
    // One identity with just three age bytes, followed by a complete binder.
    let age = ext::mixed_psk_lists(&[0, 6, 0, 1, b'a', 0, 0, 0], &one);
    for (body, field, rule) in [
        (empty, Field::PskBinders, R::Empty),
        (age, Field::PskIdentities, R::CutEntry),
        (extra, Field::PskBinder, R::TooShort),
    ] {
        let mut ch = with_psk();
        set(&mut ch, (Ty::PRE_SHARED_KEY, body));
        rejects(TLSv1_3, &ch, form(field, rule));
    }
}

/// RFC 8446 §§4.2.1, 4.2.11. Selection reads versions before
/// record-major and PSK checks. The pinned engines check compression
/// (RFC 5246 §7.4.1.2) or PSK placement first.
#[test]
fn version_precedence() {
    let bad = (Ty::SUPPORTED_VERSIONS, vec![3, 3, 4, 0]);
    let cut = within(Ty::SUPPORTED_VERSIONS, R::CutEntry);
    let mut ch = with_psk();
    set(&mut ch, bad.clone());
    set(&mut ch, (Ty::PADDING, vec![0]));
    rejects(TLSv1_3, &ch, illegal(Fault::PskOrder));
    refusal(server(BOTH), &wire(&ch), cut.clone());
    let mut ch = hello(TLSv1_2);
    set(&mut ch, bad);
    let mut input = wire(&ch);
    input[1] = 2;
    refusal(server(BOTH), &input, cut.clone());
    let input = compression(&ch, &[1]);
    let without_null = illegal(Fault::NoNullCompression);
    refusal(server(&[TLSv1_2]), &input, without_null);
    refusal(server(BOTH), &input, cut);
}

// Start with the proposed answer. Withhold only its X25519 share on
// the first flight so that every other edit is explicit in the test.
fn retry(answer: &ClientHello) -> Connection {
    let mut first = answer.clone();
    set(&mut first, ext::client_key_shares::<Group>(&[]));
    let mut conn = server(&[TLSv1_3]);
    conn.feed(&wire(&first)).unwrap();
    let reply = conn.pop();
    // Record header, handshake header, legacy version, then HRR random.
    assert_eq!(&reply[11..43], &crate::tls::codec::HRR_RANDOM.0);
    conn
}

/// RFC 8446 §§4.1.2, 4.1.4. Legacy version, random, session ID and
/// ordered suites stay fixed. Compression must still be exactly [0].
#[test]
fn retry_prefix() {
    let mut answer = hello(TLSv1_3);
    answer.cipher_suites.push(Suite::AES_256_GCM_SHA384);
    type Change = fn(&mut ClientHello);
    let changes: [(Change, Field); 4] = [
        (
            |ch| ch.legacy_version = crate::tls::codec::VersionCode::from_u16(0x0302),
            Field::LegacyVersion,
        ),
        (|ch| ch.random.0[0] ^= 1, Field::Random),
        (
            |ch| ch.session_id = crate::tls::codec::SessionId::of(alloc::vec![1]),
            Field::SessionId,
        ),
        (|ch| ch.cipher_suites.reverse(), Field::CipherSuites),
    ];
    for (change, field) in changes {
        let mut changed = answer.clone();
        change(&mut changed);
        let failure = illegal(Fault::RetryChanged(field));
        refusal(retry(&answer), &wire(&changed), failure);
    }
    let input = compression(&answer, &[0, 1]);
    refusal(retry(&answer), &input, illegal(Fault::CompressionMethods));
}

/// RFC 8446 §§4.1.4, 4.2.2, 4.2.10. No cookie was requested.
/// Neither retained nor newly added early_data may accompany CH2.
#[test]
fn retry_cookie_and_early_data() {
    let answer = with_psk();
    for (field, fault) in [
        ((Ty::COOKIE, vec![0, 1, 1]), Fault::UnknownCookie),
        ((Ty::EARLY_DATA, vec![]), Fault::RetryEarlyData),
    ] {
        let mut changed = answer.clone();
        changed.extensions.insert(0, field);
        refusal(retry(&answer), &wire(&changed), illegal(fault));
    }
    let mut early = answer;
    early.extensions.insert(0, (Ty::EARLY_DATA, vec![]));
    refusal(retry(&early), &wire(&early), illegal(Fault::RetryEarlyData));
    // What the first hello fixed is compared before that.
    let conn = retry(&early);
    early.random.0[0] ^= 1;
    let changed = Fault::RetryChanged(Field::Random);
    refusal(conn, &wire(&early), illegal(changed));
}

/// RFC 8446 §§4.1.4, 4.2.11. A retained identity keeps its binder
/// length. With the sole SHA-256 suite, only the 48-byte offer may go.
#[test]
fn retry_binders() {
    let mut answer = with_psk();
    let conn = retry(&answer);
    set(&mut answer, ext::client_pre_shared_key(&[(b"a", 48)]));
    let lost = illegal(Fault::RetryPskLost);
    refusal(conn, &wire(&answer), lost.clone());

    set(
        &mut answer,
        ext::client_pre_shared_key(&[(b"a", 48), (b"b", 32)]),
    );
    let mut changed = answer.clone();
    set(&mut changed, ext::client_pre_shared_key(&[(b"a", 48)]));
    refusal(retry(&answer), &wire(&changed), lost);
    let mut kept = ext::client_pre_shared_key(&[(b"b", 32)]);
    kept.1[8] = 1; // last age byte
    *kept.1.last_mut().unwrap() = 1;
    set(&mut changed, kept);
    let mut conn = retry(&answer);
    conn.feed(&wire(&changed)).unwrap();
    assert_eq!(
        conn.negotiated_group(),
        Some(crate::tls::NamedGroup::X25519)
    );
}

/// RFC 8446 §§4.1.4, 4.2.8, 4.2.11. On retry the requested share
/// precedes PSK syntax, which precedes the PSK-last check. On CH1
/// placement wins. Raw equality precedes parsing changed versions.
#[test]
fn retry_precedence() {
    let answer = with_psk();
    let mut changed = answer.clone();
    set(&mut changed, (Ty::PADDING, vec![0]));
    refusal(retry(&answer), &wire(&changed), illegal(Fault::PskOrder));
    let bad = ext::client_pre_shared_key(&[(b"a", 31)]);
    set(&mut changed, bad.clone());
    let short = form(Field::PskBinder, R::TooShort);
    refusal(retry(&answer), &wire(&changed), short);
    rejects(TLSv1_3, &changed, illegal(Fault::PskOrder));

    // An unsolicited cookie (§4.2.2) is checked even before binders.
    // Otherwise snapshot equality could mask a lost cookie check.
    let mut cookie = answer.clone();
    cookie.extensions.insert(0, (Ty::COOKIE, vec![0, 1, 1]));
    set(&mut cookie, bad.clone());
    refusal(
        retry(&answer),
        &wire(&cookie),
        illegal(Fault::UnknownCookie),
    );

    let mut missing = answer.clone();
    missing.extensions.retain(|e| e.0 != Ty::KEY_SHARE);
    set(&mut missing, bad);
    let share = Fault::Extension(THIS, Ty::KEY_SHARE, ExtensionRule::Missing);
    refusal(retry(&answer), &wire(&missing), (share.into(), 109));

    let mut versions = answer.clone();
    set(&mut versions, (Ty::SUPPORTED_VERSIONS, vec![3, 3, 4, 0]));
    let changed = Field::Extension(Ty::SUPPORTED_VERSIONS);
    refusal(
        retry(&answer),
        &wire(&versions),
        illegal(Fault::RetryChanged(changed)),
    );
}
