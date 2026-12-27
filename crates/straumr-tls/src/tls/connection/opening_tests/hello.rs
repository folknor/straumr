//! ClientHello grammar and the first fault reported on each server path.
use super::*;
use crate::tls::codec::{
    CipherSuite as Suite, ClientHello, ExtensionType as Ty, NamedGroup as Group, RawExtension,
    extension as ext, hs_type, with_len_u24,
};
use crate::tls::peek_client_hello;

const X: Group = Group::X25519;
const P: Group = Group::SECP384R1;
const UNKNOWN: Ty = Ty(0xfafa);
type Failure = (Error, A);
const DECODE: Failure = (Error::Decode, A::DecodeError);
const ILLEGAL: Failure = (Error::IllegalParameter, A::IllegalParameter);
const VERSION: Failure = (Error::UnsupportedVersion, A::ProtocolVersion);
const MISSING: Failure = (Error::MissingExtension, A::MissingExtension);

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
        legacy_version: 0x0303,
        random: [7; 32],
        session_id: Vec::new(),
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
    assert_eq!(answers(&mut conn), [[2, alert.as_u8()]]);
}

#[track_caller]
fn rejects(version: ProtocolVersion, ch: &ClientHello, failure: Failure) {
    refusal(server(&[version]), &wire(ch), failure);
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
        for broken in [
            body[..2 + 31].to_vec(),
            [&body[..suites], &[0, 0], &body[methods..]].concat(),
            [
                &body[..suites],
                &[0, 3],
                &body[suites + 2..methods],
                &[1],
                &body[methods..],
            ]
            .concat(),
            body[..methods - 1].to_vec(),
            // A complete suite and all later fields are present, but
            // the declared suite vector extends past the entire hello.
            [&body[..suites], &[0xff, 0xfe], &body[suites + 2..]].concat(),
            body[..methods + 1].to_vec(),
        ] {
            let input = framed(&broken);
            refusal(server(&[v]), &input, DECODE);
            assert_eq!(peek_client_hello(&input), Err(Error::Decode));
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
            assert_eq!(peek_client_hello(&input).unwrap(), Some(Default::default()));
            let failure = if v == TLSv1_3 {
                VERSION
            } else {
                (Error::ExtendedMasterSecretRequired, A::HandshakeFailure)
            };
            refusal(server(&[v]), &input, failure);
        }
        for suffix in [
            &[0][..],
            &[0, 4], // truncated block with no suffix to trip the outer check
            &[0, 4, 0xfa, 0xfa, 0],
            &[0, 0, 1],
            &[0, 1, 0xfa],
            &[0, 3, 0xfa, 0xfa, 0],
            &[0, 4, 0xfa, 0xfa, 0, 1],
        ] {
            let input = framed(&[prefix, suffix].concat());
            refusal(server(&[v]), &input, DECODE);
            assert_eq!(peek_client_hello(&input), Err(Error::Decode));
        }
    }
}

/// RFC 5246 §7.4.1.4 and RFC 8446 §4.2. Unknown types are also
/// unique. The local 64-entry cap precedes uniqueness, which precedes
/// checking for a suffix outside the block.
#[test]
fn duplicate_unknown_and_count() {
    for &v in BOTH {
        let mut ch = hello(v);
        ch.extensions.push((UNKNOWN, vec![1]));
        let duplicate = (UNKNOWN, vec![2]);
        ch.extensions.push(duplicate.clone());
        rejects(v, &ch, ILLEGAL);
        assert_eq!(peek_client_hello(&wire(&ch)), Err(Error::IllegalParameter));
        let mut msg = ch.encode();
        msg.push(0);
        refusal(server(&[v]), &framed(&msg[4..]), ILLEGAL);
        ch.extensions.pop();
        for i in ch.extensions.len()..64 {
            ch.extensions
                .push((Ty(0xe000 + u16::try_from(i).unwrap()), vec![]));
        }
        accepts(v, &wire(&ch));
        ch.extensions.push(duplicate);
        let over = Error::Limit(TlsLimit::Extensions);
        rejects(v, &ch, (over.clone(), A::DecodeError));
        assert_eq!(peek_client_hello(&wire(&ch)), Err(over));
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
        rejects(v, &ch, VERSION);
    }
}

/// RFC 6066 §3. A host name has at least one byte, and no type comes twice, also one
/// that is not known. The list is read to its end, whatever its first entry is. The
/// peeker and both engines agree.
#[test]
fn server_names() {
    const HOST: &[u8] = &[0, 0, 1, b'a'];
    const OTHER: &[u8] = &[9, 0, 0];
    for &v in BOTH {
        for (entries, expected) in [
            (&[HOST][..], Ok(Some("a"))),
            (&[OTHER], Ok(None)),
            (&[OTHER, HOST, &[8, 0, 1, 7]], Ok(Some("a"))),
            (&[&[0, 0, 0]], Err(DECODE)),
            (&[HOST, &[1]], Err(DECODE)),
            (&[HOST, &[0, 0, 2, b'b']], Err(DECODE)),
            // It is no name at all before it is one too many.
            (&[HOST, &[0, 0, 0]], Err(DECODE)),
            (&[HOST, HOST], Err(ILLEGAL)),
            (&[HOST, &[0, 0, 1, b'b']], Err(ILLEGAL)),
            (&[HOST, OTHER, OTHER], Err(ILLEGAL)),
        ] {
            let list = entries.concat();
            let mut body = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
            body.extend(list);
            let mut ch = hello(v);
            set(&mut ch, (Ty::SERVER_NAME, body));
            let input = wire(&ch);
            let peeked = peek_client_hello(&input).map(|info| info.unwrap().server_name);
            match expected {
                Ok(host) => {
                    assert_eq!(peeked.unwrap().as_deref(), host);
                    assert_eq!(accepts(v, &input).peer_server_name(), host);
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
/// suffix. Peeking reports Decode locally even if both fields are bad.
#[test]
fn routing_fields() {
    for &v in BOTH {
        let sni = (Ty::SERVER_NAME, vec![0, 4, 0, 0, 1, b'a', 1]);
        let alpn = (Ty::ALPN, vec![0, 0]);
        for fields in [
            vec![sni.clone()],
            vec![alpn.clone()],
            vec![(Ty::ALPN, vec![0, 2, 2, b'a'])],
            vec![(Ty::ALPN, vec![0, 3, 1, b'a'])],
            vec![(Ty::ALPN, vec![0, 2, 1, b'a', 1])],
            vec![alpn.clone(), sni.clone()],
            vec![sni, alpn],
        ] {
            let mut ch = hello(v);
            ch.extensions.extend(fields);
            rejects(v, &ch, DECODE);
            assert_eq!(peek_client_hello(&wire(&ch)), Err(Error::Decode));
        }
    }
}

/// RFC 6066 §8. Nothing follows the two OCSP vectors.
#[test]
fn ocsp_suffix() {
    for &v in BOTH {
        let mut ch = hello(v);
        set(&mut ch, (Ty::STATUS_REQUEST, vec![1, 0, 0, 0, 0, 1]));
        rejects(v, &ch, DECODE);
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
                (if v == TLSv1_2 { P } else { X }).0.to_be_bytes()
            } else {
                [5, 3] // ecdsa_secp384r1_sha384
            };
            for body in [
                vec![0, 0],
                vec![0, 3, a, b, 0],
                vec![0, 4, a, b],
                vec![0, 2, a, b, 0],
            ] {
                let mut ch = hello(v);
                set(&mut ch, (ty, body));
                rejects(v, &ch, DECODE);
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
        for methods in [&[][..], &[1]] {
            refusal(server(&[v]), &compression(&ch, methods), ILLEGAL);
        }
        let mixed = compression(&ch, &[1, 0]);
        ch.legacy_version = 0x0302;
        if v == TLSv1_2 {
            rejects(v, &ch, VERSION);
            accepts(v, &mixed);
            ch.legacy_version = 0x0304;
            accepts(v, &wire(&ch));
        } else {
            rejects(v, &ch, ILLEGAL);
            refusal(server(&[v]), &mixed, ILLEGAL);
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
        ch.legacy_version = version;
        refusal(
            server(BOTH),
            &wire(&ch),
            (Error::InappropriateFallback, A::InappropriateFallback),
        );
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
        (vec![2, 0], DECODE),
        (vec![1, 0, 1], DECODE),
        (vec![0], ILLEGAL),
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
    for (body, failure) in [
        (vec![1], DECODE),
        (vec![0, 1], DECODE),
        (vec![1, 1], (Error::HandshakeFailure, A::HandshakeFailure)),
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
    rejects(TLSv1_2, &ch, DECODE);
}

/// RFC 8446 §4.2.2 forbids unsolicited cookies. RFC 7685 §3
/// requires every padding byte to be zero.
#[test]
fn cookie_and_padding() {
    for field in [(Ty::COOKIE, vec![0, 1, 1]), (Ty::PADDING, vec![0, 1, 0])] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, field);
        rejects(TLSv1_3, &ch, ILLEGAL);
    }
}

/// RFC 8446 §4.2.8. Each key is nonempty and both vectors must fit.
/// Parse even the tail after an entry outside supported_groups.
#[test]
fn share_lengths() {
    for body in [
        vec![0, 4, 0, 29, 0, 0],
        vec![0, 1, 0],
        vec![0, 4, 0, 29, 0, 1],
        vec![0, 1],
        vec![0, 0, 1],
        vec![0, 6, 0xfa, 0xfa, 0, 1, 1, 0],
    ] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, (Ty::KEY_SHARE, body));
        rejects(TLSv1_3, &ch, DECODE);
    }
}

/// RFC 8446 §4.2.8. Repeated groups cannot license duplicate shares,
/// even for an unknown group. Unknown shares still need membership.
#[test]
fn share_membership() {
    let unknown = Group(0xfafa);
    for group in [X, unknown] {
        let mut ch = hello(TLSv1_3);
        let share = (group, vec![42; 32]);
        set(&mut ch, ext::supported_groups_list(&[group, group, X]));
        set(&mut ch, ext::client_key_shares(&[share.clone(), share]));
        rejects(TLSv1_3, &ch, ILLEGAL);
    }
    let mut ch = hello(TLSv1_3);
    set(&mut ch, ext::client_key_shares(&[(unknown, vec![1])]));
    rejects(TLSv1_3, &ch, ILLEGAL);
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
    for body in [vec![0], vec![2, 1], vec![1, 1, 1]] {
        let mut ch = hello(TLSv1_3);
        set(&mut ch, (Ty::PSK_KEY_EXCHANGE_MODES, body));
        rejects(TLSv1_3, &ch, DECODE);
    }
    let mut ch = with_psk();
    ch.extensions
        .retain(|e| !matches!(e.0, Ty::KEY_SHARE | Ty::SUPPORTED_GROUPS));
    rejects(TLSv1_3, &ch, MISSING);
    ch.extensions
        .insert(0, (Ty::SIGNATURE_ALGORITHMS_CERT, vec![0, 0]));
    rejects(TLSv1_3, &ch, DECODE);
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
    for body in [empty, age, extra] {
        let mut ch = with_psk();
        set(&mut ch, (Ty::PRE_SHARED_KEY, body));
        rejects(TLSv1_3, &ch, DECODE);
    }
}

/// RFC 8446 §§4.2.1, 4.2.11. Selection reads versions before
/// record-major and PSK checks. The pinned engines check compression
/// (RFC 5246 §7.4.1.2) or PSK placement first.
#[test]
fn version_precedence() {
    let bad = (Ty::SUPPORTED_VERSIONS, vec![3, 3, 4, 0]);
    let mut ch = with_psk();
    set(&mut ch, bad.clone());
    set(&mut ch, (Ty::PADDING, vec![0]));
    rejects(TLSv1_3, &ch, ILLEGAL);
    refusal(server(BOTH), &wire(&ch), DECODE);
    let mut ch = hello(TLSv1_2);
    set(&mut ch, bad);
    let mut input = wire(&ch);
    input[1] = 2;
    refusal(server(BOTH), &input, DECODE);
    let input = compression(&ch, &[1]);
    refusal(server(&[TLSv1_2]), &input, ILLEGAL);
    refusal(server(BOTH), &input, DECODE);
}

// Start with the proposed answer. Withhold only its X25519 share on
// the first flight so that every other edit is explicit in the test.
fn retry(answer: &ClientHello) -> Connection {
    let mut first = answer.clone();
    set(&mut first, ext::client_key_shares(&[]));
    let mut conn = server(&[TLSv1_3]);
    conn.feed(&wire(&first)).unwrap();
    let reply = conn.pop();
    // Record header, handshake header, legacy version, then HRR random.
    assert_eq!(&reply[11..43], &crate::tls::codec::HRR_RANDOM);
    conn
}

/// RFC 8446 §§4.1.2, 4.1.4. Legacy version, random, session ID and
/// ordered suites stay fixed. Compression must still be exactly [0].
#[test]
fn retry_prefix() {
    let mut answer = hello(TLSv1_3);
    answer.cipher_suites.push(Suite::AES_256_GCM_SHA384);
    let changes: [fn(&mut ClientHello); 4] = [
        |ch| ch.legacy_version -= 1,
        |ch| ch.random[0] ^= 1,
        |ch| ch.session_id.push(1),
        |ch| ch.cipher_suites.reverse(),
    ];
    for change in changes {
        let mut changed = answer.clone();
        change(&mut changed);
        refusal(retry(&answer), &wire(&changed), ILLEGAL);
    }
    refusal(retry(&answer), &compression(&answer, &[0, 1]), ILLEGAL);
}

/// RFC 8446 §§4.1.4, 4.2.2, 4.2.10. No cookie was requested.
/// Neither retained nor newly added early_data may accompany CH2.
#[test]
fn retry_cookie_and_early_data() {
    let answer = with_psk();
    for field in [(Ty::COOKIE, vec![0, 1, 1]), (Ty::EARLY_DATA, vec![])] {
        let mut changed = answer.clone();
        changed.extensions.insert(0, field);
        refusal(retry(&answer), &wire(&changed), ILLEGAL);
    }
    let mut early = answer;
    early.extensions.insert(0, (Ty::EARLY_DATA, vec![]));
    refusal(retry(&early), &wire(&early), ILLEGAL);
}

/// RFC 8446 §§4.1.4, 4.2.11. A retained identity keeps its binder
/// length. With the sole SHA-256 suite, only the 48-byte offer may go.
#[test]
fn retry_binders() {
    let mut answer = with_psk();
    let conn = retry(&answer);
    set(&mut answer, ext::client_pre_shared_key(&[(b"a", 48)]));
    refusal(conn, &wire(&answer), ILLEGAL);

    set(
        &mut answer,
        ext::client_pre_shared_key(&[(b"a", 48), (b"b", 32)]),
    );
    let mut changed = answer.clone();
    set(&mut changed, ext::client_pre_shared_key(&[(b"a", 48)]));
    refusal(retry(&answer), &wire(&changed), ILLEGAL);
    let mut kept = ext::client_pre_shared_key(&[(b"b", 32)]);
    kept.1[8] = 1; // last age byte
    *kept.1.last_mut().unwrap() = 1;
    set(&mut changed, kept);
    let mut conn = retry(&answer);
    conn.feed(&wire(&changed)).unwrap();
    assert_eq!(conn.negotiated_group(), Some(NamedGroup::X25519));
}

/// RFC 8446 §§4.1.4, 4.2.8, 4.2.11. On retry the requested share
/// precedes PSK syntax, which precedes the PSK-last check. On CH1
/// placement wins. Raw equality precedes parsing changed versions.
#[test]
fn retry_precedence() {
    let answer = with_psk();
    let mut changed = answer.clone();
    set(&mut changed, (Ty::PADDING, vec![0]));
    refusal(retry(&answer), &wire(&changed), ILLEGAL);
    let bad = ext::client_pre_shared_key(&[(b"a", 31)]);
    set(&mut changed, bad.clone());
    refusal(retry(&answer), &wire(&changed), DECODE);
    rejects(TLSv1_3, &changed, ILLEGAL);

    // An unsolicited cookie (§4.2.2) is checked even before binders.
    // Otherwise snapshot equality could mask a lost cookie check.
    let mut cookie = answer.clone();
    cookie.extensions.insert(0, (Ty::COOKIE, vec![0, 1, 1]));
    set(&mut cookie, bad.clone());
    refusal(retry(&answer), &wire(&cookie), ILLEGAL);

    let mut missing = answer.clone();
    missing.extensions.retain(|e| e.0 != Ty::KEY_SHARE);
    set(&mut missing, bad);
    refusal(retry(&answer), &wire(&missing), MISSING);

    let mut versions = answer.clone();
    set(&mut versions, (Ty::SUPPORTED_VERSIONS, vec![3, 3, 4, 0]));
    refusal(retry(&answer), &wire(&versions), ILLEGAL);
}
