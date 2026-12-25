//! What ends a connection before a version is chosen, and who answers it.

use super::*;
use crate::tls::codec::write_record;
use crate::tls::limits::{MAX_HS_PEEK, MAX_QUIET_MESSAGES};
use crate::tls::pair::drive_pair;
use crate::tls::{
    ClientHelloPeeker, ClientPolicy, ContentType, Identity, ServerPolicy, SigningKey,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
use AlertDescription as A;
use ProtocolVersion::{TLSv1_2, TLSv1_3};
use alloc::vec;

const BOTH: &[ProtocolVersion] = &[TLSv1_2, TLSv1_3];
const CANCELED: [u8; 2] = [1, 90];

fn server(versions: &[ProtocolVersion]) -> Connection {
    let key = crate::test_util::p384_key(b"opening");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let name = DistinguishedName::common_name("opening.example");
    let signer = CertSigner::Ecdsa(&key);
    let cert = Certificate::self_signed_general(&signer, &name, &validity, 1, false, &[]).unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let config = ServerConfig::builder(ServerPolicy::public().versions(versions), identity);
    Connection::server(&config.build().unwrap())
}

fn client(versions: &[ProtocolVersion]) -> Connection {
    let config = ClientConfig::builder(ClientPolicy::public().versions(versions))
        .server_name("opening.example")
        .dangerously_accept_invalid_certificates();
    Connection::client(&config.build().unwrap()).unwrap()
}

fn record(kind: ContentType, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_record(&mut out, kind, TLSv1_2, body).unwrap();
    out
}

fn alert(body: [u8; 2]) -> Vec<u8> {
    record(ContentType::Alert, &body)
}

/// The bodies of the plaintext alerts queued, of which there may be nothing else.
fn answers(conn: &mut Connection) -> Vec<[u8; 2]> {
    let out = conn.pop().unwrap();
    let records = out.chunks(7).map(|record| {
        assert_eq!((record[0], &record[3..5]), (21, &[0, 2][..]));
        [record[5], record[6]]
    });
    records.collect()
}

/// Fed whole or byte by byte, the outcome is the same, and the connection is over.
fn ends(versions: &[ProtocolVersion], wire: &[u8]) -> (Error, Vec<[u8; 2]>) {
    let mut outcomes = [wire.len(), 1].map(|size| {
        let mut conn = server(versions);
        let error = wire.chunks(size).find_map(|part| conn.feed(part).err());
        let error = error.expect("it goes on");
        let said = answers(&mut conn);
        assert_eq!(conn.negotiated_version(), None);
        assert!(!conn.is_handshake_complete() && !conn.received_close_notify());
        assert_eq!(conn.feed(wire), Err(Error::InappropriateState));
        assert!(conn.drive().is_err() && conn.pop().unwrap().is_empty());
        (error, said)
    });
    assert_eq!(outcomes[0], outcomes[1]);
    core::mem::replace(&mut outcomes[0], (Error::Decode, Vec::new()))
}

#[test]
fn an_alert_for_a_hello_is_the_peers_whatever_the_server_speaks() {
    for body in [[1, 0], [2, 0], [2, 40], [1, 48], [2, 80], [2, 200]] {
        let description = A::from_u8(body[1]);
        for versions in [&[TLSv1_2][..], &[TLSv1_3], BOTH] {
            let (error, said) = ends(versions, &alert(body));
            assert_eq!(error, Error::AlertReceived(description));
            assert_eq!(error.peer_alert(), Some(description));
            assert_eq!(said, [[0; 2]; 0]);
        }
        let said = ClientHelloPeeker::default().feed(&alert(body));
        assert_eq!(said, Err(Error::AlertReceived(description)));
    }
    // Where the versions differ, neither is assumed.
    for (body, by_old, by_new) in [([2, 90], false, true), ([1, 100], true, false)] {
        for (version, goes_on) in [(TLSv1_2, by_old), (TLSv1_3, by_new)] {
            assert_eq!(server(&[version]).feed(&alert(body)).is_ok(), goes_on);
        }
        let expected = Error::AlertReceived(A::from_u8(body[1]));
        assert_eq!(ends(BOTH, &alert(body)), (expected, Vec::new()));
    }
}

#[test]
fn a_cancellation_by_warning_is_passed_over_and_counted() {
    for versions in [&[TLSv1_2][..], &[TLSv1_3], BOTH] {
        for size in [1, usize::MAX] {
            let (mut client, mut server) = (client(versions), server(BOTH));
            let wire = [alert(CANCELED), client.pop().unwrap()].concat();
            for part in wire.chunks(size.min(wire.len())) {
                server.feed(part).unwrap();
            }
            drive_pair(&mut client, &mut server);
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
            assert_eq!(server.negotiated_version(), versions.last().copied());
        }
    }
    let (error, said) = ends(BOTH, &[alert(CANCELED), alert([1, 0])].concat());
    assert_eq!(
        (error, said),
        (Error::AlertReceived(A::CloseNotify), vec![])
    );

    let mut wire = alert(CANCELED).repeat(usize::from(MAX_QUIET_MESSAGES));
    assert_eq!(ClientHelloPeeker::default().feed(&wire), Ok(None));
    // What ends the connection is told, however many came before it.
    let last = [&wire[..], &alert([2, 40])].concat();
    let expected = Error::AlertReceived(A::HandshakeFailure);
    assert_eq!(ends(BOTH, &last), (expected, vec![]));
    wire.extend(alert(CANCELED));
    assert_eq!(ends(BOTH, &wire), (Error::PeerFlood, vec![[2, 47]]));
}

/// A server that has not chosen a version answers as one that has.
#[test]
fn what_is_no_hello_gets_one_alert() {
    let handshake = |body: &[u8]| record(ContentType::Handshake, body);
    let mut oversized = vec![22, 3, 1];
    oversized.extend(16385u16.to_be_bytes());
    for (wire, error, code) in [
        (record(ContentType::Alert, &[7, 90]), Error::Decode, 50),
        (record(ContentType::Alert, &[2]), Error::Decode, 50),
        (record(ContentType::Alert, &[]), Error::Decode, 50),
        // Inside of a message, be it only the first byte of its header.
        (
            [handshake(&[1]), alert([2, 40])].concat(),
            Error::UnexpectedMessage,
            10,
        ),
        (handshake(&[]), Error::UnexpectedMessage, 10),
        (handshake(&[2, 0, 0, 0]), Error::UnexpectedMessage, 10),
        (handshake(&[1, 0, 0, 0]), Error::Decode, 50),
    ] {
        assert_eq!(ends(&[TLSv1_3], &wire), (error.clone(), vec![[2, code]]));
        assert_eq!(ends(BOTH, &wire), (error, vec![[2, code]]));
    }
    // Its header is enough.
    let expected = (Error::RecordOverflow, vec![[2, 22]]);
    assert_eq!(ends(BOTH, &oversized), expected);
    // A 65533-byte body exceeds the cap by one with its handshake header.
    let wire = [handshake(&[1, 0]), handshake(&[0xff, 0xfd])].concat();
    for versions in [BOTH, &[TLSv1_3], &[TLSv1_2]] {
        assert_eq!(ends(versions, &wire), (Error::Decode, vec![[2, 50]]));
    }
}

/// The engine that was chosen answers for what follows the hello, once.
#[test]
fn a_failure_behind_the_hello_has_one_answer() {
    let hello = client(&[TLSv1_2]).pop().unwrap();
    let wire = [hello, record(ContentType::Handshake, &[])].concat();
    let mut server = server(BOTH);
    assert_eq!(server.feed(&wire), Err(Error::UnexpectedMessage));
    assert_eq!(server.negotiated_version(), Some(TLSv1_2));
    let out = server.pop().unwrap();
    let alerts = out.windows(7).filter(|w| w[..5] == [21, 3, 3, 0, 2]);
    assert_eq!(alerts.count(), 1);
    assert_eq!(out[out.len() - 2..], [2, 10]);
}

#[test]
fn a_partial_hello_has_no_negotiated_version() {
    for versions in [&[TLSv1_2][..], &[TLSv1_3], BOTH] {
        let (mut client, mut server) = (client(versions), server(versions));
        assert_eq!(client.negotiated_version(), None);
        assert_eq!(server.negotiated_version(), None);
        let hello = client.pop().unwrap();
        server.feed(&hello[..5]).unwrap();
        assert_eq!(server.negotiated_version(), None);
        server.feed(&hello[5..]).unwrap();
        let chosen = versions.last().copied();
        assert_eq!(server.negotiated_version(), chosen);
        let reply = server.pop().unwrap();
        client.feed(&reply[..5]).unwrap();
        assert_eq!(client.negotiated_version(), None);
        client.feed(&reply[5..]).unwrap();
        assert_eq!(client.negotiated_version(), chosen);
    }
}

#[test]
fn a_closed_selector_only_drains_its_goodbye() {
    let hello = client(BOTH).pop().unwrap();
    for prefix in [0, 5] {
        let mut server = server(BOTH);
        server.feed(&hello[..prefix]).unwrap();
        assert!(matches!(server.drive(), Ok(Step::WantRead)));
        server.close().unwrap();
        assert!(matches!(server.drive(), Ok(Step::WantWrite)));
        assert_eq!(answers(&mut server), [[1, 0]]);
        assert!(matches!(server.drive(), Err(Error::InappropriateState)));
        assert_eq!(
            server.feed(&hello[prefix..]),
            Err(Error::InappropriateState)
        );
        assert_eq!(server.negotiated_version(), None);
    }
}

#[test]
fn nothing_follows_a_goodbye_before_the_hello() {
    let mut server = server(BOTH);
    server.close().unwrap();
    assert_eq!(server.feed(&alert([7, 7])), Err(Error::InappropriateState));
    server.abort_with_alert(A::InternalError).unwrap();
    assert_eq!(answers(&mut server), [[1, 0]]);

    let mut server = self::server(BOTH);
    server.close().unwrap();
    server.abort_with_alert(A::InternalError).unwrap();
    assert_eq!(answers(&mut server), [[1, 0]]);
}

/// What was settled before a refusal stays settled, however the bytes were cut.
#[test]
fn a_version_is_known_beside_a_refusal_in_the_same_read() {
    for whole in [true, false] {
        let config = ClientConfig::builder(ClientPolicy::public()).server_name("opening.example");
        let mut client = Connection::client(&config.build().unwrap()).unwrap();
        let mut server = server(BOTH);
        server.feed(&client.pop().unwrap()).unwrap();
        let flight = server.pop().unwrap();
        let hello = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        let mut parts = flight.chunks(if whole { flight.len() } else { hello });
        let error = parts.find_map(|part| client.feed(part).err()).unwrap();
        assert!(error.certificate().is_some(), "{error:?}");
        assert_eq!(client.negotiated_version(), Some(TLSv1_3));
        assert!(client.pending_output() > 0);
    }
}

/// A client that gives up on the answer to its offer has agreed on no version.
#[test]
fn a_client_that_gives_up_has_no_version() {
    let mut endless = vec![2, 0xff, 0xff, 0xff];
    endless.resize(16384, 0);
    let endless = record(ContentType::Handshake, &endless).repeat(MAX_HS_PEEK / 16384 + 1);
    for by_caller in [false, true] {
        let mut client = client(BOTH);
        client.pop().unwrap();
        let code = if by_caller {
            client.abort_with_alert(A::UserCanceled).unwrap();
            80
        } else {
            let mut parts = endless.chunks(16389);
            let error = parts.find_map(|part| client.feed(part).err());
            assert_eq!(error, Some(Error::Decode));
            50
        };
        assert_eq!(client.negotiated_version(), None);
        assert_eq!(client.negotiated_cipher_suite(), None);
        assert_eq!(answers(&mut client), [[2, code]]);
        assert_eq!(client.feed(&endless), Err(Error::InappropriateState));
        assert_eq!(client.negotiated_version(), None);
    }
}

/// A ServerHello by hand, which can have what no server of ours says. `extensions` is
/// all that follows the compression method: older servers end there.
fn server_hello(version: u16, extensions: &[u8]) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([0x11; 32]);
    body.push(0);
    body.extend(0xc02f_u16.to_be_bytes());
    body.push(0);
    body.extend(extensions);
    let mut hello = vec![2, 0, 0, u8::try_from(body.len()).unwrap()];
    hello.extend(body);
    record(ContentType::Handshake, &hello)
}

/// What a client that offers `versions` makes of it, whole or byte by byte.
fn answer_to(versions: &[ProtocolVersion], hello: &[u8]) -> (Error, Vec<[u8; 2]>) {
    let mut outcomes = [hello.len(), 1].map(|size| {
        let mut client = client(versions);
        client.pop().unwrap();
        let error = hello.chunks(size).find_map(|part| client.feed(part).err());
        assert!(client.drive().is_ok() && !client.is_handshake_complete());
        (error.expect("it goes on"), answers(&mut client))
    });
    assert_eq!(outcomes[0], outcomes[1]);
    core::mem::replace(&mut outcomes[0], (Error::Decode, Vec::new()))
}

/// RFC 5246 appendix E.1: a version that the client does not have is `protocol_version`,
/// however the server puts it, and not a message that cannot be read.
#[test]
fn a_server_that_chooses_an_older_version_is_told_that() {
    for versions in [&[TLSv1_2][..], &[TLSv1_3], BOTH] {
        for version in [0x0300, 0x0301, 0x0302] {
            for extensions in [&[][..], &[0, 0]] {
                let hello = server_hello(version, extensions);
                assert_eq!(
                    answer_to(versions, &hello),
                    (Error::UnsupportedVersion, vec![[2, 70]]),
                    "{versions:?} {version:#x}"
                );
            }
        }
    }
    // RFC 8446 §4.2.1: the extension is there to choose TLS 1.3 and nothing older.
    let old = [0, 6, 0, 43, 0, 2, 3, 3];
    for versions in [&[TLSv1_3][..], BOTH] {
        let expected = (Error::IllegalParameter, vec![[2, 47]]);
        assert_eq!(
            answer_to(versions, &server_hello(0x0303, &old)),
            expected,
            "{versions:?}"
        );
    }
}

/// RFC 5246 §7.4.1.3: without extensions a ServerHello can end before them. What is refused
/// then is that it does not renegotiate securely (RFC 5746 §3.4).
#[test]
fn a_tls12_server_hello_may_have_no_extensions() {
    let hello = server_hello(0x0303, &[]);
    for versions in [&[TLSv1_2][..], BOTH] {
        let expected = (Error::HandshakeFailure, vec![[2, 40]]);
        assert_eq!(answer_to(versions, &hello), expected);
    }
    let expected = (Error::UnsupportedVersion, vec![[2, 70]]);
    assert_eq!(answer_to(&[TLSv1_3], &hello), expected);
}

#[test]
fn tls12_plaintext_records_have_no_room_for_ciphertext_expansion() {
    for mut peer in [client(&[TLSv1_2]), server(&[TLSv1_2])] {
        peer.pop().unwrap();
        assert_eq!(peer.feed(&[22, 3, 3, 0x40, 1]), Err(Error::RecordOverflow));
        assert_eq!(answers(&mut peer), [[2, 22]]);
    }
}

#[test]
fn tls12_alerts_after_version_selection() {
    for chunk in [1, usize::MAX] {
        let mut client = client(BOTH);
        let mut server = server(&[TLSv1_2]);
        server.feed(&client.pop().unwrap()).unwrap();
        let flight = server.pop().unwrap();
        let hello = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        let mut wire = flight[..hello].to_vec();
        wire.extend(record(ContentType::Alert, &[1, 90, 2]));
        wire.extend(record(ContentType::Alert, &[80]));
        let error = wire.chunks(chunk).find_map(|part| client.feed(part).err());
        assert_eq!(error, Some(Error::AlertReceived(A::InternalError)));
        assert_eq!(client.negotiated_version(), Some(TLSv1_2));
        assert!(client.pop().unwrap().is_empty());
    }
}

#[test]
fn tls12_alerts_do_not_span_a_change_of_keys() {
    let mut client = client(BOTH);
    let mut server = server(&[TLSv1_2]);
    server.feed(&client.pop().unwrap()).unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    client.pop().unwrap();
    client.feed(&record(ContentType::Alert, &[1])).unwrap();
    let change = record(ContentType::ChangeCipherSpec, &[1]);
    assert_eq!(client.feed(&change), Err(Error::UnexpectedMessage));
    assert!(!client.is_handshake_complete());
}

#[test]
fn tls12_alerts_check_each_level_and_reject_empty_records() {
    for body in [&[][..], &[7], &[1, 90, 7], &[1, 90, 7, 0]] {
        assert_eq!(
            ends(&[TLSv1_2], &record(ContentType::Alert, body)),
            (Error::Decode, vec![[2, 50]])
        );
    }
}
