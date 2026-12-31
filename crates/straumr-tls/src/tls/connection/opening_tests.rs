//! What ends a connection before a version is chosen, and who answers it.

use super::*;
use crate::test_dates::validity;
use crate::tls::codec::ExtensionType as Ty;
use crate::tls::codec::write_record;
use crate::tls::limits::{MAX_QUIET_MESSAGES, MAX_VERSION_SELECTION};
use crate::tls::pair::drive_pair;
use crate::tls::{
    ClientHelloPeeker, ClientPolicy, ContentType, Due, ExtensionRule, FormRule,
    HandshakeField as Field, HandshakeMessage as Message, Identity, ProtocolFault, RecordRule,
    ServerPolicy, SigningKey, TlsLimit, Trust, VersionFault,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName};
use AlertDescription as A;
use ProtocolVersion::{TLSv1_2, TLSv1_3};
use alloc::vec;

const FLOOD: Error = Error::Limit(TlsLimit::QuietMessages);
const LONG_HELLO: Error = Error::Limit(TlsLimit::ClientHello);

pub(in crate::tls) const BOTH: &[ProtocolVersion] = &[TLSv1_2, TLSv1_3];
const CANCELED: [u8; 2] = [1, 90];

pub(in crate::tls) fn server(versions: &[ProtocolVersion]) -> Connection {
    Connection::server(&server_config(versions))
}

fn server_config(versions: &[ProtocolVersion]) -> ServerConfig {
    let key = crate::test_util::p384_key(b"opening");
    let validity = validity();
    let name = DistinguishedName::common_name("opening.example");
    let signer = CertSigner::Ecdsa(&key);
    let cert = Certificate::fixture_self_hosts(
        &signer,
        &name,
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let config = ServerConfig::builder(
        ServerPolicy::public()
            .versions(versions)
            .with_groups(&crate::tls::NamedGroup::CLIENT),
        identity,
    );
    config.build().unwrap()
}

fn client(versions: &[ProtocolVersion]) -> Connection {
    let config = ClientConfig::builder(
        ClientPolicy::public().versions(versions),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("opening.example");
    Connection::client(&config.build().unwrap()).unwrap()
}

pub(in crate::tls) fn record(kind: ContentType, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_record(&mut out, kind, TLSv1_2, body).unwrap();
    out
}

fn alert(body: [u8; 2]) -> Vec<u8> {
    record(ContentType::Alert, &body)
}

/// A client that offers both versions goes on after an alert only where both would, until
/// the server commits itself. A retry does that as well, also in the same read.
#[test]
fn a_client_judges_alerts_by_both_versions_until_one_is_chosen() {
    const FATAL: [u8; 2] = [2, 90];
    let refused = |error: Error| {
        let Error::OfferRefused(refusal) = error else {
            panic!("{error:?}")
        };
        (refusal.alert(), refusal.after_retry().is_some())
    };
    for (versions, body, goes_on) in [
        (BOTH, CANCELED, true),
        (BOTH, FATAL, false),
        (BOTH, [1, 100], false),
        (&[TLSv1_3][..], FATAL, true),
        (&[TLSv1_2], FATAL, false),
    ] {
        let mut client = client(versions);
        client.pop();
        match client.feed(&alert(body)) {
            Ok(_) => assert!(goes_on, "{versions:?} {body:?}"),
            Err(error) => {
                assert!(!goes_on, "{versions:?} {body:?}");
                assert_eq!(refused(error), (A::from_u8(body[1]), false));
                assert!(client.pop().is_empty());
            }
        }
    }

    // A cancellation before a TLS 1.2 selection costs one event.
    let mut old = client(BOTH);
    let mut server = server(&[TLSv1_2]);
    server.feed(&old.pop()).unwrap();
    old.feed(&[alert(CANCELED), server.pop()].concat()).unwrap();
    drive_pair(&mut old, &mut server);
    assert!(old.is_handshake_complete() && server.is_handshake_complete());

    for whole in [true, false] {
        let policy = ClientPolicy::public().versions(BOTH).first_shares(&[]);
        let trust = Trust::dangerously_accept_invalid_certificates();
        let config = ClientConfig::builder(policy, trust).server_name("opening.example");
        let mut client = Connection::client(&config.build().unwrap()).unwrap();
        let mut server = self::server(&[TLSv1_3]);
        server.feed(&client.pop()).unwrap();
        let mut wire = server.pop();
        let retry = wire.len();
        wire.extend(alert(FATAL));
        for part in wire.chunks(if whole { wire.len() } else { retry }) {
            client.feed(part).unwrap();
        }
        assert!(client.hello_retry_request_used());
        let error = client.feed(&alert([2, 40])).unwrap_err();
        assert_eq!(refused(error), (A::HandshakeFailure, true));
    }
}

/// The bodies of the plaintext alerts queued, of which there may be nothing else.
pub(in crate::tls) fn answers(conn: &mut Connection) -> Vec<[u8; 2]> {
    let out = conn.pop();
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
        assert!(conn.drive().is_err() && conn.pop().is_empty());
        (error, said)
    });
    assert_eq!(outcomes[0], outcomes[1]);
    core::mem::replace(&mut outcomes[0], (Error::NotTls, Vec::new()))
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
            let wire = [alert(CANCELED), client.pop()].concat();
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

    let mut wire = alert(CANCELED).repeat(usize::from(MAX_QUIET_MESSAGES.max()));
    assert_eq!(
        ClientHelloPeeker::default().feed(&wire),
        Ok((wire.len(), None))
    );
    // What ends the connection is told, however many came before it.
    let last = [&wire[..], &alert([2, 40])].concat();
    let expected = Error::AlertReceived(A::HandshakeFailure);
    assert_eq!(ends(BOTH, &last), (expected, vec![]));
    wire.extend(alert(CANCELED));
    assert_eq!(ends(BOTH, &wire), (FLOOD, vec![[2, 47]]));
}

/// A server that has not chosen a version answers as one that has.
#[test]
fn what_is_no_hello_gets_one_alert() {
    let handshake = |body: &[u8]| record(ContentType::Handshake, body);
    let mut oversized = vec![22, 3, 1];
    oversized.extend(16385u16.to_be_bytes());
    let version = Message::ClientHello.field(Field::LegacyVersion);
    for (wire, error, code) in [
        (
            record(ContentType::Alert, &[7, 90]),
            RecordRule::AlertLevel.into(),
            50,
        ),
        (
            record(ContentType::Alert, &[2]),
            RecordRule::AlertLength.into(),
            50,
        ),
        (
            record(ContentType::Alert, &[]),
            RecordRule::AlertLength.into(),
            50,
        ),
        // Inside of a message, be it only the first byte of its header.
        (
            [handshake(&[1]), alert([2, 40])].concat(),
            RecordRule::HandshakeInterrupted.into(),
            10,
        ),
        (handshake(&[]), RecordRule::EmptyHandshake.into(), 10),
        (
            handshake(&[2, 0, 0, 0]),
            ProtocolFault::OutOfTurn(Message::ServerHello, Due::ClientHello).into(),
            10,
        ),
        (
            handshake(&[1, 0, 0, 0]),
            version.breaks(FormRule::Short),
            50,
        ),
        // No client begins with these, whatever is in them.
        (
            record(ContentType::ApplicationData, &[1]),
            RecordRule::ApplicationDataWithoutKey.into(),
            10,
        ),
        (
            record(ContentType::ChangeCipherSpec, &[1]),
            RecordRule::ChangeCipherSpecTurn.into(),
            10,
        ),
    ] {
        for version in [TLSv1_2, TLSv1_3] {
            assert_eq!(ends(&[version], &wire), (error.clone(), vec![[2, code]]));
        }
        assert_eq!(ends(BOTH, &wire), (error, vec![[2, code]]));
    }
    // Its header is enough.
    let expected = (RecordRule::PlaintextLength.into(), vec![[2, 22]]);
    for versions in [BOTH, &[TLSv1_2], &[TLSv1_3]] {
        assert_eq!(ends(versions, &oversized), expected);
        let two = record(ContentType::Alert, &[1, 90, 1, 90]);
        assert_eq!(
            ends(versions, &two),
            (RecordRule::AlertLength.into(), vec![[2, 50]])
        );
    }
    // A 65533-byte body exceeds the cap by one with its handshake header.
    let wire = [handshake(&[1, 0]), handshake(&[0xff, 0xfd])].concat();
    for versions in [BOTH, &[TLSv1_3], &[TLSv1_2]] {
        assert_eq!(ends(versions, &wire), (LONG_HELLO, vec![[2, 50]]));
    }
}

/// The engine that was chosen answers for what follows the hello, once.
#[test]
fn a_failure_behind_the_hello_has_one_answer() {
    let hello = client(&[TLSv1_2]).pop();
    let wire = [hello, record(ContentType::Handshake, &[])].concat();
    let mut server = server(BOTH);
    assert_eq!(server.feed(&wire), Err(RecordRule::EmptyHandshake.into()));
    assert_eq!(server.negotiated_version(), Some(TLSv1_2));
    let out = server.pop();
    let alerts = out.windows(7).filter(|w| w[..5] == [21, 3, 3, 0, 2]);
    assert_eq!(alerts.count(), 1);
    assert_eq!(out[out.len() - 2..], [2, 10]);
}

/// A handshake message in records with at most `size` bytes of it.
fn cut(message: &[u8], size: usize) -> Vec<u8> {
    let records = message.chunks(size);
    records
        .flat_map(|part| record(ContentType::Handshake, part))
        .collect()
}

/// The first hello of a client, without its record header.
fn first_hello(client: &mut Connection) -> Vec<u8> {
    let hello = client.pop();
    assert_eq!(
        hello.len(),
        5 + usize::from(u16::from_be_bytes([hello[3], hello[4]]))
    );
    hello[5..].to_vec()
}

/// One that repeats an extension.
fn repetitive_hello() -> Vec<u8> {
    use crate::tls::codec::{CipherSuite, ClientHello};
    let hello = ClientHello {
        legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([7; 32]),
        session_id: Default::default(),
        cipher_suites: vec![CipherSuite::numbered(0x1301)],
        extensions: vec![(Ty::PADDING, Vec::new()); 2],
    };
    hello.encode()
}

fn padded_twice() -> Error {
    ProtocolFault::Extension(Message::ClientHello, Ty::PADDING, ExtensionRule::Twice).into()
}

/// The hello is judged before what its last record has behind it.
#[test]
fn what_is_behind_the_hello_is_judged_last() {
    const TOO_LONG: [u8; 4] = [1, 0, 0xff, 0xfd];
    let handshake = |message: &[u8]| record(ContentType::Handshake, message);
    let old = first_hello(&mut client(&[TLSv1_2]));
    let new = first_hello(&mut client(&[TLSv1_3]));
    let mut foreign = handshake(&[&old[..], &TOO_LONG].concat());
    foreign[1] = 4;
    for (wire, readable, error, code) in [
        (
            handshake(&[&[2, 0, 0, 0][..], &TOO_LONG].concat()),
            false,
            ProtocolFault::OutOfTurn(Message::ServerHello, Due::ClientHello).into(),
            10,
        ),
        (
            handshake(&[&repetitive_hello()[..], &TOO_LONG].concat()),
            false,
            padded_twice(),
            47,
        ),
        (foreign, true, VersionFault::OpeningRecord.into(), 70),
        // RFC 8446 §5.1: a change of keys follows the hello, and not one byte comes between.
        // What the bytes are does not matter.
        (
            handshake(&[&new[..], &TOO_LONG].concat()),
            true,
            RecordRule::BehindMessage(Message::ClientHello).into(),
            10,
        ),
        (
            handshake(&[&new[..], &[1]].concat()),
            true,
            RecordRule::BehindMessage(Message::ClientHello).into(),
            10,
        ),
    ] {
        let peeked = ClientHelloPeeker::default()
            .feed(&wire)
            .map(|(_, info)| info);
        assert_eq!(peeked, crate::tls::peek_client_hello(&wire));
        if readable {
            assert!(matches!(peeked, Ok(Some(_))));
        } else {
            assert_eq!(peeked, Err(error.clone()));
        }
        assert_eq!(ends(BOTH, &wire), (error, vec![[2, code]]));
    }

    // In TLS 1.2 the hello is answered first.
    let mut server = self::server(BOTH);
    let wire = handshake(&[&old[..], &TOO_LONG].concat());
    assert_eq!(server.feed(&wire), Err(LONG_HELLO));
    assert_eq!(server.negotiated_version(), Some(TLSv1_2));
    let out = server.pop();
    assert_eq!(out[5], 2);
    assert!(out.ends_with(&alert([2, 50])));

    // In a record of its own the same byte comes after the change.
    let mut server = self::server(BOTH);
    server.feed(&handshake(&new)).unwrap();
    assert_eq!(
        server.feed(&handshake(&[1])),
        Err(RecordRule::PlaintextHandshake.into())
    );
    assert_eq!(server.negotiated_version(), Some(TLSv1_3));

    // TLS 1.2 goes on in plaintext, and no byte is lost on the way there.
    let mut server = self::server(BOTH);
    server
        .feed(&handshake(&[&old[..], &[2, 0]].concat()))
        .unwrap();
    assert_eq!(server.negotiated_version(), Some(TLSv1_2));
    server.feed(&handshake(&[0])).unwrap();
    let hello = ProtocolFault::OutOfTurn(Message::ServerHello, Due::ClientKeyExchange);
    assert_eq!(server.feed(&handshake(&[0])), Err(hello.into()));
}

/// RFC 8446 §5.1 ignores the version of a record, and RFC 5246 appendix E.1 takes any that
/// begins with 3. Which holds shows at the end of the hello, for all of its records.
#[test]
fn the_major_version_of_an_early_record_is_judged_by_the_version_chosen() {
    for size in [1, 100] {
        for (version, foreign_is_fine) in [(TLSv1_2, false), (TLSv1_3, true)] {
            let message = first_hello(&mut client(&[version]));
            let hello = cut(&message, size);
            let last = hello.len() - (message.len() - 1) % size - 1 - 5;
            let wire = [alert(CANCELED), hello].concat();
            for at in [0, 7, 7 + 5 + size, 7 + last] {
                let mut wire = wire.clone();
                assert_eq!(wire[at + 1], 3);
                wire[at + 1] = 4;
                if foreign_is_fine {
                    let mut server = server(BOTH);
                    server.feed(&wire).unwrap();
                    assert_eq!(server.negotiated_version(), Some(version));
                } else {
                    let expected = (VersionFault::OpeningRecord.into(), vec![[2, 70]]);
                    assert_eq!(ends(BOTH, &wire), expected);
                }
            }
        }
    }
    // The record behind it has the rule of an engine that has its hello.
    let mut wire = first_hello(&mut client(&[TLSv1_2]));
    wire = cut(&wire, usize::MAX);
    wire.extend([22, 4, 3, 0, 1, 16]);
    let mut server = server(BOTH);
    assert_eq!(server.feed(&wire), Err(RecordRule::Version.into()));
    assert_eq!(server.negotiated_version(), Some(TLSv1_2));
}

/// The engine goes on with the count of what was passed over before it was there.
#[test]
fn alerts_ahead_of_the_hello_count_for_the_engine() {
    let most = usize::from(MAX_QUIET_MESSAGES.max());
    let flood = (FLOOD, vec![[2, 47]]);
    for (version, next) in [
        (TLSv1_2, record(ContentType::Handshake, &[16, 0, 0, 0])),
        (TLSv1_3, record(ContentType::ChangeCipherSpec, &[1])),
    ] {
        let hello = cut(&first_hello(&mut client(&[version])), usize::MAX);
        assert_eq!(
            ends(
                BOTH,
                &[alert(CANCELED).repeat(most), hello.clone()].concat()
            ),
            flood
        );
        let mut server = server(BOTH);
        server
            .feed(&[alert(CANCELED).repeat(most - 1), hello].concat())
            .unwrap();
        assert_eq!(server.negotiated_version(), Some(version));
        assert_eq!(server.feed(&next), Err(FLOOD));
    }
    // One that cannot be read is no message to count.
    let hello = cut(&repetitive_hello(), usize::MAX);
    let wire = [alert(CANCELED).repeat(most), hello].concat();
    assert_eq!(ends(BOTH, &wire), (padded_twice(), vec![[2, 47]]));
}

/// The version stays known, and the flight for the hello is not sent any more.
#[test]
fn an_alert_in_the_read_of_the_hello_leaves_nothing_to_say() {
    for version in [TLSv1_2, TLSv1_3] {
        let hello = cut(&first_hello(&mut client(&[version])), 1);
        let mut server = server(BOTH);
        let error = server.feed(&[hello, alert([2, 40])].concat());
        assert_eq!(error, Err(Error::AlertReceived(A::HandshakeFailure)));
        assert_eq!(server.negotiated_version(), Some(version));
        assert!(server.pop().is_empty());
    }
}

#[test]
fn a_partial_hello_has_no_negotiated_version() {
    for versions in [&[TLSv1_2][..], &[TLSv1_3], BOTH] {
        let (mut client, mut server) = (client(versions), server(versions));
        assert_eq!(client.negotiated_version(), None);
        assert_eq!(server.negotiated_version(), None);
        let hello = client.pop();
        server.feed(&hello[..5]).unwrap();
        assert_eq!(server.negotiated_version(), None);
        server.feed(&hello[5..]).unwrap();
        let chosen = versions.last().copied();
        assert_eq!(server.negotiated_version(), chosen);
        let reply = server.pop();
        client.feed(&reply[..5]).unwrap();
        assert_eq!(client.negotiated_version(), None);
        client.feed(&reply[5..]).unwrap();
        assert_eq!(client.negotiated_version(), chosen);
    }
}

#[test]
fn a_closed_opening_only_drains_its_goodbye() {
    for versions in [BOTH, &[TLSv1_2], &[TLSv1_3]] {
        let hello = cut(&first_hello(&mut client(BOTH)), 1);
        for prefix in [0, 5, 1000, hello.len() - 1] {
            let mut server = server(versions);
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

            let mut server = self::server(versions);
            server.feed(&hello[..prefix]).unwrap();
            server.abort_with_alert(A::InternalError);
            assert_eq!(answers(&mut server), [[2, 80]]);
            assert_eq!(
                server.fatal_alert_outcome(),
                super::AlertOutcome::Queued(A::InternalError)
            );
            let more = server.feed(&hello[prefix..]);
            assert_eq!(more, Err(Error::InappropriateState));
        }
    }
}

#[test]
fn nothing_follows_a_goodbye_before_the_hello() {
    let mut server = server(BOTH);
    server.close().unwrap();
    assert_eq!(server.feed(&alert([7, 7])), Err(Error::InappropriateState));
    server.abort_with_alert(A::InternalError);
    assert_eq!(answers(&mut server), [[1, 0]]);

    let mut server = self::server(BOTH);
    server.close().unwrap();
    server.abort_with_alert(A::InternalError);
    assert_eq!(
        server.fatal_alert_outcome(),
        super::AlertOutcome::Suppressed(A::InternalError)
    );
    assert_eq!(answers(&mut server), [[1, 0]]);
}

/// What was settled before a refusal stays settled, however the bytes were cut.
#[test]
fn a_version_is_known_beside_a_refusal_in_the_same_read() {
    for whole in [true, false] {
        let config = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
            .server_name("opening.example");
        let mut client = Connection::client(&config.build().unwrap()).unwrap();
        let mut server = server(BOTH);
        server.feed(&client.pop()).unwrap();
        let flight = server.pop();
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
    // A legal message length can still exceed the wire budget for version selection.
    let mut endless = vec![2, 1, 0xff, 0xfc];
    endless.resize(16384, 0);
    let endless =
        record(ContentType::Handshake, &endless).repeat(MAX_VERSION_SELECTION.max() / 16384 + 1);
    for by_caller in [false, true] {
        let mut client = client(BOTH);
        client.pop();
        let code = if by_caller {
            client.abort_with_alert(A::UserCanceled);
            80
        } else {
            let mut parts = endless.chunks(16389);
            let error = parts.find_map(|part| client.feed(part).err());
            assert_eq!(error, Some(Error::Limit(TlsLimit::VersionSelection)));
            50
        };
        assert_eq!(client.negotiated_version(), None);
        assert_eq!(client.negotiated_cipher_suite(), None);
        assert_eq!(answers(&mut client), [[2, code]]);
        assert_eq!(client.feed(&endless), Err(Error::InappropriateState));
        assert_eq!(client.negotiated_version(), None);
    }
}

/// Charge only reads that leave the version undecided. The chosen
/// engine finds the fault behind the ServerHello.
#[test]
fn a_read_that_decides_the_version_is_not_charged() {
    let junk = vec![0xff; MAX_VERSION_SELECTION.max()];
    // Each has its own bound for records that are not protected yet.
    for (version, rule) in [
        (TLSv1_2, RecordRule::PlaintextLength),
        (TLSv1_3, RecordRule::FragmentLength),
    ] {
        let mut client = client(BOTH);
        let mut server = server(&[version]);
        server.feed(&client.pop()).unwrap();
        let flight = server.pop();
        let hello = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        client.feed(&flight[..5]).unwrap();
        // The connection would cut it into chunks that stay below the bound.
        let rest = [&flight[5..hello], &junk].concat();
        assert_eq!(
            client.session.advance(|engine, _| engine.feed(&rest)),
            Err(rule.into())
        );
        assert_eq!(client.negotiated_version(), Some(version));
    }

    // Without a fault: the whole flight, and data that does not wait for our Finished.
    let mut client = client(BOTH);
    let mut server = server(&[TLSv1_3]);
    server.feed(&client.pop()).unwrap();
    let mut wire = server.pop();
    while wire.len() <= MAX_VERSION_SELECTION.max() {
        server.send_early(&[7; 16384]).unwrap();
        wire.extend(server.pop());
    }
    assert_eq!(
        client.session.advance(|engine, _| engine.feed(&wire)),
        Ok(())
    );
    assert_eq!(client.negotiated_version(), Some(TLSv1_3));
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
        client.pop();
        let error = hello.chunks(size).find_map(|part| client.feed(part).err());
        assert!(client.drive().is_ok() && !client.is_handshake_complete());
        (error.expect("it goes on"), answers(&mut client))
    });
    assert_eq!(outcomes[0], outcomes[1]);
    core::mem::replace(&mut outcomes[0], (Error::NotTls, Vec::new()))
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
                    (VersionFault::ServerHello.into(), vec![[2, 70]]),
                    "{versions:?} {version:#x}"
                );
            }
        }
    }
    // RFC 8446 §4.2.1: the extension is there to choose TLS 1.3 and nothing older.
    let old = [0, 6, 0, 43, 0, 2, 3, 3];
    for versions in [&[TLSv1_3][..], BOTH] {
        let older = ProtocolFault::SelectedVersion(Message::ServerHello);
        let expected = (older.into(), vec![[2, 47]]);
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
        let expected = (ProtocolFault::NoSecureRenegotiation.into(), vec![[2, 40]]);
        assert_eq!(answer_to(versions, &hello), expected);
    }
    let expected = (VersionFault::Tls13NotSelected.into(), vec![[2, 70]]);
    assert_eq!(answer_to(&[TLSv1_3], &hello), expected);
}

#[test]
fn tls12_plaintext_records_have_no_room_for_ciphertext_expansion() {
    for mut peer in [client(&[TLSv1_2]), server(&[TLSv1_2])] {
        peer.pop();
        assert_eq!(
            peer.feed(&[22, 3, 3, 0x40, 1]),
            Err(RecordRule::PlaintextLength.into())
        );
        assert_eq!(answers(&mut peer), [[2, 22]]);
    }
}

#[test]
fn tls12_alerts_after_version_selection() {
    for chunk in [1, usize::MAX] {
        let mut client = client(BOTH);
        let mut server = server(&[TLSv1_2]);
        server.feed(&client.pop()).unwrap();
        let flight = server.pop();
        let hello = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        let mut wire = flight[..hello].to_vec();
        wire.extend(record(ContentType::Alert, &[1, 90, 2]));
        wire.extend(record(ContentType::Alert, &[80]));
        let error = wire.chunks(chunk).find_map(|part| client.feed(part).err());
        assert_eq!(error, Some(Error::AlertReceived(A::InternalError)));
        assert_eq!(client.negotiated_version(), Some(TLSv1_2));
        assert!(client.pop().is_empty());
    }
}

#[test]
fn tls12_alerts_do_not_span_a_change_of_keys() {
    let mut client = client(BOTH);
    let mut server = server(&[TLSv1_2]);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.pop();
    client.feed(&record(ContentType::Alert, &[1])).unwrap();
    let change = record(ContentType::ChangeCipherSpec, &[1]);
    assert_eq!(
        client.feed(&change),
        Err(RecordRule::AlertInterrupted.into())
    );
    assert!(!client.is_handshake_complete());
}

/// A ChangeCipherSpec that breaks more than one rule is told the first of them. Before its turn
/// the bytes are looked at, then whether it is the first, and what it interrupts comes last.
#[test]
fn tls12_change_of_keys_has_one_order_of_faults() {
    let change = |body: &[u8]| record(ContentType::ChangeCipherSpec, body);
    let half_message = || record(ContentType::Handshake, &[20, 0]);
    let half_alert = || record(ContentType::Alert, &[1]);
    // The client waits for the keys of the server.
    let waiting = || {
        let mut client = client(&[TLSv1_2]);
        let mut server = server(&[TLSv1_2]);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        (client, server)
    };
    for (wire, rule) in [
        (
            [half_message(), Vec::new(), change(&[2])],
            RecordRule::ChangeCipherSpecContent,
        ),
        (
            [half_message(), Vec::new(), change(&[1])],
            RecordRule::HandshakeInterrupted,
        ),
        (
            [Vec::new(), half_alert(), change(&[1])],
            RecordRule::AlertInterrupted,
        ),
        (
            [change(&[1]), Vec::new(), change(&[2])],
            RecordRule::ChangeCipherSpecContent,
        ),
        (
            [change(&[1]), Vec::new(), change(&[1])],
            RecordRule::ChangeCipherSpecTwice,
        ),
    ] {
        let (mut client, _) = waiting();
        assert_eq!(client.feed(&wire.concat()), Err(rule.into()));
    }
    for alert in [half_alert(), alert(CANCELED)] {
        let (mut client, _) = waiting();
        client.feed(&half_message()).unwrap();
        assert_eq!(
            client.feed(&alert),
            Err(RecordRule::HandshakeInterrupted.into())
        );
    }
    // It is not due yet at a server without the key exchange of the client.
    let mut early = server(&[TLSv1_2]);
    early.feed(&client(&[TLSv1_2]).pop()).unwrap();
    let wire = [half_message(), change(&[1])].concat();
    assert_eq!(
        early.feed(&wire),
        Err(RecordRule::ChangeCipherSpecTurn.into())
    );
    // And never again once the handshake is over, whatever is in it.
    let (mut client, mut server) = waiting();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete());
    assert_eq!(
        client.feed(&change(&[2])),
        Err(RecordRule::ChangeCipherSpecTurn.into())
    );
}

#[test]
fn tls12_alerts_check_each_level_and_reject_empty_records() {
    for (body, rule) in [
        (&[][..], RecordRule::EmptyAlert),
        (&[7], RecordRule::AlertLevel),
        (&[1, 90, 7], RecordRule::AlertLevel),
        (&[1, 90, 7, 0], RecordRule::AlertLevel),
    ] {
        let mut server = server(&[TLSv1_2]);
        server.feed(&client(&[TLSv1_2]).pop()).unwrap();
        server.pop();
        assert_eq!(
            server.feed(&record(ContentType::Alert, body)),
            Err(rule.into())
        );
        assert_eq!(answers(&mut server), vec![[2, 50]]);
    }
}

#[test]
fn routed_hello_continues_at_the_end_of_its_record() {
    for versions in [BOTH, &[TLSv1_2], &[TLSv1_3]] {
        let config = server_config(versions);
        let mut client = client(versions);
        let mut peek = ClientHelloPeeker::default();
        let wire = cut(&first_hello(&mut client), 1);
        for byte in wire[..wire.len() - 1].chunks(1) {
            assert_eq!(peek.feed(byte), Ok((1, None)));
        }
        let tail = [&wire[wire.len() - 1..], &alert(CANCELED)].concat();
        let (used, info) = peek.feed(&tail).unwrap();
        assert_eq!(used, 1);
        assert_eq!(
            info.unwrap().server_name.as_deref(),
            Some("opening.example")
        );
        let mut server = peek.accept(&config).unwrap();
        assert_eq!(server.wire_received(), wire.len());
        assert_eq!(
            server.negotiated_version(),
            Some(if versions == [TLSv1_2] {
                TLSv1_2
            } else {
                TLSv1_3
            })
        );
        // Leave the cancellation aside. The reader returned it unconsumed.
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }
}

#[test]
fn routing_keeps_the_record_checks_and_the_quiet_budget() {
    let old = client(&[TLSv1_2]).pop();
    let mut foreign = old.clone();
    foreign[1] = 4;
    let full = [
        alert(CANCELED).repeat(usize::from(MAX_QUIET_MESSAGES.max())),
        old,
    ]
    .concat();
    let mut new = first_hello(&mut client(&[TLSv1_3]));
    new.push(0);
    for (wire, error) in [
        (foreign, VersionFault::OpeningRecord.into()),
        (full, FLOOD),
        (
            record(ContentType::Handshake, &new),
            RecordRule::BehindMessage(Message::ClientHello).into(),
        ),
    ] {
        let mut peek = ClientHelloPeeker::default();
        assert!(peek.feed(&wire).unwrap().1.is_some());
        let refused = peek.accept(&server_config(BOTH)).err().unwrap();
        assert_eq!(refused.error, error);
        assert_eq!(refused.outgoing, alert([2, error.alert().as_u8()]));
    }
}

#[test]
fn a_client_carries_early_record_checks_into_tls12() {
    for version in [TLSv1_2, TLSv1_3] {
        for change in [false, true] {
            let mut client = client(BOTH);
            let mut server = server(&[version]);
            server.feed(&client.pop()).unwrap();
            let mut flight = server.pop();
            let fault = if change {
                client
                    .feed(&record(ContentType::ChangeCipherSpec, &[1]))
                    .unwrap();
                Error::from(RecordRule::ChangeCipherSpecTurn)
            } else {
                flight[2] = 0;
                Error::from(VersionFault::OpeningRecord)
            };
            let result = flight
                .chunks(1)
                .try_for_each(|byte| client.feed(byte).map(|_| ()));
            if version == TLSv1_2 {
                assert_eq!(result, Err(fault.clone()));
                assert_eq!(answers(&mut client), [[2, fault.alert().as_u8()]]);
            } else {
                result.unwrap();
                drive_pair(&mut client, &mut server);
                assert!(client.is_handshake_complete() && server.is_handshake_complete());
            }
        }
    }
}

#[test]
fn a_client_closing_during_the_hello_can_only_drain() {
    for versions in [BOTH, &[TLSv1_2], &[TLSv1_3]] {
        let mut client = client(versions);
        let mut server = server(versions);
        server.feed(&client.pop()).unwrap();
        let reply = server.pop();
        client.feed(&reply[..6]).unwrap();
        client.close().unwrap();
        assert_eq!(answers(&mut client), [[1, 0]]);
        assert_eq!(client.feed(&reply[6..]), Err(Error::InappropriateState));
        assert_eq!(client.negotiated_version(), None);
        assert!(client.pop().is_empty());
    }
}

#[test]
fn the_certificate_can_begin_in_the_record_completing_server_hello() {
    for versions in [BOTH, &[TLSv1_2]] {
        let mut client = client(versions);
        let mut server = server(&[TLSv1_2]);
        server.feed(&client.pop()).unwrap();
        let flight = server.pop();
        let mut rest = flight.as_slice();
        let mut messages = Vec::new();
        while !rest.is_empty() {
            let parsed = crate::tls::codec::read_record(rest).unwrap().unwrap();
            assert_eq!(parsed.content_type, ContentType::Handshake);
            messages.extend_from_slice(parsed.fragment);
            rest = &rest[parsed.len..];
        }
        assert_eq!(messages[0], 2);
        let end = 4 + usize::from(u16::from_be_bytes([messages[2], messages[3]]));
        assert_eq!(messages[end], 11);
        for part in [&messages[..3], &messages[3..end + 2], &messages[end + 2..]] {
            client.feed(&record(ContentType::Handshake, part)).unwrap();
        }
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(TLSv1_2));
    }
}

#[test]
fn a_retry_rules_out_a_valid_tls12_answer_to_the_first_hello() {
    let policy = ClientPolicy::public().versions(BOTH).first_shares(&[]);
    let config = ClientConfig::builder(policy, Trust::dangerously_accept_invalid_certificates())
        .server_name("opening.example")
        .build()
        .unwrap();
    let mut client = Connection::client(&config).unwrap();
    let hello = client.pop();
    let mut old = server(&[TLSv1_2]);
    let mut new = server(&[TLSv1_3]);
    old.feed(&hello).unwrap();
    new.feed(&hello).unwrap();
    assert_eq!(old.negotiated_version(), Some(TLSv1_2));
    client.feed(&new.pop()).unwrap();
    assert!(client.hello_retry_request_used());
    assert!(!client.pop().is_empty());
    let fault = Error::from(ProtocolFault::VersionAfterRetry);
    assert_eq!(client.feed(&old.pop()), Err(fault.clone()));
    assert_eq!(answers(&mut client), [[2, fault.alert().as_u8()]]);
    assert_eq!(client.negotiated_version(), Some(TLSv1_3));
}
