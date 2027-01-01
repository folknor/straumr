use super::*;
use crate::tls::codec::write_record;
use crate::tls::{AlertDescription, AlertOutcome};
use crate::tls::{FormRule, HandshakeField, ProtocolFault};
use alloc::vec::Vec;
use straumr_crypto::cipher::AeadAlgorithm;

const FULL: Error = Error::Limit(TlsLimit::WriteKeyRecords(23_726_566));
/// The one before a change to a handshake key. Which it is shows only in the error.
const HELLO: HandshakeMessage = HandshakeMessage::ServerHello;

/// Within a handshake, with no Certificate due.
const AT: Inbound = Inbound {
    certificate: None,
    phase: crate::tls::codec::ReceivePhase::Handshaking,
};

impl ConnectionCore {
    fn traffic(&self) -> Option<&UpdateState> {
        self.traffic.as_ref()
    }
    fn skipping_early_data(&self) -> bool {
        match &self.read {
            ReadEpoch::Plaintext { skip } | ReadEpoch::Handshake { skip, .. } => skip.is_some(),
            ReadEpoch::Application { .. } => false,
        }
    }
    fn set_write_seq(&mut self, seq: u64) {
        self.write.crypter().unwrap().set_seq_for_test(seq);
    }
    fn read_tls(&mut self, bytes: &[u8]) {
        self.io.feed(bytes);
    }
    fn write_tls(&mut self) -> Vec<u8> {
        self.io.write_tls()
    }
    fn pending_output(&self) -> usize {
        self.io.pending_output()
    }
    fn take_received(&mut self) -> Vec<u8> {
        self.io.take_received()
    }
}

/// The proof that a Finished was verified, which nothing else gives.
fn finished() -> PeerFinished<crate::tls::conn::peer::ClientIdentity> {
    use crate::tls::conn::engine::Received;
    use crate::tls::conn::peer::Demand;
    use crate::tls::connection::tests::fixtures::{V13, p256_server};
    let server = p256_server(V13).0.build().unwrap();
    let Demand::Nobody(client) = Demand::of(&server.engines.common) else {
        panic!("it asks for no certificate");
    };
    let suite = crate::tls::SupportedCipherSuite::Aes128GcmSha256.params();
    let mut transcript = crate::tls::crypto::Transcript::new().with_alg(suite.hash);
    let secret = TrafficSecret::aes128([5; 32]);
    let data = secret.finished_verify_data(&transcript.current_hash());
    let message = crate::tls::codec::Finished(data.as_slice()).encode();
    let message = Received::read(&message).unwrap();
    PeerFinished::tls13(client, &secret, &mut transcript, message).unwrap()
}

/// A close that cannot be queued is reported as often as it is asked for.
#[test]
fn sealed_output_reports_a_close_that_could_not_be_queued() {
    let mut core = application_core(&TrafficSecret::aes128([6; 32]));
    core.set_write_seq(u64::MAX);
    for _ in 0..2 {
        assert_eq!(core.send_close_notify(), Err(FULL));
        assert!(core.write_tls().is_empty());
    }
}

/// A cipher that seals nothing.
fn fails(_: &Aead, _: Nonce96, _: &[u8], _: &mut [u8]) -> Result<AeadTag, AeadLengthError> {
    Err(AeadLengthError::Payload(0))
}

#[track_caller]
fn breaks(core: &mut ConnectionCore, rule: RecordRule) {
    assert_eq!(core.next_message(AT).err(), Some(rule.into()));
}

/// Both failures to build a record are ours, leave nothing behind and are kept: what fails
/// later does not replace the first.
#[test]
fn a_record_that_was_not_built_is_the_first_failure() {
    use crate::tls::InternalFault as I;
    let length = Error::Internal(I::RecordLength);
    let seal = Error::Internal(I::RecordSeal(AeadLengthError::Payload(0)));
    let long = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
    for seal_first in [false, true] {
        let mut core = application_core(&TrafficSecret::aes128([7; 32]));
        let data = ContentType::ApplicationData;
        let first = if seal_first {
            core.emit_one_record_with(data, b"x", fails);
            core.emit_one_record(data, &long);
            &seal
        } else {
            core.emit_one_record(data, &long);
            core.emit_record_with(data, b"x", fails);
            &length
        };
        assert_eq!(core.check_write_error().as_ref(), Err(first));
        assert_eq!(core.send_application_data(b"y").as_ref(), Err(first));
        assert_eq!(core.send_close_notify().as_ref(), Err(first));
        core.send_alert(AlertDescription::InternalError);
        assert_eq!(
            core.fatal_alert_outcome(),
            AlertOutcome::Failed(AlertDescription::InternalError)
        );
        assert_eq!(core.pending_output(), 0);
    }
}

#[test]
fn a_failed_fragment_stops_the_flight() {
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    core.emit_handshake(b"hello").unwrap();
    let prefix = core.io.output.buffer().clone();
    core.set_write(crypter(&TrafficSecret::aes128([1; 32])));
    let attempts = core::cell::Cell::new(0);
    core.emit_record_with(
        ContentType::Handshake,
        &alloc::vec![0; 2 * MAX_PLAINTEXT_FRAGMENT + 1],
        |_: &Aead, _, _: &[u8], _: &mut [u8]| {
            attempts.set(attempts.get() + 1);
            Err(AeadLengthError::Payload(0))
        },
    );
    let first = core.check_write_error().unwrap_err();
    // Only the first of three fragments was attempted, and that has used its number.
    assert_eq!(attempts.get(), 1);
    assert_eq!(core.write_seq().map(|n| n.0), Some(1));
    core.set_write(crypter(&TrafficSecret::aes128([2; 32])));
    core.emit_ccs().unwrap_err();
    core.emit_handshake(b"later").unwrap_err();
    assert_eq!(core.write_seq().map(|n| n.0), Some(0));
    assert_eq!(core.write_tls(), prefix);
    assert_eq!(core.check_write_error(), Err(first));
}

/// Room under the key is asked for before room in the queue. TLS 1.2 has it the other
/// way round.
#[test]
fn a_write_that_no_key_carries_is_refused_before_the_queue() {
    let mut core = application_core(&TrafficSecret::aes128([8; 32]));
    core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max();
    core.set_write_seq(crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max());
    core.io
        .output
        .buffer()
        .resize(crate::tls::limits::MAX_PENDING_OUTPUT, 0);
    assert_eq!(core.send_application_data(b"x"), Err(FULL.before_write()));
    core.set_write_seq(0);
    assert_eq!(
        core.send_application_data(b"x"),
        Err(Error::OutputBufferFull)
    );
}

fn crypter(secret: &TrafficSecret) -> RecordCrypter {
    secret.crypter()
}

/// A client core whose read side is the handshake key under `secret`.
fn handshake_reader(secret: &TrafficSecret) -> ConnectionCore {
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    core.install_handshake_read(HELLO, crypter(secret), None)
        .unwrap();
    core
}

/// A core in the application epoch, reading and writing under `secret`.
fn application_core(secret: &TrafficSecret) -> ConnectionCore {
    let mut core = handshake_reader(secret);
    core.set_write(crypter(secret));
    let read = Box::new(secret.clone());
    core.install_application(&finished(), read.clone()).unwrap();
    core.open_application_write(read).unwrap();
    core
}

/// The same key again would start with the nonces that it began with.
#[test]
fn our_application_key_is_installed_once() {
    let secret = Box::new(TrafficSecret::aes128([9; 32]));
    let mut core = handshake_reader(&secret);
    let state = Err(Error::Internal(InternalFault::RecordEpoch));
    assert_eq!(core.open_application_write(secret.clone()), state);
    core.set_write(crypter(&secret));
    core.install_application(&finished(), secret.clone())
        .unwrap();
    assert_eq!(core.send_application_data(b"x"), state);
    assert_eq!(core.request_key_update(), state);
    assert_eq!(core.open_application_write(secret.clone()), Ok(()));
    core.send_application_data(b"x").unwrap();
    assert_eq!(core.open_application_write(secret.clone()), state);
    assert_eq!(core.write_seq().map(|n| n.0), Some(1));
    // Nor is there another epoch behind this one.
    let again = core.install_application(&finished(), secret);
    assert_eq!(again, state);
}

#[test]
fn key_update_checks_the_peer_before_the_epoch() {
    use crate::tls::InternalFault as I;
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    let body = HandshakeMessage::KeyUpdate.field(HandshakeField::Body);
    assert_eq!(
        core.receive_key_update(&[]),
        Err(body.breaks(FormRule::Short))
    );
    assert_eq!(
        core.receive_key_update(&[2]),
        Err(ProtocolFault::UpdateRequest.into())
    );
    assert_eq!(
        core.receive_key_update(&[0]),
        Err(Error::Internal(I::MissingTrafficSecrets))
    );
    let mut core = application_core(&TrafficSecret::aes128([7; 32]));
    core.read = ReadEpoch::Plaintext { skip: None };
    assert_eq!(
        core.receive_key_update(&[0]),
        Err(Error::Internal(I::MissingApplicationEpoch))
    );
    core.io.hs_pending.push(&[0]);
    let behind = RecordRule::BehindMessage(HandshakeMessage::KeyUpdate);
    assert_eq!(core.receive_key_update(&[0]), Err(behind.into()));
}

/// RFC 8446 sections 5.1 and 5.2: the legacy record version does not affect
/// negotiation, but the received header is the additional data.
#[test]
fn legacy_record_version_is_ignored_but_authenticated() {
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    core.read_tls(&[22, 3, 0, 0, 4, 1, 0, 0, 0]);
    assert!(matches!(
        core.next_message(AT),
        Ok(Some(Incoming::Handshake(_)))
    ));
    let secret = TrafficSecret::aes128([7; 32]);
    core.install_handshake_read(HELLO, crypter(&secret), None)
        .unwrap();
    let mut wire = crypter(&secret)
        .encrypt(ContentType::ApplicationData, b"test")
        .unwrap();
    wire[2] = 1;
    core.read_tls(&wire);
    assert!(matches!(core.next_message(AT), Err(Error::BadRecordMac)));
}

/// `emit_handshake` handed the whole message to the record
/// crypter, which refuses anything past 2¹⁴ bytes, so a long
/// `Certificate` latched a failure and never went out. Every
/// emit path now splits at the record cap - the protocol's 2¹⁴, or the
/// peer's `record_size_limit` (minus the inner type byte) for protected
/// records - while unprotected records honour only the protocol cap
/// (RFC 8449 §4: "Unprotected messages are not subject to this limit").
#[test]
fn emit_paths_fragment_at_the_record_cap() {
    use crate::tls::codec::{ParsedRecord, read_record};

    fn records(wire: &[u8]) -> Vec<(ContentType, usize)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < wire.len() {
            let ParsedRecord {
                content_type,
                fragment,
                len,
                ..
            } = read_record(&wire[off..]).unwrap().expect("whole records");
            out.push((content_type, fragment.len()));
            off += len;
        }
        out
    }

    // Plaintext: a 40 000-byte handshake message spans three records of
    // at most 2^14 bytes, and the peer's limit does not apply.
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    core.set_peer_record_size_limit(crate::tls::limits::PeerLimit::decode(64).unwrap());
    core.emit_handshake(&alloc::vec![0u8; 40_000]).unwrap();
    assert!(core.check_write_error().is_ok());
    let recs = records(&core.write_tls());
    assert_eq!(
        recs,
        [
            (ContentType::Handshake, MAX_PLAINTEXT_FRAGMENT),
            (ContentType::Handshake, MAX_PLAINTEXT_FRAGMENT),
            (ContentType::Handshake, 40_000 - 2 * MAX_PLAINTEXT_FRAGMENT),
        ]
    );

    // Protected: the same message under a peer limit of 100 goes out in
    // records whose content is at most 99 bytes (+ type byte + tag).
    let secret = TrafficSecret::aes128([0x77u8; 32]);
    core.set_write(crypter(&secret));
    core.set_peer_record_size_limit(crate::tls::limits::PeerLimit::decode(100).unwrap());
    core.emit_handshake(&alloc::vec![0u8; 1000]).unwrap();
    assert!(core.check_write_error().is_ok());
    let recs = records(&core.write_tls());
    assert_eq!(recs.len(), 1000_usize.div_ceil(99));
    assert!(
        recs.iter()
            .all(|(ct, len)| *ct == ContentType::ApplicationData && *len <= 100 + AEAD_TAG_LEN)
    );

    // And without a peer limit the protocol cap applies to protected
    // records too: 2^14 + 1 bytes is two records, not a latched
    // failure.
    let mut core = application_core(&secret);
    core.send_application_data(&alloc::vec![0u8; MAX_PLAINTEXT_FRAGMENT + 1])
        .unwrap();
    let recs = records(&core.write_tls());
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].1, MAX_PLAINTEXT_FRAGMENT + 1 + AEAD_TAG_LEN);
    assert_eq!(recs[1].1, 1 + 1 + AEAD_TAG_LEN);
    // An empty application-data record (traffic-analysis padding) is
    // still one record, not zero.
    core.send_application_data(&[]).unwrap();
    assert_eq!(records(&core.write_tls()).len(), 1);
}

/// RFC 8446 §5.1's interleaving rule was not enforced - while a
/// handshake message was only partly received, an alert or
/// application-data record was dispatched normally. Any record other
/// than the message's continuation is now `unexpected_message`, on the
/// plaintext and the protected path alike; the continuation itself
/// still reassembles.
#[test]
fn records_interleaved_into_a_partial_handshake_message_are_refused() {
    // A handshake header claiming a 32-byte body, split 4 + 10 | 22.
    let mut msg = alloc::vec![0x08, 0x00, 0x00, 32];
    msg.extend_from_slice(&[0xabu8; 32]);
    let (first, rest) = msg.split_at(14);

    fn plain(ct: ContentType, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_record(&mut out, ct, ProtocolVersion::TLSv1_2, body).unwrap();
        out
    }

    // Positive control: the continuation completes the message.
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    core.read_tls(&plain(ContentType::Handshake, first));
    core.read_tls(&plain(ContentType::Handshake, rest));
    assert!(matches!(core.next_message(AT), Ok(Some(Incoming::Handshake(m))) if m == msg));

    // Only completion spends the last slot, even across two records.
    let mut limited = ConnectionCore::new(Role::Client, RecordBuffers::default());
    for _ in 1..crate::tls::limits::MAX_QUIET_MESSAGES.max() {
        limited.io.budget.control().unwrap();
    }
    limited.read_tls(&plain(ContentType::Handshake, first));
    assert!(matches!(limited.next_message(AT), Ok(None)));
    limited.read_tls(&plain(ContentType::Handshake, rest));
    assert!(matches!(
        limited.next_message(AT),
        Ok(Some(Incoming::Handshake(_)))
    ));
    limited.read_tls(&plain(ContentType::Handshake, &msg));
    assert!(matches!(
        limited.next_message(AT),
        Err(Error::Limit(TlsLimit::QuietMessages))
    ));

    // Plaintext alert, or a middlebox CCS, between the fragments.
    for (ct, body) in [
        (ContentType::Alert, &[2u8, 40][..]),
        (ContentType::ChangeCipherSpec, &[1u8][..]),
    ] {
        let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
        core.read_tls(&plain(ContentType::Handshake, first));
        core.read_tls(&plain(ct, body));
        core.read_tls(&plain(ContentType::Handshake, rest));
        breaks(&mut core, RecordRule::HandshakeInterrupted);
    }

    // Protected: inner application data or an alert between the
    // fragments, in the handshake and the application epoch.
    let secret = TrafficSecret::aes128([0x44u8; 32]);
    for application in [false, true] {
        for (ct, body) in [
            (ContentType::ApplicationData, &b"sneaky"[..]),
            (ContentType::ApplicationData, &b""[..]),
            (ContentType::Alert, &[1u8, 0][..]),
        ] {
            let mut peer = crypter(&secret);
            let mut core = if application {
                application_core(&secret)
            } else {
                handshake_reader(&secret)
            };
            core.read_tls(&peer.encrypt(ContentType::Handshake, first).unwrap());
            core.read_tls(&peer.encrypt(ct, body).unwrap());
            core.read_tls(&peer.encrypt(ContentType::Handshake, rest).unwrap());
            breaks(&mut core, RecordRule::HandshakeInterrupted);
            assert!(
                core.take_received().is_empty(),
                "interleaved application data must not be delivered"
            );
        }
    }

    // Protected positive control.
    let mut peer = crypter(&secret);
    let mut core = handshake_reader(&secret);
    core.read_tls(&peer.encrypt(ContentType::Handshake, first).unwrap());
    core.read_tls(&peer.encrypt(ContentType::Handshake, rest).unwrap());
    assert!(matches!(core.next_message(AT), Ok(Some(Incoming::Handshake(m))) if m == msg));
}

/// The write side silently dropped records once the per-key
/// record-sequence cap was reached - `send_application_data`,
/// `send_alert` and `send_close_notify` all became no-ops while still
/// reporting success. The failure must latch and be observable.
#[test]
fn write_side_cap_latches_instead_of_silently_dropping() {
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    let secret = TrafficSecret::aes128([0x5au8; 32]);
    let mut c = crypter(&secret);
    // Park the counter one record below the cap: the first record still
    // goes out, the second cannot be protected.
    c.set_seq_for_test(
        crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max() - 1,
    );
    core.set_write(c);

    core.emit_record(ContentType::ApplicationData, b"last one through");
    assert!(core.check_write_error().is_ok());
    let queued = core.write_tls().len();
    assert!(queued > 0, "the first record must reach the wire");

    core.emit_record(
        ContentType::ApplicationData,
        b"this one cannot be protected",
    );
    assert!(
        matches!(core.check_write_error(), Err(FULL)),
        "a dropped record must surface, not be swallowed"
    );
    assert!(
        core.write_tls().is_empty(),
        "nothing was queued for the failed record"
    );
    // The latch is sticky: a close_notify after the cap is equally lost,
    // and the caller must keep seeing the error.
    assert_eq!(core.send_close_notify(), Err(FULL));
    assert!(!core.sent_close_notify());
    assert!(matches!(core.check_write_error(), Err(FULL)));
}

/// Rejected 0-RTT killed the connection. RFC 8446 §4.2.10 wants
/// the undecryptable early-data records skipped, and - because
/// `RecordCrypter::decrypt` used to consume a sequence number before the
/// AEAD check - the skip must NOT advance the read sequence number, or
/// the peer's real flight would never line up again.
#[test]
fn skip_early_data_discards_records_without_burning_read_sequence_numbers() {
    // Two independent keys: `real` is the handshake key both sides agree
    // on, `stale` stands in for the 0-RTT key the server never installed.
    let real_secret = TrafficSecret::aes128([0x11u8; 32]);
    let stale_secret = TrafficSecret::aes128([0x22u8; 32]);
    let mut peer_writer = crypter(&real_secret);

    // The skip window is armed in plaintext (on the ClientHello) and
    // carries into the handshake epoch.
    let mut core = ConnectionCore::new(Role::Server, RecordBuffers::default());
    core.skip_rejected_early_data(64 * 1024);
    core.install_handshake_read(HELLO, crypter(&real_secret), None)
        .unwrap();

    // Three records the reader cannot decrypt (the "early data"), then a
    // genuine handshake record at read sequence number 0.
    let mut wire = Vec::new();
    let mut stale = crypter(&stale_secret);
    for _ in 0..3 {
        wire.extend_from_slice(
            &stale
                .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
                .unwrap(),
        );
    }
    wire.extend_from_slice(
        &peer_writer
            .encrypt(ContentType::Handshake, &[20, 0, 0, 1, 0xaa])
            .unwrap(),
    );
    core.read_tls(&wire);

    assert!(matches!(
        core.next_message(AT),
        Ok(Some(Incoming::Handshake(m))) if m == [20, 0, 0, 1, 0xaa]
    ));
    assert!(
        !core.skipping_early_data(),
        "the first record that deprotects closes the skip window"
    );

    // With the window closed, a bad record is fatal again.
    let mut junk = Vec::new();
    junk.extend_from_slice(
        &stale
            .encrypt(ContentType::ApplicationData, b"late junk")
            .unwrap(),
    );
    core.read_tls(&junk);
    assert!(matches!(core.next_message(AT), Err(Error::BadRecordMac)));
}

/// A client sends its alert in plaintext as long as it has put no key to use, which
/// ends with the first of its records that opens, whatever that was. A server has a
/// key as soon as its ServerHello is out.
#[test]
fn a_server_takes_a_plaintext_alert_until_a_record_opens() {
    let secret = TrafficSecret::aes128([0x11; 32]);
    let plain = |body: &[u8]| {
        let mut out = Vec::new();
        write_record(&mut out, ContentType::Alert, ProtocolVersion::TLSv1_2, body).unwrap();
        out
    };
    let fatal = plain(&[2, 40]);
    let canceled = plain(&[1, 90]);
    let ccs = [20, 3, 3, 0, 1, 1];
    // Under a key that nobody here has.
    let early = crypter(&TrafficSecret::aes128([0x22; 32]))
        .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
        .unwrap();
    let server = |skip: Option<usize>| {
        let mut core = ConnectionCore::new(Role::Server, RecordBuffers::default());
        if let Some(budget) = skip {
            core.skip_rejected_early_data(budget);
        }
        core.install_handshake_read(HELLO, crypter(&secret), None)
            .unwrap();
        core
    };
    let hears = |core: &mut ConnectionCore, action: &AlertAction| {
        let heard = core.next_message(AT);
        assert!(matches!(heard, Ok(Some(Incoming::Alerts(a))) if a == *action));
    };
    let refused = AlertAction::Fatal(AlertDescription::HandshakeFailure);

    let mut core = server(None);
    core.read_tls(&[&ccs[..], &canceled, &ccs, &fatal].concat());
    hears(&mut core, &AlertAction::Continue);
    hears(&mut core, &refused);

    let mut core = server(Some(2 * early.len()));
    core.read_tls(&[&early[..], &early, &fatal].concat());
    hears(&mut core, &refused);
    // What did not open ends the connection first where it is not to be skipped.
    for (budget, expected) in [
        (None, Error::BadRecordMac),
        (
            Some(2 * early.len() - 1),
            Error::Limit(TlsLimit::EarlyDataSkip),
        ),
    ] {
        let mut core = server(budget);
        core.read_tls(&[&early[..], &early, &fatal].concat());
        assert_eq!(core.next_message(AT).err(), Some(expected));
    }

    // Not one that can be read, but one that may be there.
    for (body, rule) in [
        (&[][..], RecordRule::AlertLength),
        (&[2], RecordRule::AlertLength),
        (&[2, 40, 2, 40], RecordRule::AlertLength),
        (&[7, 40], RecordRule::AlertLevel),
    ] {
        let mut core = server(None);
        core.read_tls(&plain(body));
        breaks(&mut core, rule);
    }

    // Neither a cancellation nor a message of the handshake moves the epoch on.
    for (content_type, body) in [
        (ContentType::Alert, &[1, 90][..]),
        (ContentType::Handshake, &[11, 0, 0, 0]),
    ] {
        for late in [&fatal, &canceled, &plain(&[])] {
            let mut core = server(None);
            core.read_tls(&crypter(&secret).encrypt(content_type, body).unwrap());
            assert!(matches!(core.next_message(AT), Ok(Some(_))));
            core.read_tls(late);
            breaks(&mut core, RecordRule::PlaintextAlert);
        }
    }

    // A client takes none from its server, though it has opened nothing yet.
    let mut core = handshake_reader(&secret);
    core.read_tls(&fatal);
    breaks(&mut core, RecordRule::PlaintextAlert);
    // The key of the application starts to count again, and that changes nothing.
    for role in [Role::Client, Role::Server] {
        let mut core = application_core(&secret);
        core.role = role;
        core.read_tls(&fatal);
        breaks(&mut core, RecordRule::PlaintextAlert);
    }
}

/// The skip budget is finite: past it a record that does not open is fatal again,
/// so an attacker cannot make us burn unbounded work discarding records.
/// A record costs its header too, so empty ones do not go on forever.
#[test]
fn skip_early_data_budget_is_bounded() {
    let mut core = ConnectionCore::new(Role::Server, RecordBuffers::default());
    core.skip_rejected_early_data(64);
    core.install_handshake_read(HELLO, crypter(&TrafficSecret::aes128([0x11u8; 32])), None)
        .unwrap();
    let mut stale = crypter(&TrafficSecret::aes128([0x22u8; 32]));
    let mut wire = Vec::new();
    for _ in 0..4 {
        wire.extend_from_slice(
            &stale
                .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
                .unwrap(),
        );
    }
    core.read_tls(&wire);
    assert!(matches!(
        core.next_message(AT),
        Err(Error::Limit(TlsLimit::EarlyDataSkip))
    ));

    // Shorter than a tag too: a suite of another server can have an
    // eight-byte one.
    for (keyed, len) in [(false, 0u8), (true, 0), (true, 10), (true, 17)] {
        let mut record = alloc::vec![23, 3, 3, 0, len];
        record.resize(RECORD_HEADER_LEN + usize::from(len), 0);
        let mut core = ConnectionCore::new(Role::Server, RecordBuffers::default());
        core.skip_rejected_early_data(3 * record.len());
        if keyed {
            core.install_handshake_read(HELLO, crypter(&TrafficSecret::aes128([0x11u8; 32])), None)
                .unwrap();
        }
        for _ in 0..3 {
            core.read_tls(&record);
            assert!(matches!(core.next_message(AT), Ok(None)), "{keyed}");
        }
        assert!(core.skipping_early_data(), "an empty window is one");
        core.read_tls(&record);
        let (limit, code) = if keyed {
            (TlsLimit::EarlyDataSkip, 20)
        } else {
            (TlsLimit::EarlyDataSkipAfterRetry, 10)
        };
        let error = core.next_message(AT).err().unwrap();
        assert_eq!(error, Error::Limit(limit), "{len}");
        assert_eq!(error.alert().as_u8(), code);
        assert!(!core.skipping_early_data());
    }
}

/// After a HelloRetryRequest the client's early data ends where its second
/// ClientHello begins, not where that is complete.
#[test]
fn the_second_hello_ends_the_early_data() {
    let early = [23, 3, 3, 0, 4, 1, 2, 3, 4];
    for whole in [false, true] {
        let mut core = ConnectionCore::new(Role::Server, RecordBuffers::default());
        core.skip_rejected_early_data(1024);
        core.read_tls(&early);
        assert!(matches!(core.next_message(AT), Ok(None)));
        let hello = [22, 3, 3, 0, 5, 1, 0, 0, 1, 7];
        if whole {
            core.read_tls(&hello);
            assert!(matches!(
                core.next_message(AT),
                Ok(Some(Incoming::Handshake(_)))
            ));
        } else {
            core.read_tls(&[22, 3, 3, 0, 2, 1, 0]);
            assert!(matches!(core.next_message(AT), Ok(None)));
        }
        assert!(!core.skipping_early_data());
        core.read_tls(&early);
        breaks(&mut core, RecordRule::ApplicationDataWithoutKey);
    }
}

/// Application plaintext must not be buffered before the handshake
/// completes: under mTLS a peer that has completed key exchange but not
/// yet authenticated could otherwise deposit bytes an application reads
/// off the error path. The handshake epoch refuses the record outright.
#[test]
fn application_data_is_not_buffered_before_the_handshake_completes() {
    let secret = TrafficSecret::aes128([0x33u8; 32]);
    let mut peer = crypter(&secret);
    let mut core = handshake_reader(&secret);
    core.read_tls(
        &peer
            .encrypt(ContentType::ApplicationData, b"unauthenticated")
            .unwrap(),
    );
    breaks(&mut core, RecordRule::EarlyApplicationData);
    assert!(
        core.take_received().is_empty(),
        "plaintext must not be readable before the handshake completes"
    );
}

/// RFC 8446 §5: no `change_cipher_spec` after the peer's verified
/// Finished.
#[test]
fn ccs_after_peer_finished_is_unexpected() {
    let secret = TrafficSecret::aes128([0x55u8; 32]);
    let mut core = handshake_reader(&secret);
    let ccs = [20u8, 3, 3, 0, 1, 1];
    core.read_tls(&ccs);
    assert!(matches!(core.next_message(AT), Ok(None)));
    let mut core = application_core(&secret);
    core.read_tls(&ccs);
    breaks(&mut core, RecordRule::ChangeCipherSpecTurn);
}

/// A protected alert that is empty is told apart from one with a wrong length, and is
/// `unexpected_message` (RFC 8446 §5.4). So is what may not be in a protected record at all.
#[test]
fn what_a_protected_record_may_not_have() {
    let secret = TrafficSecret::aes128([0x55u8; 32]);
    for (content_type, content, rule, code) in [
        (
            ContentType::Alert,
            &[][..],
            RecordRule::EmptyProtectedAlert,
            10,
        ),
        (ContentType::Alert, &[2], RecordRule::AlertLength, 50),
        (ContentType::Handshake, &[], RecordRule::EmptyHandshake, 10),
        (
            ContentType::ChangeCipherSpec,
            &[1],
            RecordRule::ProtectedChangeCipherSpec,
            10,
        ),
        (ContentType::from_u8(99), &[1], RecordRule::UnknownType, 10),
    ] {
        for mut core in [handshake_reader(&secret), application_core(&secret)] {
            core.read_tls(&crypter(&secret).encrypt(content_type, content).unwrap());
            let error = core.next_message(AT).err().unwrap();
            assert_eq!(error, rule.into());
            assert_eq!(error.alert().as_u8(), code);
        }
    }
}

/// A `KeyUpdate` reply owed when our `close_notify` is queued is dropped
/// with the write side: nothing follows our `close_notify`.
#[test]
fn key_update_reply_is_not_sent_after_close_notify() {
    let secret = TrafficSecret::aes128([0x99u8; 32]);
    let mut core = application_core(&secret);
    core.traffic.as_mut().unwrap().reply_pending = true;
    core.send_close_notify().unwrap();
    let queued = core.write_tls();
    core.discharge_key_update_reply().unwrap();
    assert!(core.write_tls().is_empty());
    assert!(!queued.is_empty());
    assert_eq!(core.traffic().unwrap().sent, 0);
}

#[test]
fn sealed_output_plans_multiple_updates_and_the_final_key() {
    let mut core = application_core(&TrafficSecret::aes128([16; 32]));
    let traffic = core.traffic.as_mut().unwrap();
    let interval = usize::try_from(KEY_UPDATE_SOFT_LIMIT).unwrap();
    let hard =
        usize::try_from(crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max())
            .unwrap();
    let seq = KEY_UPDATE_SOFT_LIMIT - 1;
    traffic.sent = MAX_SENT_KEY_UPDATES.max() - 2;
    let count = 1 + interval + hard;
    let updates = traffic
        .updates_for_write(&core.write, crate::tls::crypto::RecordNumber(seq), count)
        .unwrap();
    assert_eq!(updates.len(), 2);
    assert!(updates.eq([1, 1 + interval]));
    assert!(matches!(
        traffic.updates_for_write(
            &core.write,
            crate::tls::crypto::RecordNumber(seq),
            count + 1
        ),
        Err(FULL)
    ));
    traffic.reply_pending = true;
    let updates = traffic
        .updates_for_write(
            &core.write,
            crate::tls::crypto::RecordNumber(seq),
            count - 1,
        )
        .unwrap();
    assert!(updates.eq([0, interval]));
    assert!(matches!(
        traffic.updates_for_write(&core.write, crate::tls::crypto::RecordNumber(seq), count),
        Err(FULL)
    ));
}

#[test]
fn sealed_output_includes_a_key_update_even_between_fragments() {
    use crate::tls::limits::MAX_PENDING_OUTPUT;
    for reply in [false, true] {
        let mut core = application_core(&TrafficSecret::aes128([17; 32]));
        core.set_peer_record_size_limit(crate::tls::limits::PeerLimit::decode(64).unwrap());
        core.traffic.as_mut().unwrap().reply_pending = reply;
        let seq = if reply { 0 } else { KEY_UPDATE_SOFT_LIMIT - 1 };
        core.set_write_seq(seq);
        // Two records of 63 and 1 bytes, plus one five-byte KeyUpdate.
        let overhead = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
        let pending = MAX_PENDING_OUTPUT - (64 + KeyUpdate::ENCODED_LEN + 3 * overhead);
        core.io.output.buffer().resize(pending, 0);
        assert_eq!(
            core.send_application_data(&[0; 65]),
            Err(Error::OutputBufferFull)
        );
        assert_eq!(core.pending_output(), pending);
        assert_eq!(core.write_seq().map(|n| n.0), Some(seq));
        assert_eq!(core.traffic().unwrap().sent, 0);
        core.send_application_data(&[0; 64]).unwrap();
        assert_eq!(core.pending_output(), MAX_PENDING_OUTPUT);
        assert_eq!(core.traffic().unwrap().sent, 1);
        assert_eq!(
            core.write_seq().map(|n| n.0),
            Some(if reply { 2 } else { 1 })
        );
    }
}

#[test]
fn sealed_output_at_the_last_key_refuses_a_whole_write() {
    let mut core = application_core(&TrafficSecret::aes128([18; 32]));
    core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max();
    let seq = crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max() - 1;
    core.set_write_seq(seq);
    let data = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
    assert_eq!(core.send_application_data(&data), Err(FULL.before_write()));
    assert_eq!(core.pending_output(), 0);
    assert_eq!(core.write_seq().map(|n| n.0), Some(seq));
    core.send_close_notify().unwrap();
    core.check_write_error().unwrap();
    assert!(!core.write_tls().is_empty());
}

/// RFC 9846 §4.7.3: a sender has 2^48-1 updates. With none left it cannot
/// rekey, and passes over a request, but goes on sending.
#[test]
fn there_is_a_last_key_update() {
    let secret = TrafficSecret::aes128([0x9au8; 32]);
    let mut core = application_core(&secret);
    core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max() - 1;
    core.request_key_update().unwrap();
    let spent = Err(Error::WriteRefused(crate::tls::WriteLimit::KeyUpdates));
    assert_eq!(core.request_key_update(), spent);
    // Even a write that has failed before does not come first.
    core.io.output.fail(FULL);
    assert_eq!(core.request_key_update(), spent);
    core.io.output = Default::default();
    assert_eq!(core.traffic().unwrap().sent, MAX_SENT_KEY_UPDATES.max());
    core.write_tls();
    for _ in 0..2 {
        core.traffic.as_mut().unwrap().reply_pending = true;
        core.discharge_key_update_reply().unwrap();
        assert!(core.write_tls().is_empty());
        core.send_application_data(b"x").unwrap();
        assert!(!core.write_tls().is_empty());
    }
    // The key it is left with has its whole budget, and a write of several
    // records does not stop within it.
    core.set_write_seq(KEY_UPDATE_SOFT_LIMIT);
    let data = alloc::vec![7; 3 * MAX_PLAINTEXT_FRAGMENT];
    core.send_application_data(&data).unwrap();
    assert_eq!(
        core.write_seq().map(|n| n.0),
        Some(KEY_UPDATE_SOFT_LIMIT + 3)
    );
}

/// An update split over two records is not the only one under the key it
/// retires, so it extends no run. Whatever it asks for, the budget for messages
/// without data ends a stream of them, and data begins that again. The
/// answers to our own requests are not charged.
#[test]
fn split_key_updates_end_at_the_quiet_budget() {
    use crate::tls::limits::{MAX_CONSECUTIVE_KEY_UPDATES, MAX_QUIET_MESSAGES};

    struct Peer {
        secret: TrafficSecret,
        write: RecordCrypter,
    }
    impl Peer {
        fn update(&mut self, request_update: bool) -> Vec<u8> {
            let message = (if request_update {
                KeyUpdate::Requested
            } else {
                KeyUpdate::NotRequested
            })
            .encode();
            let (first, rest) = message.split_at(2);
            let mut wire = self.write.encrypt(ContentType::Handshake, first).unwrap();
            wire.extend(self.write.encrypt(ContentType::Handshake, rest).unwrap());
            self.secret = self.secret.next();
            self.write = crypter(&self.secret);
            wire
        }
    }
    fn take(core: &mut ConnectionCore, wire: &[u8]) -> Result<(), Error> {
        core.read_tls(wire);
        match core.next_message(AT)? {
            Some(Incoming::PostHandshake) => Ok(()),
            _ => panic!("a whole update"),
        }
    }

    let secret = TrafficSecret::aes128([0x46u8; 32]);
    for request_update in [false, true] {
        let mut core = application_core(&secret);
        let mut peer = Peer {
            secret: secret.clone(),
            write: crypter(&secret),
        };
        for _ in 0..2 {
            for _ in 0..MAX_QUIET_MESSAGES.max() {
                take(&mut core, &peer.update(request_update)).unwrap();
            }
            core.read_tls(
                &peer
                    .write
                    .encrypt(ContentType::ApplicationData, b"x")
                    .unwrap(),
            );
            assert!(matches!(
                core.next_message(AT),
                Ok(Some(Incoming::ApplicationData))
            ));
        }
        for _ in 0..MAX_QUIET_MESSAGES.max() {
            take(&mut core, &peer.update(request_update)).unwrap();
        }
        core.traffic.as_mut().unwrap().asked = true;
        take(&mut core, &peer.update(false)).unwrap();
        assert!(core.traffic.as_ref().unwrap().consecutive <= MAX_CONSECUTIVE_KEY_UPDATES.max());
        assert_eq!(
            take(&mut core, &peer.update(request_update)),
            Err(Error::Limit(TlsLimit::QuietMessages))
        );
    }

    let mut core = application_core(&secret);
    let mut peer = Peer {
        secret: secret.clone(),
        write: crypter(&secret),
    };
    for _ in 0..2 * MAX_QUIET_MESSAGES.max() {
        core.traffic.as_mut().unwrap().asked = true;
        take(&mut core, &peer.update(false)).unwrap();
    }
}

/// RFC 8446 §5.1: a plaintext record longer than 2^14 bytes is a
/// `record_overflow` even though the record layer's framing allows the
/// ciphertext ceiling of 2^14 + 256.
#[test]
fn oversized_plaintext_record_is_record_overflow() {
    let mut core = ConnectionCore::new(Role::Client, RecordBuffers::default());
    let mut wire = alloc::vec![22u8, 0x03, 0x03];
    let length = u16::try_from(MAX_PLAINTEXT_FRAGMENT + 1).unwrap();
    wire.extend_from_slice(&length.to_be_bytes());
    wire.extend(core::iter::repeat_n(0u8, MAX_PLAINTEXT_FRAGMENT + 1));
    core.read_tls(&wire);
    breaks(&mut core, RecordRule::PlaintextLength);
}

/// The reply that is owed still goes out before our next application record when no drain
/// ends in between (RFC 8446 §4.6.3: "prior to sending its next Application Data record"),
/// and only once.
#[test]
fn deferred_key_update_reply_precedes_next_application_record() {
    let mut secret = TrafficSecret::aes128([0x31; 32]);
    let mut core = application_core(&secret);
    for _ in 0..2 {
        let update = KeyUpdate::Requested.encode();
        core.read_tls(
            &crypter(&secret)
                .encrypt(ContentType::Handshake, &update)
                .unwrap(),
        );
        assert!(matches!(
            core.next_message(AT),
            Ok(Some(Incoming::PostHandshake))
        ));
        secret = secret.next();
    }
    assert!(core.write_tls().is_empty(), "the reply is deferred");
    core.send_application_data(b"data").unwrap();
    // One update under the first key, and the data under the next.
    let wire = core.write_tls();
    let mut key = TrafficSecret::aes128([0x31; 32]);
    let mut at = 0;
    for (kind, content) in [
        (
            ContentType::Handshake,
            &KeyUpdate::NotRequested.encode()[..],
        ),
        (ContentType::ApplicationData, b"data"),
    ] {
        let record = read_record(&wire[at..]).unwrap().unwrap();
        let opened = crypter(&key).decrypt(&record.header, record.fragment);
        assert_eq!(opened, Ok((kind, content.to_vec())));
        at += record.len;
        key = key.next();
    }
    assert_eq!(at, wire.len());
    core.send_application_data(b"more").unwrap();
    assert_eq!(core.traffic().unwrap().sent, 1);
}

/// The write side used to drop records silently once the
/// per-key sequence cap was hit. It must now rekey itself before that
/// point (RFC 8446 §5.5) so a long-lived connection keeps transmitting.
#[test]
fn write_side_rekeys_before_the_per_key_record_cap() {
    let mut core = application_core(&TrafficSecret::aes128([0x32; 32]));
    // The first fragment reaches the threshold. The second must rekey.
    core.set_write_seq(KEY_UPDATE_SOFT_LIMIT - 1);
    core.send_application_data(&alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1])
        .unwrap();
    assert_eq!(core.write_seq().map(|n| n.0), Some(1));
    assert_eq!(core.traffic().unwrap().sent, 1);

    // The first application fragment and KeyUpdate use the old key,
    // and the final fragment uses the new key.
    let wire = core.write_tls();
    let mut at = 0;
    let mut lengths = Vec::new();
    while let Some(record) = read_record(&wire[at..]).unwrap() {
        lengths.push(record.fragment.len() - AEAD_TAG_LEN - 1);
        at += record.len;
    }
    assert_eq!(at, wire.len());
    assert_eq!(lengths, [MAX_PLAINTEXT_FRAGMENT, KeyUpdate::ENCODED_LEN, 1]);
}

/// With rekeying impossible (the cap already reached), a send
/// must report the failure instead of returning `Ok(())` for bytes that
/// never left the process.
#[test]
fn write_past_the_cap_reports_instead_of_dropping() {
    let mut core = application_core(&TrafficSecret::aes128([0x33; 32]));
    // Past the cap outright: `next_nonce` refuses, so even the automatic
    // KeyUpdate cannot be emitted.
    core.set_write_seq(u64::MAX);
    assert_eq!(
        core.send_application_data(b"never reaches the wire"),
        Err(FULL.before_write())
    );
    assert_eq!(core.write_seq().map(|n| n.0), Some(u64::MAX));
    assert!(core.write_tls().is_empty());
    assert_eq!(core.request_key_update(), Err(FULL));
    assert!(core.write_tls().is_empty());
}
