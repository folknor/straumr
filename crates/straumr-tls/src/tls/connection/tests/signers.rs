//! Signatures from outside: who asks for them, who fails, and what the peer hears.

use super::*;
use crate::test_dates::validity;
use crate::tls::{
    ClientAuth, ClientPolicy, HandshakeSigner, Identity, RootCertStore, ServerPolicy, SignOp,
    SignProgress, SignerFailure, SigningKey, Trust,
};
use crate::x509::{CertSigner, Certificate, DistinguishedName};
use alloc::{boxed::Box, string::ToString, vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_crypto::hash::Sha384;

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;

fn key() -> EcdsaPrivateKey {
    straumr_test_crypto::p384_key(b"signer")
}

fn leaf() -> Vec<u8> {
    let validity = validity();
    let name = DistinguishedName::common_name("signer.example");
    let key = key();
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
    cert.to_der().to_vec()
}

/// What a device does when it is asked.
#[derive(Clone)]
enum Does {
    Signs(Vec<u8>),
    Refuses(SignerFailure),
    Waits,
    FailsLater(SignerFailure),
    PanicsOnStart,
    WaitsThenPanics,
    PanicsOnResume,
    PanicsOnReadiness,
    PanicsOnDrop,
    PanicsOnResumeAndDrop,
    PanicsAs(&'static str),
}

struct Device {
    does: Does,
    asked: Arc<AtomicUsize>,
}

impl HandshakeSigner for Device {
    fn schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }
    fn start_sign(
        &self,
        _: SignatureScheme,
        _: &[u8],
        _: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, crate::tls::SignerFailure> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        match &self.does {
            Does::PanicsOnStart => panic!("start"),
            Does::Refuses(error) => Err(error.clone()),
            Does::PanicsOnDrop => Ok(Box::new(Brittle)),
            Does::PanicsAs(name) => Ok(Box::new(Named(name, Arc::clone(&self.asked), None))),
            Does::PanicsOnResumeAndDrop => Ok(Box::new(Hopeless(Brittle))),
            does => Ok(Box::new(Op(does.clone()))),
        }
    }
}

struct Op(Does);
impl SignOp for Op {
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
        match &self.0 {
            Does::WaitsThenPanics => {
                self.0 = Does::PanicsOnResume;
                Ok(SignProgress::Pending)
            }
            Does::PanicsOnResume => panic!("resume"),
            Does::Signs(bytes) => Ok(SignProgress::Done(bytes.clone())),
            Does::FailsLater(error) => Err(error.clone()),
            _ => Ok(SignProgress::Pending),
        }
    }

    fn readiness(&self) -> Option<crate::tls::Readiness> {
        assert!(!matches!(self.0, Does::PanicsOnReadiness), "readiness");
        None
    }
}

/// An end with `identity` that waits for the signature, and the other one. The first is a
/// server or a client that was asked for its certificate.
fn suspended(identity: Identity, at_server: bool) -> (Connection, Connection) {
    let (mut client, mut server) = greeted(identity, at_server);
    if at_server {
        return (server, client);
    }
    assert!(matches!(server.drive(), Ok(Step::WantWrite)));
    client.feed(&server.pop()).unwrap();
    (client, server)
}

/// A client and a server that has its hello.
fn greeted(identity: Identity, at_server: bool) -> (Connection, Connection) {
    greeted_logged(identity, at_server, None)
}
/// The server is the only one that keeps `log`.
fn greeted_logged(
    identity: Identity,
    at_server: bool,
    log: Option<Arc<dyn crate::tls::KeyLog>>,
) -> (Connection, Connection) {
    let local = Identity::new(vec![leaf()], SigningKey::Ecdsa(key())).unwrap();
    let (own, other) = if at_server {
        (identity, None)
    } else {
        (local, Some(identity))
    };
    let mut roots = RootCertStore::new();
    roots.add_der(leaf()).unwrap();
    let mut server = ServerConfig::builder(ServerPolicy::public().tls13_only(), own);
    let mut client = ClientConfig::builder(
        ClientPolicy::public().tls13_only(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("signer.example");
    if let Some(identity) = other {
        server = server
            .client_auth(ClientAuth::new(roots, crate::tls::ClientAuthMode::Required).unwrap());
        client = client.identity(identity);
    }
    if let Some(log) = log {
        server = server.key_log(log);
    }
    let mut server = Connection::server(&server.build().unwrap());
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    server.feed(&client.pop()).unwrap();
    (client, server)
}

fn device(does: Does) -> (Identity, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let signer = Device {
        does,
        asked: Arc::clone(&asked),
    };
    (
        Identity::with_signer(vec![leaf()], Arc::new(signer)).unwrap(),
        asked,
    )
}

fn manual() -> Identity {
    let key = SigningKey::External {
        schemes: vec![SCHEME],
    };
    Identity::new(vec![leaf()], key).unwrap()
}

/// What a client may send without a signature: a `change_cipher_spec`, which is not said
/// twice, and then one protected record that has room for an alert and nothing else.
fn is_an_alert_alone(output: &[u8]) {
    let ccs = [20, 3, 3, 0, 1, 1];
    let record = output.strip_prefix(&ccs).unwrap_or(output);
    assert_eq!((&record[..5], record.len()), (&[23, 3, 3, 0, 19][..], 24));
}

/// The peer reads what is queued and hears of a fault that is not its own. A server is
/// not shown whose signature it did not get.
fn told_internal_error(conn: &mut Connection, peer: &mut Connection, at_server: bool) {
    assert!(conn.signature_request().is_none());
    assert!(matches!(conn.drive(), Ok(Step::WantWrite)));
    let output = conn.pop();
    if !at_server {
        is_an_alert_alone(&output);
    }
    let error = peer.feed(&output).unwrap_err();
    assert_eq!(error, Error::AlertReceived(AlertDescription::InternalError));
    assert!(!peer.is_handshake_complete() && !conn.is_handshake_complete());
    // Once, and nothing revives it.
    assert!(conn.drive().is_err() && conn.pop().is_empty());
    let late = conn.provide_signature(vec![0; 64]);
    assert_eq!(late, Err(Error::InappropriateState));
    assert!(conn.pop().is_empty());
}

/// Whatever a signer says is no event of this connection.
#[test]
fn a_signer_that_fails_ends_the_handshake_as_itself() {
    use core::error::Error as _;
    let own = SignerFailure::new("hunter2");
    for at_server in [true, false] {
        for said in [
            Error::AlertReceived(AlertDescription::BadCertificate),
            Error::Certificate(crate::tls::CertificateReason::Revoked.into()),
            Error::ManualSignatureRequired,
            Error::from(own.clone()),
        ] {
            let failure = match &said {
                Error::SignerFailed(failure) => failure.clone(),
                other => SignerFailure::new(other.clone()),
            };
            for does in [Does::Refuses(failure.clone()), Does::FailsLater(failure)] {
                let (identity, asked) = device(does);
                let (mut conn, mut peer) = suspended(identity, at_server);
                let error = conn.drive().err().unwrap();
                assert!(error.peer_alert().is_none() && error.certificate().is_none());
                assert_eq!(asked.load(Ordering::Relaxed), 1);
                let Error::SignerFailed(failure) = &error else {
                    panic!("{error:?}")
                };
                if said == Error::from(own.clone()) {
                    assert_eq!(*failure, own);
                    assert_eq!(error.source().unwrap().to_string(), "hunter2");
                    let shown = alloc::format!("{error} {error:?}");
                    assert!(!shown.contains("hunter2"), "{shown}");
                } else {
                    assert_eq!(error.source().unwrap().downcast_ref(), Some(&said));
                }
                told_internal_error(&mut conn, &mut peer, at_server);
            }
        }
    }
}

#[test]
fn sealed_output_before_signing_already_names_the_suite() {
    let (mut server, mut client) = suspended(manual(), true);
    let request = server.signature_request().unwrap();
    let suite = server
        .negotiated_cipher_suite()
        .expect("ServerHello queued");
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.negotiated_cipher_suite(), Some(suite));
    assert!(server.handshake_info().is_none());
    let signature = key().sign::<Sha384>(&request.message).unwrap();
    server.provide_signature(signature.to_der()).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(server.handshake_info().unwrap().cipher_suite(), suite);
}

/// `drive` cannot sign, says so, and leaves everything as it is until the caller has.
#[test]
fn a_manual_signature_can_be_given_after_drive_has_asked() {
    for at_server in [true, false] {
        let (mut conn, mut peer) = suspended(manual(), at_server);
        let request = conn.signature_request().unwrap();
        let queued = conn.pending_output();
        for _ in 0..3 {
            assert_eq!(conn.drive().err(), Some(Error::ManualSignatureRequired));
            assert_eq!(conn.signature_request().as_ref(), Some(&request));
            assert_eq!(conn.pending_output(), queued);
        }
        let signature = key().sign::<Sha384>(&request.message).unwrap();
        conn.provide_signature(signature.to_der()).unwrap();
        if at_server {
            drive_pair(&mut peer, &mut conn);
        } else {
            drive_pair(&mut conn, &mut peer);
        }
        assert!(conn.is_handshake_complete() && peer.is_handshake_complete());
        // Nobody asked for this one, and it harms nothing.
        let stray = conn.provide_signature(vec![0; 64]);
        assert_eq!(stray, Err(Error::InappropriateState));
        conn.send(b"still here").unwrap();
        peer.feed(&conn.pop()).unwrap();
        assert_eq!(peer.recv(), b"still here");
    }
}

/// Who sends what is there before the signature shows no certificate, and none follows if
/// it ends otherwise than with one.
#[test]
fn a_client_shows_its_certificate_only_with_a_signature() {
    type End = fn(&mut Connection);
    let ends: [(End, AlertDescription); 3] = [
        (
            |conn| drop(conn.provide_signature(vec![0x30, 0])),
            AlertDescription::InternalError,
        ),
        (
            |conn| {
                conn.abort_with_alert(AlertDescription::HandshakeFailure);
            },
            AlertDescription::HandshakeFailure,
        ),
        (|conn| conn.close().unwrap(), AlertDescription::CloseNotify),
    ];
    for (end, alert) in ends {
        for drained in [true, false] {
            let (mut conn, mut peer) = suspended(manual(), false);
            if drained {
                let early = conn.pop();
                assert_eq!(early, [20, 3, 3, 0, 1, 1]);
                peer.feed(&early).unwrap();
            }
            end(&mut conn);
            let output = conn.pop();
            is_an_alert_alone(&output);
            let error = peer.feed(&output).unwrap_err();
            assert_eq!(error, Error::AlertReceived(alert));
        }
    }
}

/// A server that gives up behind its Finished is understood, and nobody needs to sign any
/// more, whether the client hears of it at once or while it waits.
#[test]
fn a_server_that_gives_up_withdraws_the_request() {
    for (at_once, closes) in [(true, true), (true, false), (false, true), (false, false)] {
        let (identity, asked) = device(Does::Waits);
        let (mut client, mut server) = greeted(identity, false);
        if !at_once {
            client.feed(&server.pop()).unwrap();
            assert!(matches!(client.drive(), Ok(Step::WantSigner(None))));
        }
        let alert = if closes {
            server.close().unwrap();
            AlertDescription::CloseNotify
        } else {
            let alert = AlertDescription::HandshakeFailure;
            server.abort_with_alert(alert);
            alert
        };
        let error = client.feed(&server.pop()).unwrap_err();
        assert_eq!(error, Error::AlertReceived(alert));
        assert!(client.signature_request().is_none());
        assert_eq!(asked.load(Ordering::Relaxed), usize::from(!at_once));
        assert!(matches!(client.pop()[..], [] | [20, 3, 3, 0, 1, 1]));
        assert!(client.drive().is_err() && !client.is_handshake_complete());
    }
}

/// Nobody asks a device for a signature that cannot be sent any more, or goes on asking.
#[test]
fn a_goodbye_withdraws_the_request() {
    for (started, at_server) in [(false, true), (true, true), (false, false), (true, false)] {
        let (identity, asked) = device(Does::Waits);
        let (mut conn, _) = suspended(identity, at_server);
        if started {
            assert!(matches!(conn.drive(), Ok(Step::WantSigner(None))));
        }
        conn.close().unwrap();
        assert!(conn.signature_request().is_none());
        conn.pop();
        assert!(matches!(conn.drive(), Ok(Step::WantRead)));
        assert_eq!(asked.load(Ordering::Relaxed), usize::from(started));
        let late = conn.provide_signature(vec![0; 64]);
        assert_eq!(late, Err(Error::InappropriateState));
        assert!(conn.pop().is_empty());
    }
}

/// Nothing that is not a signature of this handshake by the key of the leaf goes out: from
/// another key, over other bytes, no signature at all, or more than a message can hold.
#[test]
fn a_wrong_signature_stays_here() {
    let other = straumr_test_crypto::p384_key(b"other");
    for at_server in [true, false] {
        let wrong = |message: &[u8]| {
            [
                other.sign::<Sha384>(message).unwrap().to_der(),
                key()
                    .sign::<Sha384>(b"of another handshake")
                    .unwrap()
                    .to_der(),
                vec![0x30, 0],
                Vec::new(),
                vec![0x33; 65535],
                vec![0x33; 65536],
            ]
        };
        for at in 0..6 {
            let (mut conn, mut peer) = suspended(manual(), at_server);
            let request = conn.signature_request().unwrap();
            let bytes = wrong(&request.message)[at].clone();
            let error = conn.provide_signature(bytes);
            assert_eq!(error, Err(Error::OwnSignatureInvalid));
            told_internal_error(&mut conn, &mut peer, at_server);
        }
        let (identity, _) = device(Does::Signs(wrong(b"whatever")[0].clone()));
        let (mut conn, mut peer) = suspended(identity, at_server);
        assert_eq!(conn.drive().err(), Some(Error::OwnSignatureInvalid));
        told_internal_error(&mut conn, &mut peer, at_server);
    }
}

#[test]
fn a_panicking_signer_cannot_be_resumed_or_restarted() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for at_server in [true, false] {
        for does in [
            Does::PanicsOnStart,
            Does::WaitsThenPanics,
            Does::PanicsOnReadiness,
        ] {
            let waits = matches!(does, Does::WaitsThenPanics);
            let (identity, asked) = device(does);
            let (mut conn, _) = suspended(identity, at_server);
            if waits {
                assert!(matches!(conn.drive(), Ok(Step::WantSigner(None))));
            }
            let result = catch_unwind(AssertUnwindSafe(|| conn.drive()));
            assert!(result.is_err());
            assert!(!conn.session.signing_active() && conn.signature_request().is_none());
            assert!(matches!(conn.drive(), Err(Error::InappropriateState)));
            assert_eq!(asked.load(Ordering::Relaxed), 1);
        }
    }
}

/// An operation, or a key log, whose destructor panics.
struct Brittle;
impl SignOp for Brittle {
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
        Ok(SignProgress::Pending)
    }
}
impl Drop for Brittle {
    fn drop(&mut self) {
        panic!("asked for");
    }
}

#[test]
fn rejected_and_abandoned_identities_contain_the_device_drop() {
    struct Device {
        _payload: straumr_test_wait::hostile::Payload,
    }
    impl HandshakeSigner for Device {
        fn schemes(&self) -> Vec<SignatureScheme> {
            vec![SCHEME]
        }
        fn start_sign(
            &self,
            _: SignatureScheme,
            _: &[u8],
            _: &dyn EntropySource,
        ) -> Result<Box<dyn SignOp>, SignerFailure> {
            panic!("no handshake")
        }
    }
    let (payload, drops) = straumr_test_wait::hostile::Payload::counted();
    let rejected = Device {
        _payload: payload.another(),
    };
    assert!(Identity::with_signer(vec![], Arc::new(rejected)).is_err());
    assert_eq!(drops.count(), 1);
    let device = Device { _payload: payload };
    let identity = Identity::with_signer(vec![leaf()], Arc::new(device)).unwrap();
    let copy = identity.clone();
    drop(identity);
    assert_eq!(drops.count(), 1);
    drop(copy);
    assert_eq!(drops.count(), 2);
}

/// It panics when it is asked, and once more as it goes.
struct Hopeless(Brittle);
impl SignOp for Hopeless {
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
        panic!("resume")
    }
}

/// It counts that it goes, and panics there with its name.
struct Named(&'static str, Arc<AtomicUsize>, Option<Arc<AtomicUsize>>);
impl Drop for Named {
    fn drop(&mut self) {
        // Record the operation count seen when the log goes. An assertion
        // inside the log destructor would be contained as well.
        let count = self
            .2
            .as_ref()
            .map_or(1, |asked| asked.load(Ordering::Relaxed));
        self.1.fetch_add(count, Ordering::Relaxed);
        std::panic::panic_any(self.0);
    }
}
impl SignOp for Named {
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
        Ok(SignProgress::Pending)
    }
}
impl crate::tls::KeyLog for Named {
    fn log(&self, _: crate::tls::KeyLogRecord<'_>) {}
}

/// Two panics at a time would end the process. The first is the one that goes on, and the
/// connection has ended by then.
#[test]
fn of_several_panics_of_the_application_the_first_goes_on() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for at_server in [true, false] {
        let (identity, _) = device(Does::PanicsOnResumeAndDrop);
        let (mut conn, _) = suspended(identity, at_server);
        let panic = catch_unwind(AssertUnwindSafe(|| conn.drive()))
            .err()
            .unwrap();
        assert_eq!(panic.downcast_ref(), Some(&"resume"));
        assert!(!conn.session.is_live());
    }

    // The engine drops the key log first. Only the operation can propagate a panic.
    for dropped in [false, true] {
        let (identity, asked) = device(Does::PanicsAs("the operation"));
        let logs = Arc::new(AtomicUsize::new(0));
        let log = Named("the key log", Arc::clone(&logs), Some(Arc::clone(&asked)));
        let (_, mut server) = greeted_logged(identity, true, Some(Arc::new(log)));
        assert!(matches!(server.drive(), Ok(Step::WantSigner(None))));
        let first = |end: std::thread::Result<()>| {
            assert_eq!(end.unwrap_err().downcast_ref(), Some(&"the operation"));
            // The device was asked once, and its operation went once.
            assert_eq!(asked.load(Ordering::Relaxed), 2);
            assert_eq!(logs.load(Ordering::Relaxed), 1);
        };
        if dropped {
            first(catch_unwind(AssertUnwindSafe(|| drop(server))));
            continue;
        }
        let queued = server.pending_output();
        let end = || server.abort(AlertDescription::InternalError);
        first(catch_unwind(AssertUnwindSafe(end)));
        assert!(!server.session.is_live());
        let alert = AlertOutcome::Queued(AlertDescription::InternalError);
        assert_eq!(server.fatal_alert_outcome(), alert);
        assert!(server.pending_output() > queued);
    }

    // A connection that goes while the thread unwinds adds nothing to that.
    let (identity, _) = device(Does::PanicsOnDrop);
    let (mut conn, _) = suspended(identity, true);
    assert!(matches!(conn.drive(), Ok(Step::WantSigner(None))));
    let panic = catch_unwind(AssertUnwindSafe(move || {
        let _conn = conn;
        panic!("another")
    }));
    assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"another"));
}

/// The device is there until its last operation has gone, which may have to tell it.
#[test]
fn an_operation_goes_before_its_signer() {
    struct Owner(Arc<AtomicUsize>);
    struct Prompt(alloc::sync::Weak<Owner>, Arc<AtomicUsize>);
    impl HandshakeSigner for Arc<Owner> {
        fn schemes(&self) -> Vec<SignatureScheme> {
            vec![SCHEME]
        }
        fn start_sign(
            &self,
            _: SignatureScheme,
            _: &[u8],
            _: &dyn EntropySource,
        ) -> Result<Box<dyn SignOp>, SignerFailure> {
            Ok(Box::new(Prompt(Arc::downgrade(self), Arc::clone(&self.0))))
        }
    }
    impl SignOp for Prompt {
        fn resume(&mut self) -> Result<SignProgress, SignerFailure> {
            Ok(SignProgress::Pending)
        }
    }
    impl Drop for Prompt {
        fn drop(&mut self) {
            let there = usize::from(self.0.upgrade().is_some());
            self.1.fetch_add(there, Ordering::Relaxed);
        }
    }
    let ends: [fn(Connection); 4] = [
        drop,
        |mut conn| conn.forget(),
        |mut conn| conn.abort_with_alert(AlertDescription::InternalError),
        |mut conn| conn.close().unwrap(),
    ];
    for end in ends {
        let told = Arc::new(AtomicUsize::new(0));
        let owner = Arc::new(Arc::new(Owner(Arc::clone(&told))));
        let identity = Identity::with_signer(vec![leaf()], owner).unwrap();
        // The connection is all that has the device by now.
        let (mut conn, _) = suspended(identity, true);
        assert!(matches!(conn.drive(), Ok(Step::WantSigner(None))));
        end(conn);
        assert_eq!(told.load(Ordering::Relaxed), 1);
    }
}

/// A panicking log is dropped exactly once and leaves no operation behind.
#[test]
fn the_key_logs_drop_cannot_interrupt_teardown() {
    for forgets in [true, false] {
        let (identity, _) = device(Does::Waits);
        let drops = Arc::new(AtomicUsize::new(0));
        let log = Named("the key log", Arc::clone(&drops), None);
        let (_, mut server) = greeted_logged(identity, true, Some(Arc::new(log)));
        assert!(matches!(server.drive(), Ok(Step::WantSigner(None))));
        assert!(server.session.signing_active());
        if forgets {
            server.forget();
        } else {
            server.abort(AlertDescription::InternalError);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!server.session.signing_active() && !server.session.is_live());
    }
}

/// The connection has ended, or said goodbye, before the operation is dropped, and does not
/// keep it either.
#[test]
fn an_operation_that_panics_on_drop_revives_nothing() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for at_server in [true, false] {
        let ends: [fn(&mut Connection); 3] = [
            |conn| conn.close().unwrap(),
            |conn| {
                conn.abort_with_alert(AlertDescription::InternalError);
            },
            Connection::forget,
        ];
        for (way, end) in ends.into_iter().enumerate() {
            let (closes, forgets) = (way == 0, way == 2);
            let (identity, _) = device(Does::PanicsOnDrop);
            let (mut conn, _) = suspended(identity, at_server);
            assert!(matches!(conn.drive(), Ok(Step::WantSigner(None))));
            assert!(conn.session.signing_active());
            let queued = conn.pending_output();
            catch_unwind(AssertUnwindSafe(|| end(&mut conn))).unwrap_err();
            assert!(!conn.session.signing_active() && conn.signature_request().is_none());
            assert_eq!(conn.session.is_live(), closes);
            assert_eq!(conn.said_goodbye(), closes);
            assert_eq!(conn.pending_output() == queued, forgets);
            let late = conn.provide_signature(vec![0; 64]);
            assert_eq!(late, Err(Error::InappropriateState));
        }
    }
}

#[test]
fn automatic_driving_refuses_manual_signing_before_io() {
    let server = ServerConfig::builder(ServerPolicy::public(), manual())
        .build()
        .unwrap();
    let client = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
        .server_name("signer.example")
        .identity(manual())
        .build()
        .unwrap();
    let mut client = Connection::client(&client).unwrap();
    assert!(client.pending_output() > 0);
    assert_eq!(
        client.drive_stream().err().unwrap().error,
        Error::ManualSignatureRequired
    );
    assert!(!client.pop().is_empty());
    let mut closing = Connection::server(&server);
    closing.close().unwrap();
    assert!(matches!(closing.drive_stream(), Ok(Step::WantWrite)));
    for mut conn in [client, Connection::server(&server)] {
        let stop = conn.drive_stream().err().unwrap();
        assert_eq!(stop.error, Error::ManualSignatureRequired);
        assert_eq!(stop.pending, crate::tls::connection::Pending::Abandon);
        assert_eq!(conn.wire_received(), 0);
        assert!(matches!(conn.drive(), Ok(Step::WantRead)));
    }
}

/// Nobody has to be asked any more, so a stream can go on with the handshake.
#[test]
fn a_stream_can_finish_a_handshake_that_was_signed_by_hand() {
    let (mut server, mut client) = suspended(manual(), true);
    let request = server.signature_request().unwrap();
    let signature = key().sign::<Sha384>(&request.message).unwrap();
    server.provide_signature(signature.to_der()).unwrap();
    assert!(matches!(server.drive_stream(), Ok(Step::WantWrite)));
    client.feed(&server.pop()).unwrap();
    assert!(matches!(server.drive_stream(), Ok(Step::WantRead)));
    server.feed(&client.pop()).unwrap();
    assert!(matches!(server.drive_stream(), Ok(Step::Complete)));
}
