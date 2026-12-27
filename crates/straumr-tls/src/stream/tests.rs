use super::*;
use crate::{
    signature_registry::SignatureScheme,
    tls::{
        AlertDescription, CertificateVerifier, ClientAuth, ClientConfig, ClientPolicy,
        HandshakeSigner, Identity, KeyLog, LocalSigner, PeerCertificates, ProtocolVersion,
        RootCertStore, ServerConfig, ServerPolicy, SignOp, SignProgress, SignerFailure, SigningKey,
        Trust, VerifierError,
    },
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
use alloc::{boxed::Box, collections::VecDeque, rc::Rc, sync::Arc};
use core::{
    cell::RefCell,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{format, string::ToString, vec};
use straumr_crypto::rng::EntropySource;
use straumr_time::Waits;

const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// A transport with the peer's session at its other end. The peer gets what
/// was written only once that is flushed, and its answers are there at once.
struct Pipe {
    peer: Connection,
    unflushed: Vec<u8>,
    inbox: Vec<u8>,
    /// How much it still takes, and what it says after that.
    room: usize,
    full: ErrorKind,
    /// What becomes of these two with the next read that gives something.
    room_after_read: Option<usize>,
    full_after_read: Option<ErrorKind>,
    /// What the next flushes say.
    flushes: VecDeque<ErrorKind>,
    /// Every flush takes two calls. Whether one has begun.
    slow: Option<bool>,
    /// What a read says when there is nothing, unless the peer has ended.
    silence: ErrorKind,
    ended: bool,
    reads: usize,
    /// The most that one read gives.
    piece: usize,
    /// What the flushes say after a close.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    lost: Vec<ErrorKind>,
    /// What the next close says. Later ones find nothing to close.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    closing: ErrorKind,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    closes: usize,
    /// Every read, write and flush panics, after it did its work.
    broken: bool,
    /// Whether the waits were suspended when it panicked.
    suspended: Option<bool>,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    wakers: [Option<core::task::Waker>; 2],
    /// A write found no room.
    refused: bool,
    /// The fatal alert that the peer got.
    alert: Option<AlertDescription>,
    /// With it a driver can have this wait for nothing.
    waits: Option<Waits>,
    /// How many of the next reads, writes with flushes, and closes are interrupted, and how many
    /// were.
    interrupts: [usize; 3],
    interrupted: [usize; 3],
    /// How many of the next polled reads are put off.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    puts_off: usize,
    /// How often a read and a write found nothing to do and could have waited.
    waited: [usize; 2],
}

impl Pipe {
    fn new(peer: Connection) -> Self {
        Self {
            peer,
            unflushed: Vec::new(),
            inbox: Vec::new(),
            room: usize::MAX,
            full: ErrorKind::WouldBlock,
            room_after_read: None,
            full_after_read: None,
            flushes: VecDeque::new(),
            slow: None,
            silence: ErrorKind::WouldBlock,
            ended: false,
            reads: 0,
            piece: usize::MAX,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            lost: Vec::new(),
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            closing: ErrorKind::NotConnected,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            closes: 0,
            broken: false,
            suspended: None,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            wakers: [None, None],
            refused: false,
            alert: None,
            waits: None,
            interrupts: [0; 3],
            interrupted: [0; 3],
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            puts_off: 0,
            waited: [0; 2],
        }
    }
    fn say(&mut self, data: &[u8]) {
        self.peer.send(data).unwrap();
        self.collect();
    }
    /// The peer is a server that does not wait for the client's Finished.
    fn go_on(&mut self) {
        for _ in 0..EARLY / 16384 {
            self.peer.send_early(&[7; 16384]).unwrap();
        }
        self.collect();
    }
    fn wait(&mut self, way: usize) {
        if !self.waits.as_ref().is_some_and(Waits::suspended) {
            self.waited[way] += 1;
        }
    }
    fn interrupt(&mut self, way: usize) -> io::Result<()> {
        if self.interrupts[way] == 0 {
            return Ok(());
        }
        self.interrupts[way] -= 1;
        self.interrupted[way] += 1;
        assert!(self.interrupted[way] < 100_000, "one poll never ends");
        Err(ErrorKind::Interrupted.into())
    }
    fn give_way(&mut self) {
        if self.broken {
            self.suspended = self.waits.as_ref().map(Waits::suspended);
            std::panic::panic_any("the transport");
        }
    }
    fn collect(&mut self) {
        self.peer.pop_into(&mut self.inbox);
    }
}

impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.interrupt(0)?;
        self.reads += 1;
        if self.inbox.is_empty() {
            if self.ended {
                return Ok(0);
            }
            self.wait(0);
            return Err(self.silence.into());
        }
        let n = out.len().min(self.inbox.len()).min(self.piece);
        out[..n].copy_from_slice(&self.inbox[..n]);
        self.inbox.drain(..n);
        self.room = self.room_after_read.take().unwrap_or(self.room);
        self.full = self.full_after_read.take().unwrap_or(self.full);
        self.give_way();
        Ok(n)
    }
}
impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.interrupt(1)?;
        if self.room == 0 {
            self.refused = true;
            self.wait(1);
            if let Some(waits) = self
                .waits
                .as_ref()
                .filter(|_| self.full == ErrorKind::WouldBlock)
            {
                return Err(waits.no_room());
            }
            return Err(self.full.into());
        }
        let n = data.len().min(self.room);
        self.room -= n;
        self.unflushed.extend_from_slice(&data[..n]);
        self.give_way();
        Ok(n)
    }
    #[expect(
        clippy::unwrap_in_result,
        reason = "The peer has to take whatever the stream under test sends"
    )]
    fn flush(&mut self) -> io::Result<()> {
        self.give_way();
        self.interrupt(1)?;
        if let Some(kind) = self.flushes.pop_front() {
            return Err(kind.into());
        }
        if let Some(begun) = &mut self.slow {
            *begun = !*begun;
            if *begun {
                return Err(ErrorKind::WouldBlock.into());
            }
        }
        for part in core::mem::take(&mut self.unflushed).chunks(1 << 10) {
            match self.peer.feed(part) {
                Err(Error::AlertReceived(alert)) => self.alert = Some(alert),
                fed => {
                    fed.unwrap();
                }
            }
        }
        self.collect();
        Ok(())
    }
}

fn open(version: ProtocolVersion) -> TlsStream<Pipe> {
    open_logged(version, Arc::new(Silent))
}
/// The session is the only one that keeps `log`.
fn open_logged(version: ProtocolVersion, log: Arc<dyn KeyLog>) -> TlsStream<Pipe> {
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .policy(|p| p.between(version, version))
    .build()
    .unwrap();
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.between(version, version))
    .server_name("localhost")
    .key_log(log)
    .build()
    .unwrap();
    let pipe = Pipe::new(Connection::server(&server));
    let mut stream = TlsStream::new(pipe, Connection::client(&client).unwrap()).unwrap();
    // Takes in whatever follows the handshake.
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    stream
}

struct Silent;
impl KeyLog for Silent {
    fn log(&self, _: &str, _: &[u8; 32], _: &[u8]) {}
}
/// Counts that it is dropped, and panics there.
struct Brittle(Arc<AtomicUsize>);
impl KeyLog for Brittle {
    fn log(&self, _: &str, _: &[u8; 32], _: &[u8]) {}
}
impl Drop for Brittle {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
        std::panic::panic_any("the key log");
    }
}

/// Whether the session still has its secrets.
fn remembers<S>(stream: &TlsStream<S>) -> bool {
    let exported = stream
        .connection()
        .tls_exporter(b"EXPORTER-test", b"", &mut [0; 16]);
    assert!(matches!(exported, Ok(()) | Err(Error::InappropriateState)));
    exported.is_ok()
}

#[cfg(feature = "ureq")]
#[test]
fn reuse_requires_every_input_buffer_to_be_empty() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        assert!(s.reusable_client());
        s.get_mut().say(b"ab");
        let wire = core::mem::take(&mut s.get_mut().inbox);
        s.feed(&wire[..1]).unwrap();
        assert!(!s.reusable_client(), "partial record");
        s.feed(&wire[1..]).unwrap();
        assert!(!s.reusable_client(), "application data in the engine");
        let mut byte = [0];
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
        assert!(!s.reusable_client(), "application data in the stream");
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'b']);
        assert!(s.reusable_client());
    }
}

/// How a signature is not made.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// The device refuses, after it has made everybody wait.
    Refuses,
    /// It signs something else.
    Wrong,
    /// The caller has to sign and does not.
    Manual,
    /// It does nothing before it is told to go on, and then signs well.
    Waits,
}

struct Device {
    key: LocalSigner,
    fault: Fault,
    watch: Arc<Watch>,
}
/// What a device is told, and what is known about it.
#[derive(Default)]
struct Watch {
    go: AtomicBool,
    resumed: AtomicUsize,
    dropped: AtomicUsize,
    /// Never ready, so that no timer runs while it is waited for.
    #[cfg(unix)]
    idle: Option<(Readiness, std::os::unix::net::UnixStream)>,
}
#[cfg(any(feature = "tokio", feature = "futures-io"))]
impl Watch {
    #[cfg(unix)]
    fn idle() -> Self {
        let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
        Self {
            idle: Some((Readiness::new(near.into()), far)),
            ..Self::default()
        }
    }
    #[cfg(not(unix))]
    fn idle() -> Self {
        Self::default()
    }
}
struct Asked {
    fault: Fault,
    waited: bool,
    signed: Option<Box<dyn SignOp>>,
    watch: Arc<Watch>,
}
impl Drop for Asked {
    fn drop(&mut self) {
        self.watch.dropped.fetch_add(1, Ordering::Relaxed);
    }
}
impl HandshakeSigner for Device {
    fn schemes(&self) -> Vec<SignatureScheme> {
        self.key.schemes()
    }
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, Error> {
        Ok(Box::new(Asked {
            fault: self.fault,
            waited: false,
            signed: Some(self.key.start_sign(scheme, message, entropy)?),
            watch: Arc::clone(&self.watch),
        }))
    }
}
impl SignOp for Asked {
    #[cfg(unix)]
    fn readiness(&self) -> Option<Readiness> {
        self.watch.idle.as_ref().map(|(near, _)| near.clone())
    }
    fn resume(&mut self) -> Result<SignProgress, Error> {
        self.watch.resumed.fetch_add(1, Ordering::Relaxed);
        if self.fault == Fault::Waits {
            return match self.watch.go.load(Ordering::Relaxed) {
                true => self.signed.as_mut().unwrap().resume(),
                false => Ok(SignProgress::Pending),
            };
        }
        if !core::mem::replace(&mut self.waited, true) {
            return Ok(SignProgress::Pending);
        }
        match self.fault {
            Fault::Wrong => Ok(SignProgress::Done(vec![0x30, 0])),
            _ => Err(SignerFailure::new("declined").into()),
        }
    }
}

struct Anyone {
    blocks: bool,
}
impl CertificateVerifier for Anyone {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        Ok(())
    }
    fn blocks(&self) -> bool {
        self.blocks
    }
}

/// An end that will be asked for a signature it does not get, before it has sent or read
/// anything, and a transport to its peer. A `blocks` verifier takes the end's handshake off
/// the executor.
fn unsigned(fault: Fault, at_server: bool, blocks: bool) -> (Connection, Pipe) {
    watched(fault, at_server, blocks, &Arc::default())
}
fn watched(fault: Fault, at_server: bool, blocks: bool, watch: &Arc<Watch>) -> (Connection, Pipe) {
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    // For either role.
    let key = crate::test_util::p384_key(b"device");
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("localhost"),
        &valid,
        1,
        false,
        &["localhost"],
    )
    .unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let good = Identity::new(chain.clone(), SigningKey::Ecdsa(key.clone())).unwrap();
    let key = LocalSigner::new(SigningKey::Ecdsa(key));
    let bad = if fault == Fault::Manual {
        let schemes = key.schemes();
        Identity::new(chain, SigningKey::External { schemes }).unwrap()
    } else {
        Identity::with_signer(
            chain,
            Arc::new(Device {
                key,
                fault,
                watch: Arc::clone(watch),
            }),
        )
        .unwrap()
    };
    let (own, other) = if at_server { (bad, good) } else { (good, bad) };
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public().tls13_only(), own)
        .client_auth(ClientAuth::new(roots.clone(), true).unwrap())
        .certificate_verifier(Arc::new(Anyone {
            blocks: blocks && at_server,
        }))
        .build()
        .unwrap();
    let client = ClientConfig::builder(
        ClientPolicy::public().tls13_only(),
        Trust::roots(roots).unwrap(),
    )
    .server_name("localhost")
    .identity(other)
    .certificate_verifier(Arc::new(Anyone {
        blocks: blocks && !at_server,
    }))
    .build()
    .unwrap();
    let server = Connection::server(&server);
    let client = Connection::client(&client).unwrap();
    let (own, peer) = if at_server {
        (server, client)
    } else {
        (client, server)
    };
    assert_eq!(own.verifier_blocks(), blocks);
    let mut pipe = Pipe::new(peer);
    pipe.collect();
    pipe.room = ROOM;
    (own, pipe)
}
const ROOM: usize = 1 << 20;

/// A transport that is still there when the stream over it is gone.
#[derive(Clone)]
struct Lent(Rc<RefCell<Pipe>>);
impl Read for Lent {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.borrow_mut().read(out)
    }
}
impl Write for Lent {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.borrow_mut().flush()
    }
}

type Handshake = fn(Lent, Connection) -> io::Result<TlsStream<Lent>>;

/// What a client sends if it cannot sign: a `change_cipher_spec` and one alert. A
/// certificate does not fit in there.
const REFUSAL: usize = 6 + 24;

/// The peer hears that it was not its own doing, and a server sees no certificate.
fn ends_unsigned(handshake: Handshake, blocks: bool) {
    for fault in [Fault::Refuses, Fault::Wrong, Fault::Manual] {
        for at_server in [true, false] {
            let (conn, mut pipe) = unsigned(fault, at_server, blocks);
            let hello = conn.pending_output();
            pipe.flushes = VecDeque::from([ErrorKind::Interrupted]);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let error = handshake(pipe.clone(), conn).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Other);
            match (fault, Error::of(&error).unwrap()) {
                (Fault::Refuses, Error::SignerFailed(_))
                | (Fault::Wrong, Error::OwnSignatureInvalid)
                | (Fault::Manual, Error::ManualSignatureRequired) => {}
                (_, other) => panic!("{fault:?}: {other:?}"),
            }
            let pipe = pipe.0.borrow();
            let what = format!("{fault:?} at_server: {at_server}");
            let failed = fault != Fault::Manual;
            let told = failed.then_some(AlertDescription::InternalError);
            assert_eq!(pipe.alert, told, "{what}");
            if !at_server || !failed {
                let last = if failed { REFUSAL } else { 0 };
                assert_eq!(ROOM - pipe.room, hello + last, "{what}");
            }
        }
    }
}

#[test]
fn a_blocking_handshake_that_is_not_signed_says_so() {
    ends_unsigned(TlsStream::new, false);
}

/// How the peer goes away while the device takes its time, and what the handshake then
/// says: that alert, or an error of this kind.
type Leaving = (fn(&mut Pipe), Result<AlertDescription, (ErrorKind, bool)>);
fn leavings() -> [Leaving; 3] {
    [
        (
            // Not under any key if it is a client that has not heard of ours.
            |pipe| {
                let alert = AlertDescription::HandshakeFailure;
                pipe.peer.abort_with_alert(alert);
                pipe.collect();
            },
            Ok(AlertDescription::HandshakeFailure),
        ),
        (
            |pipe| pipe.ended = true,
            Err((ErrorKind::UnexpectedEof, true)),
        ),
        (
            |pipe| pipe.silence = ErrorKind::ConnectionReset,
            Err((ErrorKind::ConnectionReset, false)),
        ),
    ]
}
/// Nothing went out since `room` was there, and the device is left alone.
fn nobody_signed(
    error: &io::Error,
    expected: Result<AlertDescription, (ErrorKind, bool)>,
    watch: &Watch,
    pipe: &Pipe,
    room: usize,
) {
    let left = watch.dropped.load(Ordering::Relaxed);
    match expected {
        Ok(alert) => assert_eq!(Error::of(error).unwrap().peer_alert(), Some(alert)),
        Err(seen) => assert_eq!((error.kind(), Error::of(error).is_some()), seen),
    }
    assert_eq!(left, 1, "{error}");
    assert_eq!((pipe.room, pipe.alert), (room, None), "{error}");
}

/// Waits for nothing, and reads what is there.
fn look(pipe: &mut Lent, signer: &SignerWait<'_>, buf: &mut [u8]) -> io::Result<Awaited> {
    assert!(matches!(signer, SignerWait::Pause(_)));
    let input = match pipe.read(buf) {
        _ if buf.is_empty() => None,
        Err(e) if e.kind() == ErrorKind::WouldBlock => None,
        read => Some(read?),
    };
    Ok(Awaited {
        signer: None,
        input,
    })
}

#[test]
fn a_blocking_wait_for_a_signer_hears_the_peer_leave() {
    for at_server in [true, false] {
        for (leave, expected) in leavings() {
            let watch = Arc::default();
            let (conn, pipe) = watched(Fault::Waits, at_server, false, &watch);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let mut room = None;
            let error = TlsStream::new_awaiting(pipe.clone(), conn, |pipe, signer, buf| {
                if room.is_none() {
                    room = Some(pipe.0.borrow().room);
                    leave(&mut pipe.0.borrow_mut());
                }
                look(pipe, signer, buf)
            });
            let error = error.unwrap_err();
            nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room.unwrap());
        }
    }
}

/// The caller's own reason to give up is the error of the handshake.
#[test]
fn a_blocking_wait_for_a_signer_can_be_given_up() {
    let watch = Arc::default();
    let (conn, pipe) = watched(Fault::Waits, false, false, &watch);
    let error = TlsStream::new_awaiting(pipe, conn, |_, _, _| {
        Err(io::Error::new(ErrorKind::TimedOut, "enough"))
    });
    let error = error.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "enough");
    assert_eq!(watch.dropped.load(Ordering::Relaxed), 1);

    let (conn, pipe) = unsigned(Fault::Waits, false, false);
    let error = TlsStream::new_awaiting(pipe, conn, |_, _, _| {
        Ok(Awaited {
            signer: Some(Err(ErrorKind::TimedOut.into())),
            input: None,
        })
    });
    let error = error.unwrap_err();
    assert!(matches!(Error::of(&error), Some(Error::SignerFailed(_))));
}

/// More than can be taken in before the handshake is done.
const EARLY: usize = 3 << 20;

/// A server that goes on while its client signs is held back by the transport. A byte at
/// a time does not have the device asked again.
#[test]
fn what_comes_beside_a_signer_is_bounded() {
    let watch: Arc<Watch> = Arc::default();
    let (conn, pipe) = watched(Fault::Waits, false, false, &watch);
    let (mut calls, mut pieces) = (0, 0);
    let mut stream = TlsStream::new_awaiting(Lent(Rc::new(RefCell::new(pipe))), conn, {
        |pipe, _, buf| {
            if calls == 0 {
                pipe.0.borrow_mut().go_on();
            }
            calls += 1;
            if buf.is_empty() {
                watch.go.store(true, Ordering::Relaxed);
                return Ok(Awaited::signer());
            }
            // The first pause is over sooner or later.
            pieces += 1;
            let limit = if pieces < 100 { 1 } else { buf.len() };
            let input = Some(pipe.read(&mut buf[..limit])?);
            Ok(Awaited {
                signer: None,
                input,
            })
        }
    })
    .unwrap();
    assert!(pieces > 100);
    assert!(watch.resumed.load(Ordering::Relaxed) < pieces);
    let mut data = vec![0; EARLY];
    stream.read_exact(&mut data).unwrap();
    assert!(data.iter().all(|byte| *byte == 7));
}

/// The peer takes only a part, or is gone. That is not what went wrong.
#[test]
fn an_alert_that_does_not_arrive_changes_nothing() {
    for full in [ErrorKind::WouldBlock, ErrorKind::BrokenPipe] {
        for at_server in [true, false] {
            let (conn, mut pipe) = unsigned(Fault::Refuses, at_server, false);
            (pipe.room, pipe.full) = (conn.pending_output() + 10, full);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let error = TlsStream::new(pipe.clone(), conn).unwrap_err();
            assert!(matches!(Error::of(&error), Some(Error::SignerFailed(_))));
            assert!(pipe.0.borrow().refused, "all of it was tried");
        }
    }
}

/// The error of the wait would be taken for the transport's, and this one for a timeout.
#[test]
fn a_signer_that_nobody_can_wait_for_has_failed() {
    use core::error::Error as _;
    for at_server in [true, false] {
        let (conn, pipe) = unsigned(Fault::Refuses, at_server, false);
        let mut stream = TlsStream::start(pipe, conn);
        loop {
            match stream.conn.drive().unwrap() {
                Step::WantRead => stream.receive().unwrap(),
                Step::WantWrite => stream.push().unwrap(),
                Step::WantSigner(_) => break,
                Step::Complete => panic!("nobody has signed"),
            }
        }
        let sent = stream.get_ref().room;
        let error = stream.signer_lost(ErrorKind::WouldBlock.into());
        let error = stream.unsigned(error);
        assert_eq!(error.kind(), ErrorKind::Other);
        let error = Error::of(&error).unwrap();
        assert!(matches!(error, Error::SignerFailed(_)));
        let cause = error.source().unwrap().downcast_ref::<io::Error>();
        assert_eq!(cause.unwrap().kind(), ErrorKind::WouldBlock);
        let pipe = stream.get_ref();
        assert_eq!(pipe.alert, Some(AlertDescription::InternalError));
        assert!(at_server || sent - pipe.room == REFUSAL);
    }
}

fn kind<T: fmt::Debug>(result: io::Result<T>) -> ErrorKind {
    result.unwrap_err().kind()
}

#[test]
fn a_tls_failure_is_repeated_with_its_cause() {
    for (kind, cause) in [
        (ErrorKind::UnexpectedEof, Error::Truncated),
        (ErrorKind::InvalidData, Error::Limit(TlsLimit::QuietBytes)),
        (
            ErrorKind::InvalidData,
            Error::Certificate(crate::tls::CertificateReason::Purpose.into()),
        ),
        (ErrorKind::Other, Error::NoVerificationTime),
    ] {
        let mut stream = open(TLS13);
        let first = match cause {
            Error::Truncated => stream.feed(&[]),
            Error::Limit(TlsLimit::QuietBytes) => stream.hear(MAX_QUIET.max() + 1),
            _ => stream.fed(|_| Err::<(), _>(cause.clone())),
        };
        for e in [
            first.unwrap_err(),
            stream.read(&mut [0]).unwrap_err(),
            stream.write(b"x").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.close().unwrap_err(),
        ] {
            assert_eq!(e.kind(), kind);
            assert_eq!(Error::of(&e), Some(&cause));
        }
    }
}

#[test]
fn a_write_without_room_goes_on_where_it_stopped() {
    for version in [TLS12, TLS13] {
        let mut stream = open(version);
        stream.get_mut().room = 7;
        assert_eq!(stream.write(b"first").unwrap(), 5);
        assert!(stream.output_owed());
        for _ in 0..3 {
            assert_eq!(kind(stream.write(b"never")), ErrorKind::WouldBlock);
            assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
        }
        assert!(stream.get_mut().peer.recv().is_empty());
        stream.get_mut().room = usize::MAX;
        assert_eq!(stream.write(b"second").unwrap(), 6);
        assert!(!stream.output_owed());
        assert_eq!(stream.get_mut().peer.recv(), b"firstsecond");
    }
}

/// The peer answers only once it has the request, so waiting for the answer
/// before that would be for ever.
#[test]
fn a_read_first_finishes_a_flush_that_is_owed() {
    let mut stream = open(TLS13);
    let again = ErrorKind::WouldBlock;
    stream.get_mut().flushes = VecDeque::from([again, again, again]);
    let reads = stream.get_ref().reads;
    assert_eq!(stream.write(b"request").unwrap(), 7);
    assert!(stream.output_owed());
    for _ in 0..2 {
        assert_eq!(kind(stream.read(&mut [0; 8])), again);
    }
    assert_eq!(stream.get_ref().reads, reads, "waited for input");
    assert_eq!(kind(stream.read(&mut [0; 8])), again);
    assert_eq!(stream.get_mut().peer.recv(), b"request");
    stream.get_mut().say(b"reply");
    let mut out = [0; 8];
    assert_eq!(stream.read(&mut out).unwrap(), 5);
    assert_eq!(&out[..5], b"reply");
}

#[test]
fn what_is_decrypted_comes_before_whatever_is_wrong_with_the_output() {
    for full in [ErrorKind::WouldBlock, ErrorKind::BrokenPipe] {
        let mut stream = open(TLS13);
        stream.get_mut().say(b"abc");
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        stream.get_mut().full = full;
        stream.get_mut().room = 3;
        assert_eq!(stream.write(b"lost").unwrap(), 4);
        for expected in b"bc" {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            assert_eq!(byte[0], *expected);
        }
        // The transport could wait, and the peer for what it did not get.
        let reads = stream.get_ref().reads;
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(stream.get_ref().reads, reads);
    }
}

/// What the peer does after its last data.
type Ending = fn(&mut Pipe);
/// The end of the stream, or an error of this kind and whether TLS made it.
type Verdict = Result<(), (ErrorKind, bool)>;

/// How the peer can end, and what a read says to that if the output had failed
/// before with a broken pipe.
fn endings() -> Vec<(Ending, Verdict)> {
    vec![
        // Nothing more is there. Without the failure it could still come.
        (|_| (), Err((ErrorKind::BrokenPipe, false))),
        (
            |pipe| pipe.silence = ErrorKind::TimedOut,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        // What ended the connection was heard of with the write first.
        (
            |pipe| pipe.silence = ErrorKind::ConnectionReset,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        (
            |pipe| pipe.ended = true,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        // Why it did.
        (
            |pipe| {
                let refused = crate::tls::AlertDescription::CertificateRequired;
                pipe.peer.abort_with_alert(refused);
                pipe.collect();
            },
            Err((ErrorKind::InvalidData, true)),
        ),
        // A whole answer, with its end.
        (
            |pipe| {
                pipe.peer.close().unwrap();
                pipe.collect();
            },
            Ok(()),
        ),
    ]
}

/// The peer answered, or said what was wrong, and closed. The write that ran into
/// that must not hide it from whoever can look without waiting.
#[test]
fn what_the_peer_said_before_it_closed_is_read_after_a_failed_write() {
    for version in [TLS12, TLS13] {
        for (end, expected) in endings() {
            let mut stream = open(version);
            stream.get_mut().say(b"answer");
            end(stream.get_mut());
            stream.get_mut().room = 0;
            stream.get_mut().full = ErrorKind::BrokenPipe;
            assert_eq!(stream.write(b"upload").unwrap(), 6);
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
            let mut out = [0; 8];
            assert_eq!(kind(stream.read(&mut out)), ErrorKind::BrokenPipe);
            assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
            assert_eq!(&out[..6], b"answer");
            for _ in 0..2 {
                let last = stream.read_past_output(&mut out);
                match expected {
                    Ok(()) => assert_eq!(last.unwrap(), 0),
                    Err((kind, tls)) => {
                        let error = last.unwrap_err();
                        assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                    }
                }
            }
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
        }
    }
}

#[test]
fn a_read_past_output_that_failed_stays_failed() {
    for silence in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        let mut s = open(TLS13);
        s.get_mut().silence = silence;
        s.get_mut().room = 0;
        s.get_mut().full = ErrorKind::BrokenPipe;
        assert_eq!(s.write(b"x").unwrap(), 1);
        let first = s.read_past_output(&mut [0]).unwrap_err();
        assert_eq!(first.kind(), ErrorKind::BrokenPipe);
        let reads = s.get_ref().reads;
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        let repeat = s.read_past_output(&mut [0]).unwrap_err();
        assert!(core::ptr::eq(
            transport_error(&first).unwrap(),
            transport_error(&repeat).unwrap()
        ));
        assert_eq!(s.get_ref().reads, reads);
    }
}

/// A goodbye that could not be delivered is no reason to doubt what the peer says
/// about itself.
#[test]
fn an_undelivered_goodbye_does_not_explain_an_end_of_the_peer() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    stream.get_mut().ended = true;
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::Truncated));
}

fn at_quiet_limit(short_by: usize) -> TlsStream<Pipe> {
    let mut s = open(TLS13);
    s.get_mut().say(b"a");
    s.quiet = MAX_QUIET.max() - s.get_ref().inbox.len() + short_by;
    s.get_mut().say(b"b");
    s
}

#[test]
fn the_quiet_limit_is_independent_of_read_ahead() {
    let mut s = at_quiet_limit(0);
    let mut bytes = [0; 2];
    s.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"ab");

    let mut s = at_quiet_limit(1);
    let error = s.read(&mut bytes).unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
}

/// No alert goes out for the quiet limit, and what was queued before stays where it is. A fault
/// that the engine finds takes both along.
#[test]
fn a_quiet_peer_is_not_told() {
    for version in [TLS12, TLS13] {
        for quiet in [true, false] {
            let mut s = open(version);
            let pipe = s.get_mut();
            pipe.room = 0;
            pipe.room_after_read = Some(usize::MAX);
            // So that the read looks for input though the output is stuck.
            pipe.waits = Some(Waits::default());
            pipe.inbox.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
            assert_eq!(s.write(b"x").unwrap(), 1);
            if quiet {
                s.quiet = MAX_QUIET.max();
            }
            let error = s.read(&mut [0]).unwrap_err();
            let pipe = s.get_mut();
            if quiet {
                assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
                assert!(pipe.unflushed.is_empty());
                assert_eq!((pipe.peer.recv(), pipe.alert), (vec![], None));
            } else {
                let length = crate::tls::RecordRule::FragmentLength.into();
                assert_eq!(Error::of(&error), Some(&length));
                let told = Some(AlertDescription::RecordOverflow);
                assert_eq!((pipe.peer.recv(), pipe.alert), (b"x".to_vec(), told));
            }
        }
    }
}

/// The data in front of a failure is there whether or not both arrived at once.
#[test]
fn data_comes_before_a_failure_that_arrived_with_it() {
    for version in [TLS12, TLS13] {
        for together in [true, false] {
            let mut stream = open(version);
            stream.get_mut().say(b"abc");
            let mut byte = [0];
            if !together {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
            }
            // A record that no key can open.
            let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            stream.get_mut().inbox.extend(bad);
            // Our alert about it is nothing the peer here expects.
            stream.get_mut().room = 0;
            for expected in &b"abc"[usize::from(!together)..] {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                assert_eq!(byte[0], *expected);
                // Writes are over as soon as it is known.
                assert_eq!(stream.output.is_set(), together);
            }
            for _ in 0..2 {
                let error = stream.read(&mut byte).unwrap_err();
                assert_eq!(Error::of(&error), Some(&Error::BadRecordMac));
            }
        }
    }
}

#[test]
fn a_close_and_a_key_update_are_taken_once() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    stream.request_key_update().unwrap();
    for _ in 0..3 {
        assert_eq!(kind(stream.request_key_update()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
    }
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    assert_eq!(stream.connection().sent_key_updates(), 1);
    assert_eq!(stream.get_ref().peer.peer_key_updates(), 1);

    stream.get_mut().room = 9;
    assert_eq!(stream.write(b"last").unwrap(), 4);
    for _ in 0..3 {
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.write(b"late")), ErrorKind::BrokenPipe);
        assert_eq!(kind(stream.request_key_update()), ErrorKind::BrokenPipe);
    }
    assert!(!stream.get_ref().peer.received_close_notify());
    stream.get_mut().room = usize::MAX;
    // Whoever sends next finishes it.
    stream.flush().unwrap();
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"last");
    assert!(stream.get_ref().peer.received_close_notify());
    stream.close().unwrap();
    // The other direction is still open.
    stream.get_mut().say(b"!");
    assert_eq!(stream.read(&mut [0]).unwrap(), 1);
}

#[test]
fn a_timeout_of_a_write_ends_the_stream_and_is_its_cause() {
    let mut stream = open(TLS13);
    stream.get_mut().full = ErrorKind::TimedOut;
    stream.get_mut().room = 4;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().room = usize::MAX;
    assert!(!stream.output_owed());
    for e in [
        stream.read(&mut [0]).unwrap_err(),
        stream.write(b"x").unwrap_err(),
        stream.flush().unwrap_err(),
        stream.close().unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
        assert!(e.to_string().contains("timed out"));
    }
    assert!(stream.into_parts().is_err());
}

#[test]
fn a_failed_read_is_repeated_and_leaves_the_output_alone() {
    let mut stream = open(TLS13);
    for again in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        stream.get_mut().silence = again;
        assert_eq!(kind(stream.read(&mut [0])), again);
    }
    stream.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    // It would even get something now.
    stream.get_mut().say(b"late");
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    stream.write_all(b"bye").unwrap();
    stream.close().unwrap();
    assert_eq!(stream.get_mut().peer.recv(), b"bye");
    assert!(stream.get_ref().peer.received_close_notify());
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
}

/// Unless an earlier write is lost with it.
#[test]
fn a_goodbye_that_fails_does_not_end_the_reads() {
    for lost in [false, true] {
        let mut stream = open(TLS13);
        stream.get_mut().room = 0;
        if lost {
            assert_eq!(stream.write(b"x").unwrap(), 1);
        }
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        stream.get_mut().full = ErrorKind::BrokenPipe;
        assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
        stream.get_mut().say(b"!");
        let read = stream.read(&mut [0]);
        if lost {
            assert_eq!(kind(read), ErrorKind::BrokenPipe);
        } else {
            assert_eq!(read.unwrap(), 1);
        }
    }
}

/// TLS 1.2 owes the peer an answer to its goodbye.
#[test]
fn the_answer_to_a_goodbye_waits_behind_what_was_written() {
    let mut stream = open(TLS12);
    stream.get_mut().room = 6;
    assert_eq!(stream.write(b"late").unwrap(), 4);
    let peer = &mut stream.get_mut().peer;
    peer.send(b"!").unwrap();
    peer.close().unwrap();
    stream.get_mut().collect();
    let mut out = [0; 2];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 0);
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(stream.output_owed());
    assert_eq!(kind(stream.write(b"x")), ErrorKind::BrokenPipe);
    stream.get_mut().room = usize::MAX;
    // The end of the stream sends what it can.
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"late");
}

/// Has the peer ask for new keys again and again, with data in between that keeps
/// every other limit away.
fn ask(pipe: &mut Pipe) {
    pipe.peer.insist_on_key_update().unwrap();
    pipe.peer.send(b"!").unwrap();
    pipe.collect();
}

/// Two peers that write until neither has room.
#[test]
fn input_can_be_read_past_blocked_output() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 100;
    assert_eq!(stream.write(&[7; 1000]).unwrap(), 1000);
    stream.get_mut().say(b"theirs");
    let mut out = [0; 8];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
    assert_eq!(
        kind(stream.read_past_output(&mut out)),
        ErrorKind::WouldBlock
    );
    // There is one answer to all of these, so what is owed stays as it is.
    let owed = stream.backlog();
    for _ in 0..1000 {
        ask(stream.get_mut());
        assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    }
    assert!(stream.backlog() < owed + 64, "the answers pile up");
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    // The peer goes on, and data has the newest key.
    assert_eq!(stream.write(b"on").unwrap(), 2);
    let peer = &mut stream.get_mut().peer;
    assert_eq!(peer.recv().len(), 1002);
    assert!(peer.peer_key_updates() <= 2);
}

/// Whatever the peer sends, one wait for room is all there is, and none for input.
#[test]
fn a_read_without_room_takes_what_is_there_and_does_not_wait() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(Waits::default());
    stream.get_mut().room = 100;
    stream.get_mut().piece = 3;
    assert_eq!(stream.write(&[7; 1000]).unwrap(), 1000);
    let mut out = [0; 8];
    let mut read = |stream: &mut TlsStream<Pipe>| {
        stream.get_mut().waited = [0; 2];
        let read = stream.read(&mut out);
        assert_eq!(stream.get_ref().waited, [0, 1]);
        read.map(|n| out[..n].to_vec())
            .map_err(|error| error.kind())
    };
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    for _ in 0..3 {
        // New keys to answer for, in records that hold no data.
        stream.get_mut().peer.insist_on_key_update().unwrap();
        stream.get_mut().collect();
    }
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    // A record of which the end is still missing.
    stream.get_mut().say(b"theirs");
    let missing = stream.get_mut().inbox.split_off(9);
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    stream.get_mut().inbox = missing;
    assert_eq!(read(&mut stream).unwrap(), b"theirs");
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    assert_eq!(stream.get_mut().peer.recv().len(), 1000);
}

/// Then the peer may answer to what it got, and the read is one like any other.
#[test]
fn a_read_waits_again_once_there_was_room() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(Waits::default());
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().waited = [0; 2];
    stream.get_mut().room_after_read = Some(usize::MAX);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    assert_eq!(stream.get_ref().waited, [1, 1]);
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"x");
}

/// As if a TLS stream above had no room: that all is sent here frees nobody to wait.
#[test]
fn a_read_for_a_stream_without_room_does_not_wait() {
    let mut stream = open(TLS13);
    let waits = Waits::default();
    let above = waits.no_room();
    stream.get_mut().waits = Some(waits);
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().waited = [0; 2];
    stream.get_mut().room_after_read = Some(usize::MAX);
    let reads = stream.get_ref().reads;
    let read = straumr_time::without_waiting(&above, || kind(stream.read(&mut [0])));
    assert_eq!(read, Some(ErrorKind::WouldBlock));
    assert_eq!(stream.get_ref().reads, reads + 2, "it looked again");
    assert!(!stream.output_owed());
    assert_eq!(stream.get_ref().waited, [0; 2]);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    assert_eq!(stream.get_ref().waited, [1, 0]);
}

/// Nothing was owed when the read began.
#[test]
fn an_answer_without_room_does_not_hide_what_comes_after_the_question() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(Waits::default());
    stream.get_mut().room = 0;
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().piece = stream.get_ref().inbox.len();
    stream.get_mut().say(b"theirs");
    stream.get_mut().waited = [0; 2];
    let mut out = [0; 8];
    assert!(!stream.output_owed());
    assert_eq!(stream.read(&mut out).unwrap(), 6);
    assert!(stream.output_owed());
    assert_eq!(stream.get_ref().waited, [0, 1]);
}

/// What has gone wrong for good is said as before.
#[test]
fn a_failure_ends_a_read_without_room() {
    for input in [false, true] {
        let mut stream = open(TLS13);
        stream.get_mut().waits = Some(Waits::default());
        stream.get_mut().room = 0;
        assert_eq!(stream.write(b"x").unwrap(), 1);
        stream.get_mut().waited = [0; 2];
        let expected = if input {
            stream.get_mut().ended = true;
            ErrorKind::UnexpectedEof
        } else {
            stream.get_mut().peer.insist_on_key_update().unwrap();
            stream.get_mut().collect();
            stream.get_mut().full_after_read = Some(ErrorKind::BrokenPipe);
            ErrorKind::BrokenPipe
        };
        for _ in 0..2 {
            assert_eq!(kind(stream.read(&mut [0])), expected);
        }
        assert_eq!(stream.get_ref().waited[0], 0);
    }
}

/// TLS 1.3 leaves our side open, and the end of theirs stays the end.
#[test]
fn an_end_that_was_told_does_not_wait_for_later_writes() {
    let mut stream = open(TLS13);
    stream.get_mut().peer.close().unwrap();
    stream.get_mut().collect();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert!(stream.output_owed());
    assert!(remembers(&stream));
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.flush()), ErrorKind::BrokenPipe);
    assert!(!remembers(&stream));
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

/// The transport is gone for whoever writes.
fn hang_up(stream: &mut TlsStream<Pipe>) {
    stream.get_mut().room = 0;
    stream.get_mut().full = ErrorKind::BrokenPipe;
}
fn say_goodbye(stream: &mut TlsStream<Pipe>) {
    stream.get_mut().peer.close().unwrap();
    stream.get_mut().collect();
}

/// The secrets go with the last direction, whichever that is, and not before: the other
/// one still needs them.
#[test]
fn a_stream_that_failed_and_is_over_has_no_secrets_left() {
    let mut out = [0; 8];
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.get_mut().ended = true;
        let error = s.read(&mut out).unwrap_err();
        assert_eq!(Error::of(&error), Some(&Error::Truncated));
        assert!(!remembers(&s));
        assert_eq!(s.connection().pending_output(), 0, "nobody is told");

        let mut s = open(version);
        s.quiet = MAX_QUIET.max();
        s.get_mut().say(b"a");
        let error = s.read(&mut out).unwrap_err();
        assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
        assert!(!remembers(&s));
        assert_eq!(s.connection().pending_output(), 0, "nobody is told");

        // First the input, then the output.
        let mut s = open(version);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut out)), ErrorKind::ConnectionReset);
        assert_eq!(s.write(b"on").unwrap(), 2);
        assert_eq!(s.get_mut().peer.recv(), b"on");
        assert!(remembers(&s));
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert!(!remembers(&s));
        assert_eq!(kind(s.read(&mut out)), ErrorKind::ConnectionReset);
        assert_eq!(kind(s.write(b"x")), ErrorKind::BrokenPipe);

        // The other way round.
        let mut s = open(version);
        s.get_mut().say(b"answer");
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert_eq!(kind(s.read(&mut out)), ErrorKind::BrokenPipe);
        assert!(remembers(&s));
        assert_eq!(s.read_past_output(&mut out).unwrap(), 6);
        assert_eq!(&out[..6], b"answer");
        assert!(remembers(&s));
        assert_eq!(kind(s.read_past_output(&mut out)), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));

        // The peer had said its last, and that is still read, piece by piece.
        let mut s = open(version);
        s.get_mut().say(b"theirs");
        say_goodbye(&mut s);
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert!(remembers(&s));
        assert_eq!(s.read_past_output(&mut out[..4]).unwrap(), 4);
        assert!(!remembers(&s));
        assert_eq!(s.read_past_output(&mut out[4..]).unwrap(), 2);
        assert_eq!(&out[..6], b"theirs");
        for _ in 0..2 {
            assert_eq!(s.read_past_output(&mut out).unwrap(), 0);
        }
        assert_eq!(kind(s.close()), ErrorKind::BrokenPipe);
    }
}

/// Our own goodbye is the last thing that needs a key. It still goes out.
#[test]
fn a_goodbye_after_a_failed_read_needs_no_secrets_once_it_is_said() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        s.get_mut().room = 9;
        assert_eq!(s.write(b"last").unwrap(), 4);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert!(remembers(&s), "it is asked for and not said");
        // Room for the rest of the record and a part of the goodbye.
        s.get_mut().room = s.wire.pending().len() + 3;
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert!(!remembers(&s));
        assert!(s.output_owed());
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(!s.output_owed());
        assert_eq!(s.get_mut().peer.recv(), b"last");
        assert!(s.get_ref().peer.received_close_notify());

        // The read fails while the goodbye is still to be sealed.
        let mut s = open(version);
        s.get_mut().room = 9;
        assert_eq!(s.write(b"last").unwrap(), 4);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(
            kind(s.read_past_output(&mut [0])),
            ErrorKind::ConnectionReset
        );
        assert!(remembers(&s));
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(!remembers(&s));
        assert_eq!(s.get_mut().peer.recv(), b"last");
        assert!(s.get_ref().peer.received_close_notify());
    }
}

/// Two goodbyes are no failure, unless ours or a flush behind it is lost.
#[test]
fn a_stream_that_ended_well_can_still_export() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        say_goodbye(&mut s);
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        s.close().unwrap();
        assert!(remembers(&s));
        s.get_mut().flushes = VecDeque::from([ErrorKind::BrokenPipe]);
        assert_eq!(kind(s.flush()), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));
        assert_eq!(s.read(&mut [0]).unwrap(), 0);

        let mut s = open(version);
        say_goodbye(&mut s);
        hang_up(&mut s);
        // Before TLS 1.3 the read tries to answer.
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        assert_eq!(remembers(&s), version == TLS13);
        assert_eq!(kind(s.close()), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    }
}

/// The next driver knows that nothing more can be written.
#[test]
fn a_goodbye_is_remembered_across_drivers() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.close().unwrap();
        let (pipe, conn, rest) = s.into_parts().unwrap();
        assert!(rest.is_empty());
        let mut s = TlsStream::new(pipe, conn).unwrap();
        assert_eq!(kind(s.write(b"x")), ErrorKind::BrokenPipe);
        // Before TLS 1.3 the peer may send nothing after it.
        if version == TLS13 {
            s.get_mut().say(b"!");
            assert_eq!(s.read(&mut [0]).unwrap(), 1);
        }
        assert!(remembers(&s));
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        assert!(!remembers(&s));
        s.close().unwrap();
    }
}

/// The session drops what is the caller's, and the transport has no part in a panic there.
#[test]
fn a_panic_as_the_secrets_go_changes_nothing() {
    for version in [TLS12, TLS13] {
        let dropped = Arc::default();
        let mut s = open_logged(version, Arc::new(Brittle(Arc::clone(&dropped))));
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        s.get_mut().room = 0;
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(s.get_ref().peer.received_close_notify());
    }
}

fn panics<T>(call: impl FnOnce() -> T) {
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
    assert_eq!(
        panic.err().unwrap().downcast_ref(),
        Some(&"the transport"),
        "another panic"
    );
}

/// The transport passed on a part of a record, or took input, and that is not known here.
/// The next call would send the part again, or go on behind the gap.
#[test]
fn a_blocking_transport_that_panics_ends_both_directions() {
    type Call = fn(&mut TlsStream<Pipe>);
    let calls: [(&str, Call); 6] = [
        ("write", |s| drop(s.write(b"x"))),
        ("flush", |s| drop(s.flush())),
        ("close", |s| drop(s.close())),
        ("key update", |s| drop(s.request_key_update())),
        ("read", |s| drop(s.read(&mut [0]))),
        ("read past output", |s| drop(s.read_past_output(&mut [0]))),
    ];
    for version in [TLS12, TLS13] {
        for (name, call) in calls {
            if name == "key update" && version == TLS12 {
                continue;
            }
            let dropped = Arc::default();
            // The session drops that, and a second panic must not get in the way of the first.
            let mut s = open_logged(version, Arc::new(Brittle(Arc::clone(&dropped))));
            s.get_mut().say(b"theirs");
            s.get_mut().room = 7;
            s.get_mut().broken = true;
            assert!(remembers(&s));
            panics(|| call(&mut s));
            assert_eq!(dropped.load(Ordering::Relaxed), 1, "{name}");
            assert!(!remembers(&s), "{name}");
            assert!(!s.output_owed(), "{name}");

            // It works again, and is left alone.
            s.get_mut().broken = false;
            s.get_mut().room = usize::MAX;
            let (reads, sent) = (s.get_ref().reads, s.get_ref().unflushed.len());
            for _ in 0..2 {
                for error in [
                    s.write(b"x").unwrap_err(),
                    s.flush().unwrap_err(),
                    s.close().unwrap_err(),
                    s.request_key_update().unwrap_err(),
                    s.read(&mut [0]).unwrap_err(),
                    s.read_past_output(&mut [0]).unwrap_err(),
                ] {
                    assert_eq!(error.kind(), ErrorKind::Other, "{name}");
                    assert!(transport_error(&error).is_none(), "nobody said it");
                }
            }
            assert_eq!(s.get_ref().reads, reads, "{name}");
            assert_eq!(s.get_ref().unflushed.len(), sent, "{name}");
            assert!(s.into_parts().is_err(), "{name}");
        }
    }
}

/// What was read before the panic is still handed out, with the end behind it if the peer
/// had said one.
#[test]
fn a_blocking_transport_that_panics_does_not_hide_what_came_before() {
    for version in [TLS12, TLS13] {
        for ended in [false, true] {
            let mut s = open(version);
            s.get_mut().say(b"data");
            if ended {
                say_goodbye(&mut s);
            }
            assert_eq!(s.read(&mut [0]).unwrap(), 1);
            assert_eq!(s.connection().received_close_notify(), ended);
            s.get_mut().broken = true;
            panics(|| s.flush());
            assert!(!remembers(&s));
            let mut rest = [0; 8];
            assert_eq!(s.read(&mut rest).unwrap(), 3);
            assert_eq!(&rest[..3], b"ata");
            for _ in 0..2 {
                match s.read(&mut rest) {
                    Ok(n) => assert!(ended && n == 0),
                    Err(error) => assert!(!ended && error.kind() == ErrorKind::Other),
                }
            }
            assert_eq!(kind(s.write(b"x")), ErrorKind::Other);
        }
    }
}

/// The first failure of a direction stays what it was.
#[test]
fn a_panic_replaces_no_failure_from_before() {
    let mut s = open(TLS13);
    s.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
    s.get_mut().broken = true;
    panics(|| s.flush());
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
    assert_eq!(kind(s.flush()), ErrorKind::Other);
}

/// The wait for input is allowed again after a panic in a read that had no room.
#[test]
fn a_panic_in_a_read_without_room_leaves_no_wait_suspended() {
    let mut s = open(TLS13);
    s.get_mut().waits = Some(Waits::default());
    s.get_mut().room = 0;
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().say(b"theirs");
    s.get_mut().broken = true;
    panics(|| s.read(&mut [0]));
    assert_eq!(s.get_ref().suspended, Some(true), "it could have waited");
    assert!(!s.get_ref().waits.as_ref().unwrap().suspended());
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::Other);
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod sides {
    use super::*;
    use crate::stream::asynchronous::Wire;
    use core::task::{Context, Poll, Waker};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind, panic_any},
        task::Wake,
    };

    /// One waker per direction, as sockets and pipes have.
    enum Lone {}
    impl Lone {
        fn poll<T>(
            io: &mut Pipe,
            cx: &Context<'_>,
            way: usize,
            op: impl FnOnce(&mut Pipe) -> io::Result<T>,
        ) -> Poll<io::Result<T>> {
            io.give_way();
            match op(io) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    io.wakers[way] = Some(cx.waker().clone());
                    Poll::Pending
                }
                result => Poll::Ready(result),
            }
        }
    }
    impl Wire<Pipe> for Lone {
        fn read(io: &mut Pipe, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            if io.puts_off > 0 {
                io.puts_off -= 1;
                return straumr_time::come_again(cx);
            }
            Self::poll(io, cx, 0, |io| Read::read(io, buf))
        }
        fn write(io: &mut Pipe, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Self::poll(io, cx, 1, |io| Write::write(io, buf))
        }
        fn flush(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Self::poll(io, cx, 1, Write::flush)
        }
        fn close(io: &mut Pipe, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            io.interrupt(2)?;
            io.closes += 1;
            io.flushes.extend(core::mem::take(&mut io.lost));
            let kind = core::mem::replace(&mut io.closing, ErrorKind::NotConnected);
            Poll::Ready(Err(kind.into()))
        }
    }

    impl Wire<Lent> for Lone {
        fn read(io: &mut Lent, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            <Self as Wire<Pipe>>::read(&mut io.0.borrow_mut(), cx, buf)
        }
        fn write(io: &mut Lent, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            <Self as Wire<Pipe>>::write(&mut io.0.borrow_mut(), cx, buf)
        }
        fn flush(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            <Self as Wire<Pipe>>::flush(&mut io.0.borrow_mut(), cx)
        }
        fn close(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            <Self as Wire<Pipe>>::close(&mut io.0.borrow_mut(), cx)
        }
    }

    /// Whether the verifier keeps the handshake on the executor or not.
    #[test]
    fn an_asynchronous_handshake_that_is_not_signed_says_so() {
        fn handshake(pipe: Lent, conn: Connection) -> io::Result<TlsStream<Lent>> {
            let mut shaking = core::pin::pin!(TlsStream::handshake::<Lone>(pipe, conn));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..10_000 {
                if let Poll::Ready(result) = shaking.as_mut().poll(&mut cx) {
                    return result;
                }
                // For the timer and the verifier, on threads of their own.
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
            panic!("it goes on");
        }
        for blocks in [false, true] {
            ends_unsigned(handshake, blocks);
        }
    }

    /// Polls whenever it is woken until it is done, and has `meanwhile` look now and then.
    fn finish<T>(shaking: impl Future<Output = T>, mut meanwhile: impl FnMut()) -> T {
        let mut shaking = core::pin::pin!(shaking);
        let task = Arc::new(Task(AtomicUsize::new(1)));
        let waker = Waker::from(Arc::clone(&task));
        let mut cx = Context::from_waker(&waker);
        for _ in 0..10_000 {
            if task.0.swap(0, Ordering::Relaxed) > 0
                && let Poll::Ready(result) = shaking.as_mut().poll(&mut cx)
            {
                return result;
            }
            meanwhile();
            std::thread::sleep(core::time::Duration::from_millis(1));
        }
        panic!("it goes on");
    }

    /// The transport tells whoever read last.
    fn arrived(pipe: &Lent) {
        let waker = pipe.0.borrow_mut().wakers[0].take();
        waker.expect("nobody listens").wake();
    }

    #[test]
    fn an_asynchronous_wait_for_a_signer_hears_the_peer_leave() {
        for blocks in [false, true] {
            for at_server in [true, false] {
                for (leave, expected) in leavings() {
                    let watch = Arc::new(Watch::idle());
                    let (conn, pipe) = watched(Fault::Waits, at_server, blocks, &watch);
                    let pipe = Lent(Rc::new(RefCell::new(pipe)));
                    let mut room = None;
                    let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
                    let error = finish(shaking, || {
                        // It has been asked, so the handshake waits for it. Only the
                        // transport can wake that.
                        if room.is_none() && watch.resumed.load(Ordering::Relaxed) > 0 {
                            room = Some(pipe.0.borrow().room);
                            leave(&mut pipe.0.borrow_mut());
                            arrived(&pipe);
                        }
                    });
                    let error = error.unwrap_err();
                    nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room.unwrap());
                }
            }
        }
    }

    #[test]
    fn a_server_that_goes_on_is_held_back_until_the_client_has_signed() {
        for blocks in [false, true] {
            let watch: Arc<Watch> = Arc::default();
            let (conn, pipe) = watched(Fault::Waits, false, blocks, &watch);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
            let (mut all, mut left, mut still) = (0, 0, 0);
            let mut s = finish(shaking, || {
                if watch.resumed.load(Ordering::Relaxed) == 0 {
                    return;
                }
                if all == 0 {
                    pipe.0.borrow_mut().go_on();
                    all = pipe.0.borrow().inbox.len();
                    left = all;
                    return arrived(&pipe);
                }
                let now = pipe.0.borrow().inbox.len();
                still = if now == left { still + 1 } else { 0 };
                left = now;
                // The verifier's thread may take its time over any piece.
                if all - left >= SIGNER_LISTEN_BYTES / 2 && still >= 50 {
                    watch.go.store(true, Ordering::Relaxed);
                }
            })
            .unwrap();
            let taken = all - left;
            assert!(taken >= SIGNER_LISTEN_BYTES / 2, "{taken}");
            assert!(taken <= SIGNER_LISTEN_BYTES + DRIVER_READ_CHUNK, "{taken}");
            let mut got = 0;
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..10_000 {
                let read = s.poll_plain::<Lone>(&mut cx, |data| {
                    got += data.len();
                    data.len()
                });
                assert!(matches!(read, Poll::Ready(Ok(())) | Poll::Pending));
                if got == EARLY {
                    break;
                }
            }
            assert_eq!(got, EARLY);
        }
    }

    struct Panics;
    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic_any("the waker");
        }
    }

    /// The transport wakes both sides at once, and will not do so again.
    #[test]
    fn a_waker_that_panics_does_not_keep_the_other_side_asleep() {
        let broken = Waker::from(Arc::new(Panics));
        let mut broken = Context::from_waker(&broken);
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        // The transport remembers the writer last, who is called second.
        assert!(s.poll_plain::<Lone>(&mut broken, <[u8]>::len).is_pending());
        assert!(tasks.flush(&mut s).is_pending());
        tasks.woken();
        let panic = catch_unwind(AssertUnwindSafe(|| room(&mut s, 1))).unwrap_err();
        assert_eq!(panic.downcast_ref(), Some(&"the waker"));
        assert_eq!(tasks.woken(), (false, true));
    }

    #[derive(Default)]
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    struct Tasks {
        reader: Arc<Task>,
        writer: Arc<Task>,
    }
    impl Tasks {
        fn new() -> Self {
            Self {
                reader: Arc::default(),
                writer: Arc::default(),
            }
        }
        /// Whether each was woken since the last time.
        fn woken(&self) -> (bool, bool) {
            let woken = |task: &Task| task.0.swap(0, Ordering::Relaxed) > 0;
            (woken(&self.reader), woken(&self.writer))
        }
        fn read(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
            let waker = Waker::from(Arc::clone(&self.reader));
            s.poll_plain::<Lone>(&mut Context::from_waker(&waker), <[u8]>::len)
        }
        fn write(&self, s: &mut TlsStream<Pipe>, data: &[u8]) -> Poll<io::Result<usize>> {
            let waker = Waker::from(Arc::clone(&self.writer));
            s.poll_send::<Lone>(&mut Context::from_waker(&waker), data)
        }
        fn flush(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
            let waker = Waker::from(Arc::clone(&self.writer));
            s.poll_flush_all::<Lone>(&mut Context::from_waker(&waker))
        }
        fn close(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
            let waker = Waker::from(Arc::clone(&self.writer));
            s.poll_end::<Lone>(&mut Context::from_waker(&waker))
        }
    }
    fn room(s: &mut TlsStream<Pipe>, room: usize) {
        s.get_mut().room = room;
        if let Some(waker) = s.get_mut().wakers[1].take() {
            waker.wake();
        }
    }
    fn failed<T: fmt::Debug>(poll: Poll<io::Result<T>>) -> ErrorKind {
        match poll {
            Poll::Ready(result) => kind(result),
            Poll::Pending => panic!("it goes on"),
        }
    }

    #[test]
    fn both_hear_of_room_and_of_each_others_progress() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 3);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.flush(&mut s).is_pending());
        // The transport remembers the reader now.
        assert!(tasks.read(&mut s).is_pending());
        room(&mut s, usize::MAX);
        assert_eq!(tasks.woken(), (true, true));
        // Here the writer is first.
        assert!(tasks.flush(&mut s).is_ready());
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"y").is_ready());
        assert!(tasks.write(&mut s, b"z").is_pending());
        s.get_mut().room = usize::MAX;
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().1);
        assert!(tasks.write(&mut s, b"z").is_ready());
    }

    /// Every flush of this transport takes two polls. The reader is always
    /// first, and finishes the flush of what was written.
    #[test]
    fn a_reader_does_not_keep_a_flush_from_its_end() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().slow = Some(false);
        assert!(tasks.write(&mut s, b"x").is_ready());
        let mut polls = 0;
        loop {
            // There is always something to read as well.
            s.get_mut().say(b"!");
            assert!(tasks.read(&mut s).is_ready());
            polls += 1;
            if tasks.flush(&mut s).is_ready() {
                break;
            }
            assert!(polls < 5, "it begins again and again");
        }
        assert_eq!(polls, 2);
    }

    /// The reader's answer completes the flush that the writer waits for, and
    /// the transport has nobody to wake after that.
    #[test]
    fn a_reader_that_flushes_wakes_a_writer_that_does() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().slow = Some(false);
        assert!(tasks.flush(&mut s).is_pending());
        let peer = &mut s.get_mut().peer;
        peer.request_key_update().unwrap();
        peer.send(b"!").unwrap();
        s.get_mut().collect();
        tasks.woken();
        assert!(tasks.read(&mut s).is_ready());
        assert!(!s.output_owed());
        assert!(tasks.woken().1);
    }

    /// TLS under TLS fails to answer a key update, which only a flush tells.
    #[test]
    fn a_flush_that_was_given_up_covers_no_later_one() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
        assert!(tasks.flush(&mut s).is_pending());
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().flushes = VecDeque::from([ErrorKind::BrokenPipe]);
        assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
        assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
    }

    /// However much is written since, on the side that TLS 1.3 leaves open.
    #[test]
    fn a_reader_that_heard_the_end_sends_nothing_more() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert!(tasks.read(&mut s).is_ready());
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.read(&mut s).is_ready());
        s.get_mut().room = usize::MAX;
        assert!(tasks.read(&mut s).is_ready());
        assert!(s.output_owed());
        assert!(tasks.flush(&mut s).is_ready());
    }

    #[test]
    fn a_transport_is_not_closed_after_a_failure() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().closing = ErrorKind::TimedOut;
        for _ in 0..2 {
            assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
        }
        assert_eq!(s.get_ref().closes, 1);

        // A transport that was closed already may still have lost output of its
        // own, and then its flush fails.
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().lost = vec![ErrorKind::WouldBlock, ErrorKind::NotConnected];
        assert!(tasks.close(&mut s).is_pending());
        s.get_mut().closing = ErrorKind::BrokenPipe;
        for _ in 0..2 {
            assert_eq!(failed(tasks.close(&mut s)), ErrorKind::NotConnected);
        }
        assert_eq!(s.get_ref().closes, 1);

        // Closing could send what it holds of a record that was given up.
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().flushes = VecDeque::from([ErrorKind::TimedOut]);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
        assert_eq!(s.get_ref().closes, 0);
    }

    #[test]
    fn a_failure_wakes_whoever_would_hear_of_it() {
        // A write that fails, while the reader waits for input alone.
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().full = ErrorKind::TimedOut;
        room(&mut s, 0);
        tasks.woken();
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.woken().0);
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);

        // A record that no key can open, while the writer waits for room.
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.flush(&mut s).is_pending());
        s.get_mut().inbox = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
        assert!(tasks.woken().1);
        assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::InvalidData);
    }

    /// Whoever sleeps on the other side is told, and the transport is left alone: it
    /// would panic again.
    #[test]
    fn a_transport_that_panics_ends_both_sides() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().broken = true;
        panics(|| tasks.flush(&mut s));
        assert_eq!(tasks.woken(), (true, false));
        for _ in 0..2 {
            assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
            assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::Other);
            assert_eq!(failed(tasks.close(&mut s)), ErrorKind::Other);
        }
        assert_eq!(s.get_ref().closes, 0);
        assert!(!remembers(&s));

        // The reader panics as it sends for the writer, or as it reads, while the
        // writer waits for a flush of the transport's own.
        for owed in [true, false] {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            if owed {
                room(&mut s, 0);
                assert!(tasks.write(&mut s, b"x").is_ready());
            } else {
                s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
            }
            assert!(tasks.flush(&mut s).is_pending());
            assert_eq!(s.output_owed(), owed);
            s.get_mut().broken = true;
            panics(|| tasks.read(&mut s));
            assert_eq!(tasks.woken(), (false, true));
            assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::Other);
            assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
            assert!(!s.output_owed());
        }
    }

    /// The peer's last data and its close_notify are both in, and neither is lost to
    /// what happens to the writer.
    #[test]
    fn a_transport_that_panics_does_not_hide_an_end_that_was_there() {
        for version in [TLS12, TLS13] {
            let (tasks, mut s) = (Tasks::new(), open(version));
            s.get_mut().say(b"data");
            s.get_mut().peer.close().unwrap();
            s.get_mut().collect();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(s.poll_plain::<Lone>(&mut cx, |_| 1).is_ready());
            assert!(s.connection().received_close_notify());
            s.get_mut().broken = true;
            assert!(remembers(&s));
            panics(|| tasks.close(&mut s));
            assert!(!remembers(&s));
            let mut rest = Vec::new();
            for _ in 0..3 {
                let read = s.poll_plain::<Lone>(&mut cx, |data| {
                    rest.extend_from_slice(data);
                    data.len()
                });
                assert!(matches!(read, Poll::Ready(Ok(()))));
            }
            assert_eq!(rest, b"ata");
        }
    }

    /// The transport is as good as before, so the goodbye still goes out.
    #[test]
    fn a_panic_as_the_secrets_go_is_not_one_of_the_transport() {
        let dropped = Arc::default();
        let log = Arc::new(Brittle(Arc::clone(&dropped)));
        let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionReset);
        room(&mut s, 0);
        assert!(tasks.close(&mut s).is_pending());
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        room(&mut s, usize::MAX);
        assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
        assert!(s.get_ref().peer.received_close_notify());

        // One of the transport itself goes on, and the other side hears of it.
        let log = Arc::new(Brittle(Arc::clone(&dropped)));
        let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().broken = true;
        panics(|| tasks.flush(&mut s));
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert_eq!(tasks.woken(), (true, false));
    }

    /// A read that fails and a write that does, in either order.
    #[test]
    fn an_asynchronous_stream_that_is_over_has_no_secrets_left() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().silence = ErrorKind::TimedOut;
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);
        assert!(matches!(tasks.write(&mut s, b"on"), Poll::Ready(Ok(2))));
        assert!(remembers(&s));
        hang_up(&mut s);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        assert!(!remembers(&s));

        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        hang_up(&mut s);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        assert!(tasks.read(&mut s).is_pending());
        assert!(remembers(&s), "an answer may still come");
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));
    }

    /// Nothing leaves and nothing fails, but no write is possible any more.
    #[test]
    fn a_goodbye_of_the_peer_wakes_a_writer() {
        let (tasks, mut s) = (Tasks::new(), open(TLS12));
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.write(&mut s, b"y").is_pending());
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert!(tasks.read(&mut s).is_pending(), "the answer is owed");
        assert!(tasks.woken().1);
        assert_eq!(failed(tasks.write(&mut s, b"y")), ErrorKind::BrokenPipe);
        room(&mut s, usize::MAX);
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert!(!s.output_owed());
    }

    /// Whoever asks for that hears of the end although the peer takes nothing, and the
    /// answer goes with the shutdown.
    #[test]
    fn an_end_can_be_told_before_the_answer_to_it() {
        for written in [false, true] {
            let (tasks, mut s) = (Tasks::new(), open(TLS12));
            s.end_before_answer();
            room(&mut s, 0);
            if written {
                assert!(tasks.write(&mut s, b"x").is_ready());
                assert!(tasks.flush(&mut s).is_pending());
            }
            s.get_mut().say(b"!");
            s.get_mut().peer.close().unwrap();
            s.get_mut().collect();
            assert!(tasks.read(&mut s).is_ready());
            assert_eq!(tasks.woken().1, written, "no more can be written");
            for _ in 0..2 {
                assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
            }
            assert!(s.output_owed());
            if written {
                assert!(tasks.flush(&mut s).is_pending());
            }
            tasks.woken();
            room(&mut s, usize::MAX);
            assert_eq!(tasks.woken().1, written, "the writer sleeps on");
            assert!(tasks.close(&mut s).is_ready());
            assert!(!s.output_owed());
            assert!(s.get_ref().peer.received_close_notify());
        }
        // If there is room it is out with the end.
        let (tasks, mut s) = (Tasks::new(), open(TLS12));
        s.end_before_answer();
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert!(tasks.read(&mut s).is_ready());
        assert!(s.get_ref().peer.received_close_notify());
    }

    #[test]
    fn a_close_that_was_given_up_goes_out_with_a_read() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        assert!(tasks.close(&mut s).is_pending());
        assert!(tasks.read(&mut s).is_pending());
        assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::BrokenPipe);
        room(&mut s, usize::MAX);
        assert!(tasks.read(&mut s).is_pending());
        assert!(s.get_ref().peer.received_close_notify());
        // The transport has nothing left to close.
        assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
    }

    #[test]
    fn an_interrupted_flush_is_made_again() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        let interrupted = ErrorKind::Interrupted;
        s.get_mut().flushes = VecDeque::from([interrupted, interrupted]);
        assert!(matches!(tasks.flush(&mut s), Poll::Ready(Ok(()))));
    }

    /// What each call was interrupted since the last look.
    fn cuts(s: &mut TlsStream<Pipe>) -> [usize; 3] {
        core::mem::take(&mut s.get_mut().interrupted)
    }
    const ONCE: usize = crate::tls::limits::ASYNC_POLL_BUDGET + 1;

    /// One poll ends, and asks for the next one.
    #[test]
    fn interruptions_without_end_give_others_a_turn() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().interrupts = [usize::MAX; 3];
        for _ in 0..3 {
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
            assert_eq!(cuts(&mut s), [ONCE, 0, 0]);
            assert!(tasks.flush(&mut s).is_pending());
            assert!(tasks.woken().1);
            assert_eq!(cuts(&mut s), [0, ONCE, 0]);
        }
        // The engine has it, so it is taken, and nobody may offer it again.
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        assert_eq!(cuts(&mut s), [0, ONCE, 0]);
        assert!(tasks.write(&mut s, b"y").is_pending());
        tasks.woken();
        // A reader has it to send as well, and looks for input all the same. Both hear.
        assert!(tasks.read(&mut s).is_pending());
        assert_eq!(tasks.woken(), (true, true));
        assert_eq!(cuts(&mut s)[0], ONCE);
        s.get_mut().interrupts[1] = 0;
        assert!(tasks.close(&mut s).is_pending());
        assert!(tasks.woken().1);
        assert_eq!(cuts(&mut s), [0, 0, ONCE]);
        s.get_mut().interrupts = [0; 3];
        assert!(tasks.close(&mut s).is_ready());
        assert!(s.get_ref().peer.received_close_notify());
    }

    /// Whoever asks hears that a read was put off, for whatever reason that was, and of nothing
    /// else that is pending meanwhile.
    #[test]
    fn a_read_says_whether_it_found_nothing_or_was_put_off() {
        use straumr_time::{Asked, ask};
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        let put_off = |s: &mut TlsStream<Pipe>| {
            let mut cx = Context::from_waker(Waker::noop());
            tasks.woken();
            match ask(&mut cx, |_| tasks.read(s)) {
                Asked::Ready(result) => panic!("{result:?}"),
                Asked::Nothing => false,
                Asked::PutOff => {
                    assert!(tasks.woken().0);
                    true
                }
            }
        };
        assert!(!put_off(&mut s));
        s.get_mut().interrupts[0] = ONCE;
        assert!(put_off(&mut s));
        assert!(!put_off(&mut s));
        // The transport itself puts it off, as our sockets do.
        s.get_mut().puts_off = 1;
        assert!(put_off(&mut s));
        assert!(!put_off(&mut s));
        // One byte for each read.
        s.get_mut().say(&[7; 100]);
        s.get_mut().piece = 1;
        assert!(put_off(&mut s));
        s.get_mut().piece = usize::MAX;
        assert!(tasks.read(&mut s).is_ready());
        // Output that cannot leave is no answer about the input.
        s.get_mut().interrupts[1] = usize::MAX;
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(!put_off(&mut s));
        // It is lost, and the reactor gets a turn to find out why.
        s.get_mut().interrupts[1] = 0;
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(put_off(&mut s));
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    }

    /// Nor does the end of a peer that said goodbye put anything off, while our answer waits.
    #[test]
    fn an_end_that_waits_for_its_answer_is_not_put_off() {
        use straumr_time::{Asked, ask};
        let (tasks, mut s) = (Tasks::new(), open(TLS12));
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        room(&mut s, 0);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            ask(&mut cx, |_| tasks.read(&mut s)),
            Asked::Nothing
        ));
        room(&mut s, usize::MAX);
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    }

    /// A socket that puts reads off has not said that it is empty, and lost output is not told
    /// before what may lie there.
    #[test]
    fn a_transport_that_puts_reads_off_hides_no_answer_and_no_failed_write() {
        for found in [true, false] {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            s.get_mut().full = ErrorKind::BrokenPipe;
            room(&mut s, 0);
            assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
            s.get_mut().puts_off = usize::MAX;
            for _ in 1..ONCE {
                tasks.woken();
                assert!(tasks.read(&mut s).is_pending());
                assert!(tasks.woken().0);
            }
            if found {
                s.get_mut().puts_off = 0;
                s.get_mut().say(b"answer");
                assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
            } else {
                assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
            }
        }
    }

    /// Every record costs another look for room, and each of these has one attempt left.
    #[test]
    fn interrupted_output_does_not_multiply_with_the_input() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().interrupts[1] = usize::MAX;
        assert!(tasks.write(&mut s, b"x").is_ready());
        cuts(&mut s);
        s.get_mut().say(b"answer");
        s.get_mut().piece = 1;
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert!(cuts(&mut s)[1] <= ONCE * 2);
    }

    /// It does not say that nothing has come, so what was lost is not told yet.
    #[test]
    fn an_interrupted_read_after_a_failed_write_is_not_the_end() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        s.get_mut().interrupts[0] = ONCE * 3;
        for _ in 0..3 {
            tasks.woken();
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        s.get_mut().say(b"answer");
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert!(tasks.read(&mut s).is_pending());
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    }

    /// Nothing else comes, and the reader hears of the loss in the end.
    #[test]
    fn interruptions_without_end_hide_no_failed_write() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        s.get_mut().interrupts[0] = usize::MAX;
        for _ in 1..ONCE {
            tasks.woken();
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    }

    /// The end of the peer's output comes with an answer to send.
    #[test]
    fn an_end_waits_for_an_answer_that_is_interrupted() {
        let (tasks, mut s) = (Tasks::new(), open(TLS12));
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        s.get_mut().interrupts[1] = ONCE * 2;
        for _ in 0..2 {
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert!(s.get_ref().peer.received_close_notify());
    }

    /// Interruptions of every call are nobody's business. Only the last alert is given up after
    /// too many of them, since nobody polls again who could send it.
    #[test]
    fn an_interrupted_handshake_goes_on() {
        for cuts in [5, 100] {
            let (conn, mut pipe) = unsigned(Fault::Refuses, true, false);
            pipe.interrupts = [cuts; 3];
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
            let error = finish(shaking, || ()).unwrap_err();
            let error = Error::of(&error).unwrap();
            assert!(matches!(error, Error::SignerFailed(_)), "{error:?}");
            let told = (cuts < ONCE).then_some(AlertDescription::InternalError);
            assert_eq!(pipe.0.borrow().alert, told);
        }
    }

    #[test]
    fn a_reader_goes_on_while_nothing_is_taken() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        for _ in 0..1000 {
            ask(s.get_mut());
            assert!(tasks.read(&mut s).is_ready());
        }
        assert!(s.backlog() < 64, "the answers pile up");
    }

    /// A reader that waits hears of the failure from the writer, then takes what
    /// is there, and never waits again.
    #[test]
    fn a_reader_takes_what_is_ready_after_a_failed_write() {
        for (end, expected) in endings() {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            assert!(tasks.read(&mut s).is_pending());
            s.get_mut().say(b"answer");
            end(s.get_mut());
            s.get_mut().full = ErrorKind::BrokenPipe;
            room(&mut s, 0);
            tasks.woken();
            assert!(tasks.write(&mut s, b"x").is_ready());
            assert!(tasks.woken().0);
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
            if expected == Err((ErrorKind::BrokenPipe, false))
                && !s.get_ref().ended
                && s.get_ref().silence == ErrorKind::WouldBlock
            {
                assert!(tasks.read(&mut s).is_pending());
                assert!(tasks.woken().0);
            }
            for _ in 0..2 {
                let Poll::Ready(last) = tasks.read(&mut s) else {
                    panic!("it waits")
                };
                match expected {
                    Ok(()) => last.unwrap(),
                    Err((kind, tls)) => {
                        let error = last.unwrap_err();
                        assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                    }
                }
            }
        }
    }

    #[test]
    fn the_async_quiet_limit_is_independent_of_read_ahead() {
        let (tasks, mut s) = (Tasks::new(), at_quiet_limit(0));
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        let mut s = at_quiet_limit(1);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    }

    #[test]
    fn a_pending_read_after_a_failed_write_can_still_find_an_alert() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        let alert = crate::tls::AlertDescription::CertificateRequired;
        s.get_mut().peer.abort_with_alert(alert);
        s.get_mut().collect();
        for _ in 0..2 {
            let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
                panic!("missing alert")
            };
            assert_eq!(Error::of(&e), Some(&Error::AlertReceived(alert)));
        }
    }

    /// The transport puts a read off between any two parts of what it has, as
    /// Tokio does to a task that has used its share of a turn.
    #[test]
    fn a_read_that_is_put_off_again_after_a_failed_write_is_not_the_end() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        for _ in 0..3 {
            tasks.woken();
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
            s.get_mut().say(b"part");
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        }
        // Nothing comes any more, and one turn is all there is for that.
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        for _ in 0..2 {
            assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        }
    }

    #[test]
    fn an_async_read_that_failed_stays_failed() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        let reads = s.get_ref().reads;
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        assert_eq!(s.get_ref().reads, reads);
    }

    /// A system reports a peer that is gone as a timeout. To a reader that would
    /// say to go on.
    #[test]
    fn a_timeout_of_an_asynchronous_transport_ends_the_reads() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().silence = ErrorKind::TimedOut;
        let before = s.get_ref().reads;
        for _ in 0..2 {
            let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
                panic!("missing failure")
            };
            assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
            assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
        }
        assert_eq!(s.get_ref().reads, before + 1, "it was asked again");
    }

    /// The budget for reads is spent on the last piece of a record. What it
    /// completes is handed out, and nobody is told to come again for it.
    #[test]
    fn an_answer_does_not_wait_for_the_next_poll() {
        let budget = crate::tls::limits::ASYNC_POLL_BUDGET;
        for over in [0, 1] {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            // A header, the content type and a tag are around the data.
            let said = vec![7; budget + over - 22];
            s.get_mut().say(&said);
            assert_eq!(s.get_ref().inbox.len(), budget + over);
            s.get_mut().piece = 1;
            let mut got = Vec::new();
            let mut read = || {
                let waker = Waker::from(Arc::clone(&tasks.reader));
                s.poll_plain::<Lone>(&mut Context::from_waker(&waker), |data| {
                    got.extend_from_slice(data);
                    data.len()
                })
            };
            if over == 1 {
                assert!(read().is_pending());
                assert!(tasks.woken().0);
            }
            assert!(matches!(read(), Poll::Ready(Ok(()))));
            assert!(!tasks.woken().0);
            assert_eq!(got, said);
        }
    }
}
