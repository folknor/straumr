use super::blocking::Blocking;
use super::drive::{Next, Shaking};
use super::*;
use crate::test_dates::validity;
use crate::{
    signature_registry::SignatureScheme,
    tls::{
        AlertDescription, CertificateVerifier, ClientAuth, ClientConfig, ClientPolicy,
        HandshakeSigner, Identity, KeyLog, LocalSigner, PeerCertificates, ProtocolVersion,
        RootCertStore, ServerConfig, ServerPolicy, SignOp, SignProgress, SignerFailure, SigningKey,
        Trust, VerifierError,
    },
    x509::{CertSigner, Certificate, DistinguishedName},
};
use alloc::{boxed::Box, collections::VecDeque, rc::Rc, sync::Arc};
use core::time::Duration;
use core::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{
    format,
    io::{Read, Write},
    string::ToString,
    time::Instant,
    vec,
};
use straumr_crypto::rng::EntropySource;
use straumr_test_support::HandClock;
use straumr_time::{Deadline, TransportWaits, Until, Way};

const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// A transport with the peer's session at its other end. The peer gets what
/// was written only once that is flushed, and its answers are there at once.
struct Pipe {
    excess: bool,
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
    bytes_read: usize,
    /// The most that one read gives.
    piece: usize,
    write_piece: usize,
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
    /// How many writes and flushes were refused. Without `waits` the errors can say which one it
    /// was.
    refusals: usize,
    numbered: bool,
    /// The fatal alert that the peer got.
    alert: Option<AlertDescription>,
    /// With it a driver can have this wait for nothing.
    waits: Option<TransportWaits>,
    /// The time that waits of its own have, and the clock of that.
    ends: Deadline,
    clock: Arc<HandClock>,
    /// How often somebody waited for this from outside of its calls. That takes a second each time.
    watches: Rc<Cell<usize>>,
    /// What becomes of the next calls, by direction, as runs of the same. After that they do what
    /// they can.
    script: [VecDeque<(usize, Cue)>; 3],
    /// How many calls were interrupted, by direction.
    interrupted: [usize; 3],
    /// The peer of a TLS stream over the one that has this. Its records are the data of the peer
    /// here.
    above: Option<Connection>,
    /// A write takes nothing, and does not say why.
    void: bool,
    /// The error of a read that finds nothing panics as it is dropped.
    brittle: bool,
    /// How often a read and a write found nothing to do and could have waited.
    waited: [usize; 2],
}

/// The directions of a script. Writes and flushes are one.
const READ: usize = 0;
const WRITE: usize = 1;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
const CLOSE: usize = 2;

/// What becomes of a call.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cue {
    /// It does what it can.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    Go,
    Interrupted,
    /// There is no input, no room, or the transport is not closed yet.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    Nothing,
    /// Only of a polled read.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    PutOff,
}

/// Which one it was.
#[derive(Debug)]
struct Refusal(usize);
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refusal {}", self.0)
    }
}
impl std::error::Error for Refusal {}

/// Each wait takes a second, and says that there may be something.
struct Watching {
    clock: Arc<HandClock>,
    watches: Rc<Cell<usize>>,
}
impl straumr_time::Watch for Watching {
    fn now(&self) -> Instant {
        self.clock.time()
    }
    fn pause(&self, _: Duration) {
        panic!("every wait took a second");
    }
    fn wait(&self, _: Deadline) -> io::Result<bool> {
        self.watches.set(self.watches.get() + 1);
        assert!(self.watches.get() < 100, "it waits for ever");
        self.clock.slip(Duration::from_secs(1));
        Ok(true)
    }
}

impl Pipe {
    fn new(peer: Connection) -> Self {
        Self {
            peer,
            excess: false,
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
            bytes_read: 0,
            piece: usize::MAX,
            write_piece: usize::MAX,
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
            refusals: 0,
            numbered: false,
            alert: None,
            waits: None,
            ends: Deadline::NEVER,
            clock: HandClock::new(),
            watches: Rc::default(),
            script: Default::default(),
            interrupted: [0; 3],
            above: None,
            void: false,
            brittle: false,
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
        if !self.waits.as_ref().is_some_and(TransportWaits::suspended) {
            self.waited[way] += 1;
        }
    }
    fn cues<const N: usize>(&mut self, way: usize, runs: [(usize, Cue); N]) {
        self.script[way] = runs.into();
    }
    /// What the script has for this call.
    fn cue(&mut self, way: usize) -> io::Result<()> {
        let Some((left, cue)) = self.script[way].front_mut() else {
            return Ok(());
        };
        let cue = *cue;
        *left -= 1;
        if *left == 0 {
            self.script[way].pop_front();
        }
        match cue {
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            Cue::Go => Ok(()),
            Cue::Interrupted => {
                self.interrupted[way] += 1;
                assert!(self.interrupted[way] < 100_000, "one poll never ends");
                Err(ErrorKind::Interrupted.into())
            }
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            Cue::Nothing => Err(ErrorKind::WouldBlock.into()),
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            Cue::PutOff => panic!("nobody polls"),
        }
    }
    /// How long a call may wait, if this can be asked.
    fn until(&self, way: Way) -> Option<Until> {
        let waits = self.waits.as_ref()?;
        Some(waits.until(way, self.ends, &self.clock.handle()))
    }
    /// The error of output that is not taken, as a `TimedSocket` has it: one that could not have
    /// waited knows no bound.
    fn refusal(&mut self, kind: ErrorKind) -> io::Error {
        self.refusals += 1;
        if kind != ErrorKind::WouldBlock {
            return kind.into();
        }
        match &self.waits {
            Some(waits) if waits.suspended() => waits.no_room(),
            Some(waits) => {
                waits.no_room_by(&waits.until(Way::Write, self.ends, &self.clock.handle()))
            }
            None if self.numbered => io::Error::new(kind, Refusal(self.refusals)),
            None => kind.into(),
        }
    }
    fn give_way(&mut self) {
        if self.broken {
            self.suspended = self.waits.as_ref().map(TransportWaits::suspended);
            std::panic::panic_any("the transport");
        }
    }
    fn collect(&mut self) {
        self.peer.pop_into(&mut self.inbox);
    }
}

impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.cue(READ)?;
        if self.excess {
            return Ok(out.len() + 1);
        }
        self.reads += 1;
        let until = self.until(Way::Read);
        if self.inbox.is_empty() {
            if self.ended {
                return Ok(0);
            }
            self.wait(0);
            if self.brittle {
                return Err(io::Error::new(self.silence, BrittleError));
            }
            if let (Some(waits), Some(until), ErrorKind::WouldBlock) =
                (&self.waits, until, self.silence)
            {
                waits.no_input(&until, || {
                    Box::new(Watching {
                        clock: Arc::clone(&self.clock),
                        watches: Rc::clone(&self.watches),
                    })
                });
                return Err(waits.nothing_by(&until));
            }
            return Err(self.silence.into());
        }
        let n = out.len().min(self.inbox.len()).min(self.piece);
        out[..n].copy_from_slice(&self.inbox[..n]);
        self.inbox.drain(..n);
        self.bytes_read += n;
        self.room = self.room_after_read.take().unwrap_or(self.room);
        self.full = self.full_after_read.take().unwrap_or(self.full);
        self.give_way();
        Ok(n)
    }
}
impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.cue(WRITE)?;
        if self.excess {
            return Ok(usize::MAX);
        }
        if self.void {
            return Ok(0);
        }
        if self.room == 0 {
            self.wait(1);
            return Err(self.refusal(self.full));
        }
        let n = data.len().min(self.room).min(self.write_piece);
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
        self.cue(WRITE)?;
        if let Some(kind) = self.flushes.pop_front() {
            return Err(self.refusal(kind));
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
        if let Some(above) = &mut self.above {
            let said = self.peer.recv();
            if !said.is_empty() {
                above.feed(&said).unwrap();
            }
            let answer = above.pop();
            if !answer.is_empty() {
                self.peer.send(&answer).unwrap();
            }
        }
        self.collect();
        Ok(())
    }
}

fn open(version: ProtocolVersion) -> TlsStream<Pipe> {
    open_logged(version, Arc::new(Silent))
}
/// A client and a server that have said nothing yet. The client is the only one that keeps `log`.
fn ends(version: ProtocolVersion, log: Arc<dyn KeyLog>) -> (Connection, Connection) {
    let valid = validity();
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
    (
        Connection::client(&client).unwrap(),
        Connection::server(&server),
    )
}
/// The session is the only one that keeps `log`.
fn open_logged(version: ProtocolVersion, log: Arc<dyn KeyLog>) -> TlsStream<Pipe> {
    let (client, server) = ends(version, log);
    let mut stream = TlsStream::new(Pipe::new(server), client).unwrap();
    // Takes in whatever follows the handshake.
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    stream
}

#[derive(Debug)]
struct BrittleError;
impl fmt::Display for BrittleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nothing yet")
    }
}
impl std::error::Error for BrittleError {}
impl Drop for BrittleError {
    fn drop(&mut self) {
        std::panic::panic_any("the transport");
    }
}

struct Silent;
impl KeyLog for Silent {
    fn log(&self, _: crate::tls::KeyLogRecord<'_>) {}
}
/// Counts that it is dropped, and panics there.
struct Brittle(Arc<AtomicUsize>);
impl KeyLog for Brittle {
    fn log(&self, _: crate::tls::KeyLogRecord<'_>) {}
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
        .tls_exporter(b"EXPORTER-test", None, &mut [0; 16]);
    assert!(matches!(
        exported,
        Ok(())
            | Err(Error::Exporter(
                crate::tls::ExporterFault::Ended | crate::tls::ExporterFault::Handshaking
            ))
    ));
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
    ) -> Result<Box<dyn SignOp>, crate::tls::SignerFailure> {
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
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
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
            _ => Err(SignerFailure::new("declined")),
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
    let valid = validity();
    // For either role.
    let key = crate::test_util::p384_key(b"device");
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("localhost"),
        &valid,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["localhost"],
    )
    .unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let good = Identity::new(chain.clone(), SigningKey::Ecdsa(key.clone())).unwrap();
    let key = LocalSigner::new(SigningKey::Ecdsa(key)).unwrap();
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
fn look(
    pipe: &mut Lent,
    signer: &SignerWait<'_>,
    buf: Option<SignerInput<'_>>,
) -> io::Result<Awaited> {
    assert!(matches!(signer, SignerWait::Pause(_)));
    if let Some(slot) = buf {
        match slot.read_with(|buf| pipe.read(buf)) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            other => other?,
        }
    }
    Ok(Awaited::Waiting)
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
        Ok(Awaited::Failed(ErrorKind::TimedOut.into()))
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
    let clock = HandClock::new();
    let mut stream =
        TlsStream::new_awaiting_on(Lent(Rc::new(RefCell::new(pipe))), conn, clock.as_ref(), {
            |pipe, _, buf| {
                if calls == 0 {
                    pipe.0.borrow_mut().go_on();
                }
                calls += 1;
                let Some(slot) = buf else {
                    watch.go.store(true, Ordering::Relaxed);
                    return Ok(Awaited::Ready);
                };
                pieces += 1;
                slot.read_with(|buf| {
                    let limit = if pieces < 100 { 1 } else { buf.len() };
                    pipe.read(&mut buf[..limit])
                })?;
                Ok(Awaited::Waiting)
            }
        })
        .unwrap();
    assert_eq!(stream.connection().wire_received(), SIGNER_LISTEN_BYTES);
    assert!(pieces > 100);
    assert_eq!(watch.resumed.load(Ordering::Relaxed), 2);
    let mut data = vec![0; EARLY];
    stream.read_exact(&mut data).unwrap();
    assert!(data.iter().all(|byte| *byte == 7));
}

/// A handshake gives back what stopped it as the transport said it, and does not read on when
/// there is no room.
#[test]
fn a_blocking_handshake_ends_with_the_error_of_its_transport() {
    for error in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        for output in [true, false] {
            let (conn, mut pipe) = unsigned(Fault::Waits, false, false);
            pipe.inbox.clear();
            (pipe.full, pipe.silence) = (error, error);
            if output {
                pipe.room = 0;
            } else {
                pipe.flushes = VecDeque::from([error]);
            }
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let failed = TlsStream::new(pipe.clone(), conn).unwrap_err();
            assert_eq!(failed.kind(), error);
            assert!(transport_error(&failed).is_none(), "it is the error itself");
            assert_eq!(pipe.0.borrow().reads, 0);
        }
        // The other end has said nothing yet.
        let (conn, mut pipe) = unsigned(Fault::Waits, true, false);
        pipe.inbox.clear();
        pipe.silence = error;
        assert_eq!(kind(TlsStream::new(pipe, conn)), error);
    }
}

/// A constructor can run inside a read. Its failure ends the handshake outright,
/// so the listener has no lost write of an open stream to wait past.
#[test]
fn a_loss_listener_does_not_change_a_handshake_timeout() {
    for flush in [false, true] {
        let (client, server) = ends(TLS13, Arc::new(Silent));
        let mut pipe = Pipe::new(server);
        if flush {
            pipe.flushes.push_back(ErrorKind::TimedOut);
        } else {
            (pipe.room, pipe.full) = (0, ErrorKind::TimedOut);
        }
        let (result, lost) = straumr_time::read_until_loss(|| TlsStream::new(pipe, client));
        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(transport_error(&error).is_none());
        assert!(lost.is_none());
    }
}

/// An end whose handshake has come as far as its signer.
fn parked<S: Read + Write>(pipe: S, conn: Connection) -> TlsStream<S> {
    let mut stream = TlsStream::start(pipe, conn);
    let (mut port, mut shaking) = (Blocking::default(), Shaking::default());
    loop {
        match stream.shake(&mut port, &mut shaking) {
            Ok(Next::Again) => {}
            Ok(Next::Input(input)) => {
                let result = input.feed(&mut stream.conn);
                stream.fed(result).unwrap()
            }
            Ok(Next::Signer(_)) => return stream,
            Ok(Next::Done) | Err(_) => panic!("nobody has signed"),
        }
    }
}

/// Whoever waits can report both, and an alert ends the handshake whatever became of the signer.
#[test]
fn a_blocking_wait_hears_an_alert_beside_the_signer() {
    for lost in [false, true] {
        for at_server in [true, false] {
            let watch: Arc<Watch> = Arc::default();
            let (conn, pipe) = watched(Fault::Waits, at_server, false, &watch);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let mut before = None;
            let error = TlsStream::new_awaiting(pipe.clone(), conn, |pipe, _, buf| {
                // One that is interrupted has not looked yet, and is asked again.
                if before.is_none() {
                    let resumed = watch.resumed.load(Ordering::Relaxed);
                    before = Some((pipe.0.borrow().room, resumed));
                    return Err(ErrorKind::Interrupted.into());
                }
                watch.go.store(true, Ordering::Relaxed);
                let alert = AlertDescription::HandshakeFailure;
                pipe.0.borrow_mut().peer.abort_with_alert(alert);
                pipe.0.borrow_mut().collect();
                buf.unwrap().read_with(|buf| pipe.read(buf))?;
                Ok(if lost {
                    Awaited::Failed(ErrorKind::TimedOut.into())
                } else {
                    Awaited::Ready
                })
            });
            let (error, (room, resumed)) = (error.unwrap_err(), before.unwrap());
            let told = Ok(AlertDescription::HandshakeFailure);
            nobody_signed(&error, told, &watch, &pipe.0.borrow(), room);
            assert_eq!(watch.resumed.load(Ordering::Relaxed), resumed);
        }
    }
}

/// Whoever waits for a signer is not shown what the peer sent before.
#[test]
fn a_wait_for_a_signer_begins_with_an_empty_buffer() {
    let (conn, pipe) = unsigned(Fault::Waits, true, false);
    let failed = TlsStream::new_awaiting(pipe, conn, |_, _, buf| {
        buf.unwrap().read_with(|buf| {
            assert!(!buf.is_empty() && buf.iter().all(|byte| *byte == 0));
            Ok(0)
        })?;
        Err(io::Error::new(ErrorKind::TimedOut, "seen"))
    });
    assert_eq!(failed.unwrap_err().to_string(), "seen");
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
            assert!(pipe.0.borrow().refusals > 0, "all of it was tried");
        }
    }
}

/// The error of the wait would be taken for the transport's, and this one for a timeout.
#[test]
fn a_signer_that_nobody_can_wait_for_has_failed() {
    use core::error::Error as _;
    for at_server in [true, false] {
        let (conn, pipe) = unsigned(Fault::Refuses, at_server, false);
        let mut stream = parked(pipe, conn);
        let mut port = Blocking::default();
        let sent = stream.get_ref().room;
        let error = stream.signer_lost(ErrorKind::WouldBlock.into());
        let error = stream.unsigned(&mut port, StreamStop::send(error));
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
            Error::Limit(TlsLimit::QuietBytes) => {
                let result = stream.quiet.charge(MAX_QUIET.max() + 1).map(|_| 0);
                stream.fed(result)
            }
            _ => stream.fed(Err(StreamStop::send(cause.clone()))),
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

#[test]
fn local_closure_and_transport_broken_pipe_are_distinct() {
    use crate::{StreamDirection, StreamFailure};
    let mut stream = open(TLS13);
    stream.ask_goodbye();
    let error = stream.writable().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
    assert_eq!(stream.write_status(), StreamDirection::Closed);
    assert_eq!(stream.read_status(), StreamDirection::Open);
    assert!(matches!(
        StreamFailure::of(&io::Error::from(ErrorKind::BrokenPipe)),
        StreamFailure::Transport(_)
    ));
    let nested = failure::unmistaken(error);
    assert!(matches!(
        StreamFailure::of(&nested),
        StreamFailure::Transport(_)
    ));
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

/// It is known before the error that brought it out is let go of.
#[test]
fn a_lost_write_is_kept_before_anything_of_the_transport_is_dropped() {
    let mut s = open(TLS13);
    hang_up(&mut s);
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().brittle = true;
    panics(|| s.read_past_output(&mut [0]));
    assert_eq!(kind(s.read_past_output(&mut [0])), ErrorKind::BrokenPipe);
}

#[test]
fn a_write_that_takes_nothing_is_the_end_of_the_output() {
    let mut s = open(TLS13);
    s.get_mut().void = true;
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().void = false;
    for _ in 0..2 {
        assert_eq!(kind(s.write(b"x")), ErrorKind::WriteZero);
        assert_eq!(kind(s.flush()), ErrorKind::WriteZero);
    }
    assert!(s.get_ref().unflushed.is_empty());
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
    s.quiet.0 = MAX_QUIET.max() - s.get_ref().inbox.len() + short_by;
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
            pipe.waits = Some(TransportWaits::default());
            pipe.inbox.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
            assert_eq!(s.write(b"x").unwrap(), 1);
            if quiet {
                s.quiet.0 = MAX_QUIET.max();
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

/// Model the record limit at close without sending a full key's worth of records.
/// The session has ended, so no read can ask it to process another record.
#[test]
fn a_goodbye_that_cannot_be_sealed_ends_input_too() {
    for ended in [false, true] {
        let mut s = open(TLS12);
        s.get_mut().say(b"ab");
        if ended {
            say_goodbye(&mut s);
        }
        assert_eq!(s.read(&mut [0]).unwrap(), 1);
        let reads = s.get_ref().reads;
        s.ask_goodbye();
        s.conn.forget();
        let limit = Error::Limit(TlsLimit::WriteKeyRecords(23_726_566));
        let error = s.end_output(Failure::Own(limit.clone()));
        assert_eq!(Error::of(&error), Some(&limit));
        let mut byte = [0];
        assert_eq!(s.read_past_output(&mut byte).unwrap(), 1);
        assert_eq!(byte, [b'b']);
        for _ in 0..2 {
            let read = s.read_past_output(&mut byte);
            if ended {
                assert_eq!(read.unwrap(), 0);
            } else {
                assert_eq!(Error::of(&read.unwrap_err()), Some(&limit));
            }
        }
        assert_eq!(s.get_ref().reads, reads);
    }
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
    ask(stream.get_mut());
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    let owed = stream.backlog();
    for _ in 1..1000 {
        ask(stream.get_mut());
        assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
        assert_eq!(stream.backlog(), owed, "the answers pile up");
    }
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    // The peer goes on, and data has the newest key.
    assert_eq!(stream.write(b"on").unwrap(), 2);
    let peer = &mut stream.get_mut().peer;
    assert_eq!(peer.recv().len(), 1002);
    assert!(peer.peer_key_updates() <= 2);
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
        s.quiet.0 = MAX_QUIET.max();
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

/// A driver can hand off the session before its first read, or partway through a record.
#[test]
fn into_parts_returns_all_unread_plaintext_once() {
    for version in [TLS12, TLS13] {
        for taken in 0..=3 {
            let mut s = open(version);
            s.get_mut().say(b"abc");
            let wire = core::mem::take(&mut s.get_mut().inbox);
            s.feed(&wire).unwrap();
            let mut prefix = [0; 3];
            s.read_exact(&mut prefix[..taken]).unwrap();
            assert_eq!(&prefix[..taken], &b"abc"[..taken]);
            let (_, mut conn, rest) = s.into_parts().unwrap();
            assert_eq!(rest, &b"abc"[taken..]);
            assert!(conn.recv().is_empty());
        }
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

mod loss;
mod room;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod sides;

#[test]
fn impossible_transport_counts_do_not_advance_tls() {
    let mut reading = open(TLS13);
    reading.get_mut().excess = true;
    assert!(reading.read(&mut [0]).is_err());

    let mut writing = open(TLS13);
    writing.get_mut().excess = true;
    let sent = writing.write_all(b"one").and_then(|()| writing.flush());
    assert!(sent.is_err());
}
