//! Scripted transport and signing devices shared by the blocking and asynchronous cases.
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
    vec,
};
use straumr_base::entropy::EntropySource;
use straumr_base::time::{Cutoff, Deadline};
use straumr_host::stream::transport::{TransportWaits, Until, Way, WrongClock};
use straumr_test_support::HandClock;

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
    /// The error of a read that finds nothing panics as it is dropped.
    brittle: bool,
    intruder: Option<Arc<apart::Seen>>,
    /// How often a read and a write found nothing to do and could have waited.
    waited: [usize; 2],
}

/// A script describes calls. Standing conditions such as the remaining room,
/// a slow flush or the peer reaching EOF must survive an arbitrary number of
/// retries and can coincide with any cue.
#[derive(Clone, Copy)]
enum Direction {
    Read,
    Write,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    Close,
}

/// What becomes of a call.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cue {
    /// It does what it can.
    Go,
    Interrupted,
    Deferred,
    /// Only of a blocking read.
    Recalled,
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
impl straumr_host::stream::transport::Watch for Watching {
    fn now(&self) -> straumr_base::time::Reading {
        self.clock.time()
    }
    fn pause(&self, _: Duration) -> Result<(), WrongClock> {
        panic!("every wait took a second");
    }
    fn wait(&self, _: Deadline) -> io::Result<straumr_host::stream::transport::Woke> {
        self.watches.set(self.watches.get() + 1);
        assert!(self.watches.get() < 100, "it waits for ever");
        self.clock.slip(Duration::from_secs(1));
        Ok(straumr_host::stream::transport::Woke::MaybeReady)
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
            ends: Deadline::Never,
            clock: HandClock::new(),
            watches: Rc::default(),
            script: Default::default(),
            interrupted: [0; 3],
            above: None,
            brittle: false,
            intruder: None,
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
    fn cues<const N: usize>(&mut self, way: Direction, runs: [(usize, Cue); N]) {
        self.script[way as usize] = runs.into();
    }
    /// What the script has for this call.
    fn cue(&mut self, way: Direction) -> io::Result<()> {
        let way = way as usize;
        let Some((left, cue)) = self.script[way].front_mut() else {
            return Ok(());
        };
        let cue = *cue;
        *left -= 1;
        if *left == 0 {
            self.script[way].pop_front();
        }
        match cue {
            Cue::Go => Ok(()),
            Cue::Deferred => Err(straumr_host::stream::deferred()),
            Cue::Recalled => Err(straumr_host::stream::recalled()),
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
        Some(waits.until(way, &Cutoff::from_engine(self.clock.handle(), self.ends)))
    }
    /// The error of output that is not taken, as a `TimedSocket` has it: one that could not have
    /// waited knows no bound.
    fn refusal(&mut self, kind: ErrorKind) -> io::Error {
        self.refusals += 1;
        if let Some(seen) = &self.intruder {
            return io::Error::new(kind, apart::Nosy(Arc::clone(seen), "write error"));
        }
        if kind != ErrorKind::WouldBlock {
            return kind.into();
        }
        match &self.waits {
            Some(waits) if waits.suspended() => waits.no_room(),
            Some(waits) => waits.no_room_by(&waits.until(
                Way::Write,
                &Cutoff::from_engine(self.clock.handle(), self.ends),
            )),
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
        self.cue(Direction::Read)?;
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
            if let Some(seen) = &self.intruder {
                return Err(io::Error::new(
                    self.silence,
                    apart::Nosy(Arc::clone(seen), "read error"),
                ));
            }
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
        self.cue(Direction::Write)?;
        if self.excess {
            return Ok(usize::MAX);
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
        self.cue(Direction::Write)?;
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
    ends_with_limit(version, log, None)
}

fn ends_with_limit(
    version: ProtocolVersion,
    log: Arc<dyn KeyLog>,
    limit: Option<crate::tls::RecordSizeLimit>,
) -> (Connection, Connection) {
    let valid = validity();
    let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .policy(|p| p.versions(&[version]));
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[version]))
    .server_name("localhost")
    .key_log(log);
    let (client, server) = match limit {
        Some(n) => (client.record_size_limit(n), server.record_size_limit(n)),
        None => (client, server),
    };
    let client = client.build().unwrap();
    let server = server.build().unwrap();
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
    let key = straumr_test_crypto::p384_key(b"device");
    let cert = Certificate::fixture_self_hosts(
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
    roots.add_der(cert.to_der()).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public().tls13_only(), own)
        .client_auth(ClientAuth::new(roots.clone(), crate::tls::ClientAuthMode::Required).unwrap())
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
                let sent = if failed { hello + REFUSAL } else { 0 };
                assert_eq!(ROOM - pipe.room, sent, "{what}");
            }
        }
    }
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

/// More than can be taken in before the handshake is done.
const EARLY: usize = 3 << 20;

/// An end whose handshake has come as far as its signer.
fn parked<S: Read + Write>(pipe: S, conn: Connection) -> TlsStream<S> {
    let mut stream = TlsStream::start(pipe, conn);
    let (mut port, mut shaking) = (Blocking::default(), Shaking::default());
    loop {
        match stream.shake(&mut port, &mut shaking) {
            Ok(Next::Again) => {}
            Ok(Next::Input(input)) => {
                let result;
                (shaking.storage, result) = input.complete(&mut stream.conn);
                stream.told(&mut port, result).unwrap();
            }
            Ok(Next::Signer(_)) => return stream,
            Ok(Next::Done) | Err(_) => panic!("nobody has signed"),
        }
    }
}

/// Takes in all that the peer has said, in one step of the driver, and leaves it with the session.
fn take_in(stream: &mut TlsStream<Pipe>) -> io::Result<()> {
    let result = match stream.receive(&mut Blocking::default()) {
        Ok(()) => Ok(()),
        Err(super::drive::Stop::Failed(error)) => Err(error.take()),
        Err(super::drive::Stop::Later(_)) => panic!("there was input"),
    };
    assert!(stream.get_ref().inbox.is_empty(), "one step is not enough");
    result
}

fn kind<T: fmt::Debug>(result: io::Result<T>) -> ErrorKind {
    result.unwrap_err().kind()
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

fn at_quiet_limit(short_by: usize) -> TlsStream<Pipe> {
    let mut s = open(TLS13);
    s.get_mut().say(b"a");
    s.quiet.0 = MAX_QUIET.max() - s.get_ref().inbox.len() + short_by;
    s.get_mut().say(b"b");
    s
}

/// Has the peer ask for new keys again and again, with data in between that keeps
/// every other limit away.
fn ask(pipe: &mut Pipe) {
    pipe.peer.insist_on_key_update().unwrap();
    pipe.peer.send(b"!").unwrap();
    pipe.collect();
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

fn panics<T>(call: impl FnOnce() -> T) {
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
    assert_eq!(
        panic.err().unwrap().downcast_ref(),
        Some(&"the transport"),
        "another panic"
    );
}

mod apart;
mod loss;
mod room;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod sides;

mod closure;
mod drain;
mod failures;
mod handoff;
mod handshake_blocking;
