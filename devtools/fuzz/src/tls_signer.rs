//! The wait of a blocking handshake for a signer that takes its time, with
//! [`TlsStream::new_awaiting_on`]. The input says what each wait comes to: nothing yet, a signer that
//! can go on or has failed, an error, and a peer that leaves meanwhile, which is read beside the
//! signer or is not.
//!
//! The clock stands still, so the signer is asked again only when a wait says so. That makes the
//! number of questions exact. An asynchronous handshake waits with the clock of the system and
//! asks a blocking verifier on threads, and neither can be steered by an input. The tests of the
//! driver have them.

use crate::tls_peers::Endpoint;

use std::{
    cell::RefCell,
    io::{self, ErrorKind, Read, Write},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use straumr_base::entropy::EntropySource;
use straumr_fuzz_engine::{
    Marks, Seed, Target,
    wire::{End, Wire},
};
use straumr_test_support::HandClock;
use straumr_tls::{
    Awaited, TlsStream,
    signature_registry::SignatureScheme,
    tls::{
        AlertDescription, Connection, Error, HandshakeSigner, Identity, ProtocolVersion, SignOp,
        SignProgress, SignerFailure,
    },
};

use crate::tls_peers::{Keys, Party, Setup};

pub const TARGETS: &[Target] = &[Target {
    name: "tls_signer",
    run,
    words: &[],
    seeds,
    mutate: None,
}];

const NOW: Duration = Duration::ZERO;
const LEAVES: AlertDescription = AlertDescription::HandshakeFailure;

/// How often the signer was asked, and how many of its operations are gone.
#[derive(Default)]
struct Watch {
    asked: AtomicUsize,
    dropped: AtomicUsize,
}

struct Device {
    party: &'static Party,
    /// It is asked so often in vain.
    vain: usize,
    refuses: bool,
    watch: Arc<Watch>,
}

struct Work {
    signature: Vec<u8>,
    vain: usize,
    refuses: bool,
    watch: Arc<Watch>,
}

impl HandshakeSigner for Device {
    fn schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_SECP256R1_SHA256]
    }
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        _: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, SignerFailure> {
        let scheme = scheme.codepoint().to_be_bytes();
        Ok(Box::new(Work {
            signature: self
                .party
                .key
                .sign(crate::tls_wire::Scheme(scheme), message),
            vain: self.vain,
            refuses: self.refuses,
            watch: Arc::clone(&self.watch),
        }))
    }
}

impl SignOp for Work {
    fn resume(&mut self) -> Result<SignProgress, SignerFailure> {
        let before = self.watch.asked.fetch_add(1, Ordering::Relaxed);
        if before < self.vain {
            return Ok(SignProgress::Pending);
        }
        if self.refuses {
            return Err(SignerFailure::new(io::Error::from(ErrorKind::Other)));
        }
        Ok(SignProgress::Done(self.signature.clone()))
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        self.watch.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

struct World {
    wire: Wire,
    peer: Connection,
    /// It has neither left nor got an alert.
    alive: bool,
    /// The alert that it got.
    told: Option<AlertDescription>,
}

impl World {
    fn go_on(&mut self) {
        let said = self.peer.pop();
        self.wire.push(NOW, &said);
    }
    fn leave(&mut self, alert: bool) {
        if !std::mem::replace(&mut self.alive, false) {
            return;
        }
        if alert {
            self.peer.abort_with_alert(LEAVES);
            self.go_on();
        }
        self.wire.end(NOW, End::Eof);
    }
}

#[derive(Clone)]
struct Lent(Rc<RefCell<World>>);
impl Read for Lent {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut world = self.0.borrow_mut();
        assert!(world.wire.waiting(NOW), "both ends wait for each other");
        world.wire.read(NOW, buf).blocking()
    }
}
impl Write for Lent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().wire.write(NOW, bytes).blocking()
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut world = self.0.borrow_mut();
        world.wire.flush(NOW).blocking()?;
        let flushed = world.wire.take_flushed().to_vec();
        if world.alive && !flushed.is_empty() {
            if let Err(error) = world.peer.feed(&flushed) {
                let alert = error.peer_alert();
                world.told = Some(alert.expect("our end says nothing wrong"));
                world.alive = false;
            }
            world.go_on();
        }
        Ok(())
    }
}

/// Why the handshake has to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    /// The error of the wait.
    GivenUp,
    Signer,
    Alert,
    Eof,
}

/// The bits of a wait.
mod wait {
    /// The signer can go on, unless one of the others says something else.
    pub const READY: u8 = 1;
    pub const FAILED: u8 = 1 << 1;
    pub const GIVEN_UP: u8 = 1 << 2;
    pub const INTERRUPTED: u8 = 1 << 3;
    /// What the peer has said is read.
    pub const LISTENS: u8 = 1 << 4;
    /// The peer leaves before, with an alert or without.
    pub const ALERT: u8 = 1 << 5;
    pub const EOF: u8 = 1 << 6;
}

prefix!(Signer { how, vain });
const SERVER: u8 = 1;
const REFUSES: u8 = 2;
impl Signer {
    fn attempts(self) -> usize {
        usize::from(self.vain % 8)
    }
}
#[test]
fn signer_header() {
    assert!(Signer::read(&[0]).is_none());
    let (s, w) = Signer::read(&[255, 9, 4]).unwrap();
    assert_eq!(s.attempts(), 1);
    assert_eq!(s.with(w), [255, 9, 4]);
    assert_eq!(
        Signer {
            how: SERVER | REFUSES,
            vain: 4
        }
        .with(&[]),
        [3, 4]
    );
}

fn run(data: &[u8], marks: &mut Marks) {
    let Some((header, waits)) = Signer::read(data) else {
        return;
    };
    let (role, refuses) = (
        Endpoint::from_server_bit(header.how & SERVER != 0),
        header.how & REFUSES != 0,
    );
    let setup = Setup {
        client_auth: Some(true),
        client_shows: true,
        ..Setup::of(&[ProtocolVersion::TLSv1_3])
    };
    let peers = setup.build();
    let party = Keys::P256.parties().of(role);
    let watch = Arc::<Watch>::default();
    let device = Device {
        party,
        vain: header.attempts(),
        refuses,
        watch: Arc::clone(&watch),
    };
    let own = Identity::with_signer(vec![party.certificate.clone()], Arc::new(device)).unwrap();
    let (conn, peer) = if role == Endpoint::Server {
        let config = peers.server.to_builder().identity(own).build().unwrap();
        (
            Connection::server(&config),
            Connection::client(&peers.client).unwrap(),
        )
    } else {
        let config = peers.client.to_builder().identity(own).build().unwrap();
        (
            Connection::client(&config).unwrap(),
            Connection::server(&peers.server),
        )
    };
    let world = Rc::new(RefCell::new(World {
        wire: Wire::new(&[]),
        peer,
        alive: true,
        told: None,
    }));
    world.borrow_mut().go_on();

    let mut waits = waits.iter().copied();
    let mut ready = 0;
    let mut reason = None;
    // How the peer has left, if nobody has read that yet.
    let mut left = None;
    // The script alone decides the outcome. No advance and no timer wake.
    let clock = HandClock::new();
    let opened = TlsStream::new_awaiting_on(
        Lent(Rc::clone(&world)),
        conn,
        clock.as_ref(),
        |transport, _, slot| {
            assert_eq!(reason, None, "it goes on after the end");
            // Behind the last of them the signer is as fast as it can be.
            let wait = waits.next().unwrap_or(wait::READY);
            if wait & (wait::ALERT | wait::EOF) != 0 && transport.0.borrow().alive {
                let alert = wait & wait::ALERT != 0;
                transport.0.borrow_mut().leave(alert);
                left = Some(if alert { Reason::Alert } else { Reason::Eof });
            }
            if wait & wait::INTERRUPTED != 0 {
                return Err(ErrorKind::Interrupted.into());
            }
            if wait & wait::GIVEN_UP != 0 {
                reason = Some(Reason::GivenUp);
                return Err(ErrorKind::TimedOut.into());
            }
            let there = transport.0.borrow().wire.waiting(NOW);
            if wait & wait::LISTENS != 0 && there {
                let slot = slot.expect("there was little to read");
                slot.read_with(|buf| transport.read(buf))?;
                // Whatever has become of the signer.
                reason = Some(left.take().expect("only a peer that leaves says something"));
            }
            if wait & wait::FAILED != 0 {
                reason.get_or_insert(Reason::Signer);
                return Ok(Awaited::Failed(ErrorKind::Other.into()));
            }
            if wait & wait::READY != 0 {
                ready += usize::from(reason.is_none());
                return Ok(Awaited::Ready);
            }
            Ok(Awaited::Waiting)
        },
    );

    let asked = watch.asked.load(Ordering::Relaxed);
    assert_eq!(asked, 1 + ready, "it is asked when it can go on");
    let done = asked > header.attempts();
    if done && refuses {
        assert_eq!(reason, None);
        reason = Some(Reason::Signer);
    }
    let signed = reason.is_none();
    // A client is done with its own flight. A server still waits for that of its peer.
    if signed && role == Endpoint::Server {
        reason = left;
    }
    match (&opened, reason) {
        (Ok(stream), None) => {
            assert!(done && stream.connection().is_handshake_complete());
            marks.reached("signed");
            if ready > 1 {
                marks.reached("asked again");
            }
        }
        (Err(error), Some(reason)) => {
            let own = Error::of(error);
            let alert = own.and_then(Error::peer_alert);
            let right = match reason {
                Reason::GivenUp => own.is_none() && error.kind() == ErrorKind::TimedOut,
                Reason::Signer => matches!(own, Some(Error::SignerFailed(_))),
                Reason::Alert => alert == Some(LEAVES),
                Reason::Eof => own == Some(&Error::Truncated),
            };
            assert!(right, "{error:?} for {reason:?}");
            let world = world.borrow();
            if left.is_none() && world.told.is_some() {
                assert_eq!(world.told, Some(AlertDescription::InternalError));
            }
            if reason == Reason::Signer && world.alive {
                panic!("the peer is not told");
            }
            marks.reached(match (reason, signed) {
                (Reason::GivenUp, _) => "given up",
                (Reason::Signer, _) => "not signed",
                (_, false) => "left meanwhile",
                (_, true) => "left behind the signature",
            });
        }
        (opened, reason) => panic!("{reason:?} and {:?}", opened.as_ref().err()),
    }
    drop(opened);
    assert_eq!(watch.dropped.load(Ordering::Relaxed), 1, "work is left");
}

fn seeds() -> Vec<Seed> {
    use wait::{ALERT, EOF, FAILED, GIVEN_UP, INTERRUPTED, LISTENS, READY};
    let mut seeds = Vec::new();
    for (server, names) in [
        (
            0,
            [
                "client, at once",
                "client, waits",
                "client, refused",
                "client, lost",
                "client, given up",
                "client, an alert beside the signer",
                "client, the end",
            ],
        ),
        (
            SERVER,
            [
                "server, at once",
                "server, waits",
                "server, refused",
                "server, lost",
                "server, given up",
                "server, an alert beside the signer",
                "server, the end",
            ],
        ),
    ] {
        let input = |how, vain, waits: &[u8]| {
            Signer {
                how: how | server,
                vain,
            }
            .with(waits)
        };
        let inputs: [(Vec<u8>, &'static [&'static str]); 7] = [
            (input(0, 0, &[]), &["signed"]),
            (
                input(0, 3, &[0, READY, INTERRUPTED, 0, LISTENS | READY]),
                &["signed", "asked again"],
            ),
            (input(REFUSES, 1, &[0, READY]), &["not signed"]),
            (input(0, 3, &[READY, FAILED]), &["not signed"]),
            (input(0, 3, &[INTERRUPTED, GIVEN_UP | READY]), &["given up"]),
            (
                input(0, 1, &[0, ALERT | LISTENS | READY]),
                &["left meanwhile"],
            ),
            (input(0, 1, &[EOF, LISTENS]), &["left meanwhile"]),
        ];
        for (name, (input, reaches)) in names.into_iter().zip(inputs) {
            seeds.push(Seed::new(name, input, reaches));
        }
    }
    // Nobody listens until the signature is there.
    seeds.push(Seed::new(
        "server, an alert behind the signature",
        Signer {
            how: SERVER,
            vain: 1,
        }
        .with(&[ALERT, READY]),
        &["left behind the signature"],
    ));
    seeds.push(Seed::new(
        "client, an alert that nobody has read",
        Signer { how: 0, vain: 1 }.with(&[ALERT, READY]),
        &["signed"],
    ));
    seeds
}
