use super::*;
use crate::{
    exchange,
    identification::GREETING,
    limits,
    settings::Scheme,
    trust::{HostStore, PublicKey, Scope},
    wire::Writer,
};
use std::{
    cell::Cell,
    io::{Read, Write},
    rc::Rc,
    sync::Arc,
};
use straumr_host::{
    BlockingClock,
    stream::transport::{TransportWaits, Watch, Way, Woke},
};
use straumr_test_crypto::p384_key;
use straumr_test_support::HandClock;

fn trust() -> HostTrust {
    let mut w = Writer::new(150).unwrap();
    w.name(Scheme::P384.name()).unwrap();
    w.name("nistp384").unwrap();
    w.string(&p384_key(b"driver").public_key().to_sec1())
        .unwrap();
    let mut store = HostStore::new();
    store
        .pin(Scope::any(), PublicKey::parse(&w.finish()).unwrap())
        .unwrap();
    store.freeze().unwrap()
}
fn server() -> Server {
    Server {
        host: "fixture".into(),
        port: 22.try_into().unwrap(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stall {
    Write,
    Flush,
    NoWatch,
    Silent,
    Early,
    Short,
    Zero,
    Over,
    Interrupted,
    Panic,
}

struct Script {
    clock: Arc<HandClock>,
    waits: TransportWaits,
    stall: Stall,
    sent: Vec<u8>,
    calls: Rc<Cell<usize>>,
    limit: usize,
    wakes: Rc<Cell<usize>>,
}

impl Script {
    fn new(stall: Stall) -> Self {
        Self {
            clock: HandClock::new(),
            waits: TransportWaits::default(),
            stall,
            sent: Vec::new(),
            calls: Rc::default(),
            limit: usize::MAX,
            wakes: Rc::default(),
        }
    }
    fn stream(self) -> Blocking<Self> {
        let clock = BlockingClock::new(self.clock.handle()).unwrap();
        Blocking::new(self, clock).unwrap()
    }
    fn plan(&self, way: Way) -> straumr_host::stream::transport::Until {
        self.calls.set(self.calls.get() + 1);
        self.waits
            .until(way, &Cutoff::after(self.clock.handle(), time::Timeout::Off))
    }
    fn stuck(&self, u: &straumr_host::stream::transport::Until) -> io::Error {
        if !self.waits.suspended() {
            assert_eq!(u.end(), Deadline::At(self.clock.time()));
            assert_eq!(
                u.bar(),
                Deadline::after(self.clock.time(), limits::HANDSHAKE)
            );
        }
        self.waits.no_room_by(u)
    }
}

struct Wake(Arc<HandClock>, Rc<Cell<usize>>);
impl Watch for Wake {
    fn now(&self) -> Reading {
        self.0.time()
    }
    fn wait(&self, end: Deadline) -> io::Result<Woke> {
        assert_eq!(end, Deadline::after(self.now(), limits::HANDSHAKE));
        assert_eq!(self.1.replace(1), 0);
        Ok(Woke::MaybeReady)
    }
}
impl BoundedIo for Script {
    fn bounded(&self) -> bool {
        self.calls.get() < self.limit
    }
}
impl Write for Script {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let u = self.plan(Way::Write);
        match self.stall {
            Stall::Write | Stall::Early if self.wakes.get() == 0 => return Err(self.stuck(&u)),
            Stall::NoWatch if self.wakes.get() == 0 => {
                if self.waits.suspended() || u.end() == Deadline::At(self.clock.time()) {
                    return Err(self.stuck(&u));
                }
                assert_eq!(
                    u.end(),
                    Deadline::after(self.clock.time(), Pacing::LAYERED.length())
                );
                assert_eq!(
                    u.bar(),
                    Deadline::after(self.clock.time(), limits::HANDSHAKE)
                );
                self.wakes.set(1);
            }
            Stall::Zero => return Ok(0),
            Stall::Over => return Ok(bytes.len() + 1),
            Stall::Interrupted => return Err(io::ErrorKind::Interrupted.into()),
            Stall::Panic => panic!("writer"),
            _ => {}
        }
        assert_eq!(bytes, &GREETING[self.sent.len()..]);
        let n = if self.stall == Stall::Short {
            1
        } else {
            bytes.len()
        };
        self.sent.extend_from_slice(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let u = self.plan(Way::Write);
        assert_eq!(self.sent, GREETING);
        if self.stall == Stall::Flush && self.wakes.get() == 0 {
            return Err(self.stuck(&u));
        }
        Ok(())
    }
}
impl Read for Script {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let u = self.plan(Way::Read);
        if self.stall == Stall::NoWatch && self.wakes.get() == 0 {
            return Err(self.waits.nothing_by(&u));
        }
        if self.stall == Stall::Interrupted {
            assert_eq!(u.end(), Deadline::At(self.clock.time()));
            return Err(self.waits.nothing_by(&u));
        }
        if self.stall == Stall::Silent {
            let Deadline::At(end) = u.end() else {
                panic!("unbounded read")
            };
            self.clock
                .advance(end.saturating_duration_since(self.clock.time()).unwrap());
            return Err(self.waits.nothing_by(&u));
        }
        if self.stall == Stall::Early {
            assert_eq!(self.wakes.replace(1), 0);
            bytes[..3].copy_from_slice(b"SSH");
            return Ok(3);
        }
        if self.wakes.get() == 0 && matches!(self.stall, Stall::Write | Stall::Flush) {
            if !self.waits.suspended() {
                assert_eq!(u.end(), Deadline::At(self.clock.time()));
            }
            self.waits.no_input(&u, || {
                Box::new(Wake(Arc::clone(&self.clock), Rc::clone(&self.wakes)))
            });
            return Err(self.waits.nothing_by(&u));
        }
        assert_eq!(self.sent, GREETING);
        Ok(0)
    }
}

#[test]
fn wait_for_either_direction_then_finish_the_same_offer_or_flush() {
    for stall in [Stall::Write, Stall::Flush, Stall::Short, Stall::NoWatch] {
        let trust = trust();
        let script = Script::new(stall);
        let wakes = Rc::clone(&script.wakes);
        let mut client =
            Client::start(script.stream(), &trust, &server(), Deadline::Never).unwrap();
        assert!(matches!(
            client.handshake(),
            Err(Error::Protocol(exchange::Error::Truncated))
        ));
        assert_eq!(wakes.get(), usize::from(stall != Stall::Short));
        assert!(matches!(client.handshake(), Err(Error::Closed)));
    }
}

#[test]
fn input_during_a_write_is_retained_across_flush() {
    let trust = trust();
    let script = Script::new(Stall::Early);
    let calls = Rc::clone(&script.calls);
    let mut client = Client::start(script.stream(), &trust, &server(), Deadline::Never).unwrap();
    for expected in [2, 3, 4, 4] {
        assert_eq!(client.maintain(Deadline::Never).unwrap(), Progress::Moved);
        assert_eq!(calls.get(), expected);
    }
}

#[test]
fn caller_can_park_but_neither_budget_restarts() {
    for outer in [true, false] {
        let trust = trust();
        let script = Script::new(Stall::Silent);
        let clock = Arc::clone(&script.clock);
        let calls = Rc::clone(&script.calls);
        let now = clock.time();
        let connection = if outer {
            Deadline::after(now, Duration::from_secs(2))
        } else {
            Deadline::Never
        };
        let mut client = Client::start(script.stream(), &trust, &server(), connection).unwrap();
        let expected = if outer {
            connection
        } else {
            Deadline::after(now, limits::HANDSHAKE)
        };
        assert_eq!(client.next_deadline().unwrap(), expected);
        assert!(matches!(
            client.maintain(Deadline::At(HandClock::new().time())),
            Err(Error::Wait(WaitError::ForeignClock))
        ));
        assert_eq!(
            client.maintain(Deadline::At(now)).unwrap(),
            Progress::Deadline
        );
        assert_eq!(calls.get(), 0);
        let end = Deadline::after(now, Duration::from_secs(1));
        while client.maintain(end).unwrap() == Progress::Moved {}
        assert_eq!(Deadline::At(clock.time()), end);
        assert_eq!(client.next_deadline().unwrap(), expected);
        if outer {
            assert!(matches!(client.handshake(), Err(Error::ConnectionTimeout)));
        } else {
            clock.advance(limits::HANDSHAKE);
            assert!(matches!(
                client.handshake(),
                Err(Error::Protocol(exchange::Error::Timeout))
            ));
            assert_eq!(calls.get(), 3);
        }
    }
}

#[test]
fn bounds_checked_again_before_write_flush_and_read() {
    let trust = trust();
    for limit in 0..=2 {
        let script = Script::new(Stall::Silent);
        let calls = Rc::clone(&script.calls);
        let mut stream = script.stream();
        stream.for_call(&Deadlines::default()).unwrap().0.limit = limit;
        let mut client = Client::start(stream, &trust, &server(), Deadline::Never).unwrap();
        assert!(matches!(
            client.handshake(),
            Err(Error::Wait(WaitError::Unbounded))
        ));
        assert_eq!(calls.get(), limit);
    }
}

#[test]
fn failed_writes_are_terminal_and_interruptions_bounded() {
    let trust = trust();
    for (stall, kind) in [
        (Stall::Zero, io::ErrorKind::WriteZero),
        (Stall::Over, io::ErrorKind::InvalidInput),
        (Stall::Interrupted, stream::deferred().kind()),
    ] {
        let script = Script::new(stall);
        let calls = Rc::clone(&script.calls);
        let mut client =
            Client::start(script.stream(), &trust, &server(), Deadline::Never).unwrap();
        assert!(matches!(client.handshake(),Err(Error::Io(e)) if e.kind()==kind));
        assert!(calls.get() <= 2 * Budget::LIMIT);
        assert!(matches!(client.handshake(), Err(Error::Closed)));
    }
}

#[test]
fn unwinding_cannot_retry_an_unknown_write() {
    let trust = trust();
    let mut client = Client::start(
        Script::new(Stall::Panic).stream(),
        &trust,
        &server(),
        Deadline::Never,
    )
    .unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _result = client.maintain(Deadline::Never);
        }))
        .is_err()
    );
    assert!(matches!(client.handshake(), Err(Error::Closed)));
}

#[test]
fn setup_rejects_a_foreign_or_elapsed_budget_before_io() {
    let trust = trust();
    let script = Script::new(Stall::Panic);
    let end = Deadline::At(script.clock.time());
    assert!(matches!(
        Client::start(script.stream(), &trust, &server(), end),
        Err(Error::ConnectionTimeout)
    ));
    let script = Script::new(Stall::Panic);
    assert!(matches!(
        Client::start(script.stream(), &trust, &server(), end),
        Err(Error::Wait(WaitError::ForeignClock))
    ));
}

#[test]
fn input_probe_leaves_the_greeting_queued() {
    let mut client = Client::start(
        Script::new(Stall::Silent).stream(),
        &trust(),
        &server(),
        Deadline::Never,
    )
    .unwrap();
    assert!(client.probe_input(Deadline::Never).unwrap().is_pending());
    assert_eq!(
        client.probe(Deadline::Never).unwrap(),
        Poll::Ready(Progress::Moved)
    );
}

#[test]
fn probing_never_spends_a_wait_or_requires_a_borrowed_store() {
    for stall in [Stall::Silent, Stall::Write, Stall::Flush] {
        let script = Script::new(stall);
        let clock = Arc::clone(&script.clock);
        let now = clock.time();
        let mut client =
            Client::start(script.stream(), &trust(), &server(), Deadline::Never).unwrap();
        for _ in 0..4 {
            if client.probe(Deadline::Never).unwrap().is_pending() {
                break;
            }
        }
        assert!(client.probe(Deadline::Never).unwrap().is_pending());
        assert_eq!(clock.time(), now);
        assert_eq!(
            client.probe(Deadline::At(now)).unwrap(),
            Poll::Ready(Progress::Deadline)
        );
    }
}
