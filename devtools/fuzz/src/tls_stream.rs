//! [`TlsStream`], blocking and asynchronous, over a transport that does what the input says: it
//! cuts, holds off, interrupts, puts off, fails, ends and panics. At its other end is a peer of
//! our own, whose records can be changed, forged, repeated or lost on the way.
//!
//! Three accounts are kept, and compared after every call and every poll:
//!
//! - that of the peer ([`World::truth`]): what it said until where on the wire, and what it got;
//! - that of a second session with the same keys ([`Witness`]), which takes what the stream was
//!   given in other pieces. It has to agree with the first, and the stream with it;
//! - that of what the stream owes ([`Run`]): which direction is over and why, what was accepted
//!   and what is still to be sent, and who waits for what.
//!
//! The last one says what may be seen from outside, and does not repeat how the driver does it.
//!
//! A handshake has one answer. If something is wrong behind the last flight of the peer and comes
//! in the same read, no stream is made, and the data between the two is not given. So how the
//! peer is cut makes a difference there, and only there.
//!
//! A blocking handshake cannot be made again. So unless the input is strict about that, its transport
//! waits where another would refuse. With a strict one the handshake ends with the refusal.
//!
//! Not here: TLS over TLS, which is in [`tls_tunnel`](crate::tls_tunnel), since the account of the
//! calls is that of a single driver. The wait for a signer is in [`tls_signer`](crate::tls_signer).
//! A verifier that blocks runs on threads of its own, whose order no input decides, and the tests of
//! the driver have that. So they have the limit on bytes without data, by setting the count: it takes
//! a megabyte of records without data, and a peer of ours does not make those.

mod asynchronous;
mod blocking;
mod script;
mod seeds;
mod world;

use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, ErrorKind, Read, Write},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use straumr_fuzz_engine::{
    Marks, Target,
    wire::{Side, Wire},
};
use straumr_host::stream::{
    AfterRead, Asked, after_read, ask, ask_past_loss, read_past_loss, read_until_loss,
    transport::TransportWaits,
};
use straumr_tls::{
    TlsStream,
    tls::{Connection, Error, ProtocolVersion},
};
use tokio::io::ReadBuf;

use crate::tls_peers::{TLS12, TLS13};
use script::{Driver, Finale, Mode, Op, Script};
use world::{
    Blocking, Call, Lent, Look, Loss, RECORD, SHARE, Said, Thrown, Told, Witness, World, pattern,
};

pub const TARGETS: &[Target] = &[Target {
    name: "tls_stream",
    run,
    words: &[],
    seeds: seeds::all,
    mutate: Some(script::mutate),
}];

type Stream = TlsStream<Lent>;

/// Why a direction is over, or what a call that failed says.
#[derive(Clone, Debug, PartialEq)]
enum Verdict {
    End,
    /// Of this TLS session.
    Own(Error),
    Other(ErrorKind),
}

impl Verdict {
    fn of(error: &io::Error) -> Self {
        match Error::of(error) {
            Some(own) => Self::Own(own.clone()),
            None => Self::Other(error.kind()),
        }
    }
    /// A failure of the transport, for a direction that is over by it.
    fn below(kind: ErrorKind) -> Self {
        Self::Other(match kind {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => ErrorKind::ConnectionAborted,
            kind => kind,
        })
    }
}

/// What came of a call.
#[derive(Debug)]
enum Came<T> {
    Ready(T),
    Later,
    Failed(io::Error),
}

/// The caller of the transport caught its panic, or the call has come to something.
fn guarded<T>(call: impl FnOnce() -> T) -> Option<T> {
    // panic: goes on, unless it is the one that the script asked for.
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(done) => Some(done),
        Err(panic) if panic.is::<Thrown>() => None,
        // panic: goes on.
        Err(panic) => resume_unwind(panic),
    }
}

struct Run<'a> {
    script: &'a Script,
    world: Rc<RefCell<World>>,
    witness: Witness,
    marks: &'a mut Marks,
    delivered: usize,
    accepted: usize,
    /// Nothing more comes in, once what was decrypted is handed out.
    input: Option<Verdict>,
    output: Option<Verdict>,
    /// A close was asked for, also if that was given up.
    leaving: bool,
    /// So many key updates of our own.
    updates: usize,
}

impl Run<'_> {
    fn blocking(&self) -> bool {
        self.script.driver == Driver::Blocking
    }
    /// The peer has closed, and before TLS 1.3 that ends our side too.
    fn closed_by_peer(&self) -> bool {
        self.script.version == ProtocolVersion::TLSv1_2 && self.witness.closed()
    }
    fn may_write(&self) -> bool {
        self.output.is_none() && !self.leaving && !self.closed_by_peer()
    }

    /// A close is asked for, which a stream without output does not take up.
    fn leave(&mut self, before: &Before) {
        if before.output.is_none() {
            self.leaving = true;
            let mut world = self.world.borrow_mut();
            let flushes = world.flushes;
            world.leaving.get_or_insert((before.owed, flushes));
        }
    }

    /// Before each call or poll of an open stream.
    fn begin(&mut self, call: Call) {
        let mut world = self.world.borrow_mut();
        world.call = call;
        world.deaf = self.input.is_some();
        world.over |= self.input.is_some() && self.output.is_some();
    }

    /// After it: what was given is accounted for, and what that and the transport did to the two
    /// directions. Whether something has changed that the other side may wait for.
    fn settle(&mut self) -> bool {
        let before = (self.output.is_some(), self.may_write());
        let world = Rc::clone(&self.world);
        let mut world = world.borrow_mut();
        let failed_before = self.witness.error.is_some();
        self.witness.hear(&std::mem::take(&mut world.fresh));
        let (data, last) = world.truth(world.given);
        assert_eq!(self.witness.data, data, "what is authentic");
        assert_eq!(self.witness.closed(), last == Said::Closed, "who closed");
        let error = self.witness.error.clone();
        let alert = error.as_ref().and_then(Error::peer_alert);
        match last {
            Said::Alert(said) => assert_eq!(alert, Some(said)),
            _ => assert_eq!(alert, None, "an alert that the peer did not send"),
        }
        if world.untouched() && alert.is_none() {
            assert_eq!(error, None, "nobody did anything wrong");
        }

        let found = error.filter(|_| !failed_before);
        let lost = world.lost;
        // What fails behind an error of TLS is only the last word to the peer.
        let lost_first = found.is_none() || !after_input(&world);
        if let Some(kind) = lost.filter(|_| lost_first) {
            self.output.get_or_insert(Verdict::below(kind));
        }
        if let Some(error) = found {
            self.told_of(&world, &error, lost.is_some() && lost_first);
            self.input.get_or_insert(Verdict::Own(error.clone()));
            self.output.get_or_insert(Verdict::Own(error));
        }
        if world.panicked {
            self.output.get_or_insert(Verdict::Other(ErrorKind::Other));
            if !self.witness.closed() {
                self.input.get_or_insert(Verdict::Other(ErrorKind::Other));
            }
        }
        if world.alert.is_some() {
            assert!(self.witness.error.is_some(), "an alert for nothing");
        }
        world.over |= self.witness.error.is_some();
        assert!(
            world.heard <= self.accepted + RECORD,
            "more than was written"
        );
        drop(world);
        before != (self.output.is_some(), self.may_write())
    }

    /// After each call: a stream that says it owes nothing has sent all.
    fn owes(&self, owed: bool) {
        if owed || self.output.is_some() {
            return;
        }
        let world = self.world.borrow();
        assert!(!world.unflushed, "a flush was forgotten");
        if world.alive {
            assert_eq!(world.heard, self.accepted, "output was forgotten");
        }
    }

    /// The final attempt sends the remaining output first. Even with room,
    /// short writes can use its entire share before the alert reaches the peer.
    fn told_of(&mut self, world: &World, error: &Error, lost: bool) {
        if error.peer_alert().is_some() || lost || self.output.is_some() || self.leaving {
            return;
        }
        let reply = &world.call.reply;
        assert!(reply.attempted_write, "no write attempted for {error}");
        let exhausted = !self.blocking()
            && (reply.interrupted > SHARE || (reply.writes == SHARE && world.unflushed));
        if !exhausted
            && !reply.stalled
            && world.lost.is_none()
            && !world.panicked
            && (world.alive || world.alert.is_some())
        {
            assert!(world.alert.is_some(), "the peer was not told of {error}");
            assert_eq!(world.heard, self.accepted, "what was written before");
            self.marks.reached("told the peer");
        }
    }

    /// A direction that ended with `expected` says so each time.
    fn same(expected: &Verdict, error: &io::Error) {
        assert_eq!(&Verdict::of(error), expected);
    }

    fn read_came(&mut self, mode: Mode, came: &Came<Vec<u8>>, asked: Option<bool>, owed: bool) {
        let world = Rc::clone(&self.world);
        let world = world.borrow();
        let call = &world.call;
        if let Came::Ready(data) = came
            && !data.is_empty()
        {
            for byte in data {
                assert_eq!(
                    *byte,
                    pattern(true, self.delivered),
                    "at {}",
                    self.delivered
                );
                self.delivered += 1;
            }
            assert!(
                self.delivered <= self.witness.data,
                "more than is authentic"
            );
            self.marks.reached("data");
            if self.input.is_some() {
                self.marks.reached("data before a failure");
            }
            return;
        }
        assert_eq!(self.delivered, self.witness.data, "data was held back");
        match came {
            Came::Ready(_) => {
                assert!(self.witness.closed(), "an end that nobody said");
                self.input.get_or_insert(Verdict::End);
                assert_eq!(self.input, Some(Verdict::End));
                if !self.blocking()
                    && self.script.version == ProtocolVersion::TLSv1_2
                    && !self.script.end_first
                    && self.output.is_none()
                {
                    assert!(world.peer.received_close_notify(), "it is not answered");
                    assert_eq!(world.heard, self.accepted);
                    self.marks.reached("answered");
                }
                self.marks.reached("end");
            }
            Came::Later => {
                assert_eq!(self.input, None, "it waits after the end");
                if self.witness.closed() {
                    let answers = !self.blocking()
                        && self.script.version == ProtocolVersion::TLSv1_2
                        && !self.script.end_first;
                    assert!(answers && owed, "it waits at the end");
                    self.marks.reached("waits to answer");
                    return;
                }
                self.waits(mode, call, asked, &world);
            }
            Came::Failed(error) => self.read_failed(mode, call, error, &world),
        }
    }

    /// A poll that found nothing, and is not at the end.
    fn waits(&mut self, mode: Mode, call: &Call, asked: Option<bool>, world: &World) {
        let held = call.input_vain + call.output_vain;
        if asked == Some(true) {
            if held == 0 {
                assert_eq!(call.reads, SHARE, "a share of a turn");
                self.marks.reached("turn");
            }
        } else {
            assert_eq!(call.last_look, Some(Look::Nothing), "nobody has looked");
        }
        if world.loss_counts() {
            if mode == Mode::Plain {
                let [nothing, put_off] = world.search;
                assert!(nothing < 2 && put_off <= SHARE, "it searches for too long");
            } else {
                self.marks.reached("waits past a loss");
            }
        }
    }

    fn read_failed(&mut self, mode: Mode, call: &Call, error: &io::Error, world: &World) {
        if let Some(input) = &self.input {
            Self::same(input, error);
            return;
        }
        assert!(
            !self.witness.closed(),
            "a failure in place of the end: {error}"
        );
        assert_eq!(self.witness.error, None);
        let again = matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
        if matches!(after_read(error), AfterRead::NewsOfLoss) {
            assert_eq!(mode, Mode::UntilLoss);
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            assert!(world.lost.is_some(), "there is no news");
            self.marks.reached("news");
            return;
        }
        let verdict = Verdict::of(error);
        if self.blocking() && again {
            assert!(call.input_vain + call.output_vain > 0, "nobody has looked");
            // Want of room is all there is to say if the last look was no vain one.
            let looked = matches!(call.last_look, Some(Look::Nothing | Look::PutOff));
            let times_out = looked && self.script.times_out;
            assert_eq!(error.kind() == ErrorKind::TimedOut, times_out);
            if world.loss_counts() {
                assert_eq!(mode, Mode::PastLoss, "it is to end with the loss");
            }
            if call.suspended {
                self.marks.reached("read without room");
            }
            return;
        }
        if let Verdict::Own(own) = &verdict {
            assert_eq!(own, &Error::Truncated, "only this stream found that");
            assert_eq!(world.told, Some(Told::Over), "it is not over");
            assert!(!world.loss_counts(), "the loss came first");
            self.input = Some(verdict.clone());
            self.output.get_or_insert(verdict);
            self.marks.reached("truncated");
            return;
        }
        // The loss comes before what the transport then says of its input.
        if world.loss_counts()
            && let Some(kind) = world.lost
        {
            assert_eq!(verdict, Verdict::below(kind));
            if self.blocking() && mode == Mode::Plain {
                assert_eq!(call.last_look.filter(|look| *look != Look::Something), None);
                self.marks.reached("lost");
                return;
            }
            if world.told.is_none() {
                assert!(matches!(mode, Mode::Plain | Mode::PastOutput), "it gave up");
                if !self.blocking() {
                    let [nothing, put_off] = world.search;
                    assert!(nothing == 2 || put_off == SHARE + 1, "too short a search");
                    self.marks.reached("searched");
                }
            }
            self.input = Some(verdict);
            self.marks.reached("lost");
            return;
        }
        let failed = match world.told {
            Some(Told::Failed(kind)) => Some(Verdict::below(kind)),
            _ => None,
        };
        let unsure = world.loss == Some(Loss::Unsure);
        let lost = world.lost.filter(|_| unsure).map(Verdict::below);
        let said = Some(&verdict);
        assert!(
            said == failed.as_ref() || said == lost.as_ref(),
            "nobody said {verdict:?}"
        );
        if self.blocking() && mode == Mode::Plain && call.last_look != Some(Look::Over) {
            // The goodbye was not reached, so this is told without a look.
            return;
        }
        self.input = Some(verdict);
        self.marks.reached("read failed");
    }

    /// A call that sends was put off or failed for a reason.
    fn output_came<T>(&mut self, before: &Before, came: &Came<T>) {
        let world = self.world.borrow();
        match came {
            Came::Ready(_) => {}
            Came::Later => {
                assert_eq!(before.output, None, "it waits after a failure");
                if world.call.output_vain == 0 {
                    assert!(!self.blocking(), "a blocking write had room");
                    assert_eq!(world.call.writes, SHARE, "writer yielded before its share");
                }
            }
            Came::Failed(error) => {
                if let Some(over) = &before.output {
                    Self::same(over, error);
                    assert_eq!(world.call.output_calls, 0);
                } else if before.refuses {
                    assert_eq!(Verdict::of(error), Verdict::Other(ErrorKind::BrokenPipe));
                    assert_eq!(world.call.output_calls, 0);
                } else {
                    Self::same(self.output.as_ref().expect("nothing has failed"), error);
                }
            }
        }
    }

    fn before(&self, op: Op, owed: bool) -> Before {
        Before {
            output: self.output.clone(),
            refuses: matches!(op, Op::Write(_) | Op::Update) && !self.may_write(),
            owed,
            accepted: self.accepted,
        }
    }

    /// Something new was accepted, for which all from before had to be out.
    fn accepts(&self, before: &Before) {
        assert!(before.output.is_none() && !before.refuses, "it was over");
        if before.owed {
            let world = self.world.borrow();
            assert!(!world.call.stuck_first, "output is in the way");
            let heard = world.call.heard_then.expect("nothing was flushed");
            assert!(heard <= before.accepted, "it went out with what is new");
        }
    }

    fn wrote(&mut self, before: &Before, len: usize, came: &Came<usize>) {
        if let Came::Ready(n) = came {
            assert_eq!(*n, len.min(RECORD));
            self.accepts(before);
            self.accepted += n;
            if *n > 0 {
                self.marks.reached("wrote");
            }
            if before.owed && *n > 0 {
                self.marks.reached("wrote behind the rest");
            }
        }
        self.output_came(before, came);
    }

    /// `flushes` is what the transport had flushed as the operation began.
    fn flushed(&mut self, before: &Before, came: &Came<()>, flushes: usize) {
        if let Came::Ready(()) = came {
            assert!(before.output.is_none());
            let world = self.world.borrow();
            assert!(world.flushes > flushes, "the transport was not flushed");
            if world.alive {
                assert_eq!(world.heard, self.accepted, "not all of it arrived");
            }
        }
        self.output_came(before, came);
    }

    fn ended(&mut self, before: &Before, came: &Came<()>) {
        if let Came::Ready(()) = came {
            assert!(before.output.is_none());
            let world = self.world.borrow();
            if world.alive {
                assert_eq!(world.heard, self.accepted, "not all of it arrived");
                assert!(world.peer.received_close_notify(), "no goodbye");
            }
            if !self.blocking() {
                assert_eq!(world.closed, Some(true), "the transport is not closed");
                if world.gone {
                    self.marks.reached("confirmed");
                }
            }
            drop(world);
            self.marks.reached("closed");
        }
        self.output_came(before, came);
    }

    /// The input that ends TLS separates ordinary writes from the one
    /// final attempt. Neither can borrow unused writes from the other.
    fn poll_limits(&self, handshake: bool, failed: bool) {
        let world = self.world.borrow();
        let call = &world.call;
        let steps = if handshake { SHARE } else { 1 };
        let last = if failed { call.reply.writes } else { 0 };
        let ordinary = call.writes - last;
        assert!(ordinary <= SHARE, "{ordinary} ordinary writes");
        assert!(last <= SHARE, "{last} final writes");
        assert!(call.reads <= SHARE, "{} reads", call.reads);
        assert!(
            call.input_vain <= steps * (SHARE + 1),
            "{}",
            call.input_vain
        );
        let most = (steps + 1) * (2 * SHARE + 4);
        assert!(call.output_vain <= most, "{}", call.output_vain);
    }

    /// A handshake that did not come about has a reason.
    fn not_opened(&mut self, error: &io::Error) {
        let mut world = self.world.borrow_mut();
        let verdict = Verdict::of(error);
        let kind = error.kind();
        // Only what it was given can be wrong with it. That can also be behind the last flight, in
        // the same read. The data between the two is lost then, since there is no stream.
        self.witness.hear(&std::mem::take(&mut world.fresh));
        if let Some(found) = &self.witness.error {
            assert!(verdict == Verdict::Own(found.clone()) || world.lost == Some(kind));
            if let Said::Alert(alert) = world.truth(world.given).1 {
                assert_eq!(found.peer_alert(), Some(alert));
            } else {
                assert!(!world.untouched(), "nobody did anything wrong");
                self.marks.reached("handshake refused");
            }
            return;
        }
        let failed = match world.told {
            Some(Told::Over) => verdict == Verdict::Own(Error::Truncated),
            Some(Told::Failed(said)) => kind == said,
            None => false,
        };
        let waited = world
            .blocking
            .as_ref()
            .is_some_and(|blocking| match world.call.refused {
                Some(Side::Input) => kind == blocking.silence,
                Some(Side::Output) => kind == ErrorKind::WouldBlock,
                None => false,
            });
        assert!(
            failed || waited || world.lost == Some(kind),
            "a handshake failed for nothing: {error}"
        );
        self.marks.reached("handshake cut off");
    }

    fn opened(&mut self, stream: &Stream) {
        let conn = stream.connection();
        {
            let mut world = self.world.borrow_mut();
            world.shaking = false;
            assert!(conn.is_handshake_complete());
            assert_eq!(conn.negotiated_version(), Some(self.script.version));
            assert_eq!(stream.protocol(), Some(&b"one"[..]));
            // Nobody had to look at that byte.
            world.scratched = false;
            let begun = world.opened.unwrap_or(world.sent);
            assert!(
                world.interfered.is_none_or(|at| at >= begun),
                "a handshake was changed on the way"
            );
            for side in [Side::Input, Side::Output] {
                let cues = self.script.cues[side as usize][1].iter().copied();
                world.wire.script(side, cues);
            }
        }
        self.settle();
        let world = self.world.borrow();
        let secret = |conn: &Connection| {
            let mut secret = [0; 32];
            conn.tls_exporter(b"EXPORTER-fuzz", None, &mut secret)
                .map(|()| secret)
        };
        let own = secret(conn).expect("a new session exports");
        if self.witness.error.is_none() {
            assert_eq!(secret(self.witness.conn()), Ok(own));
        }
        if world.alive && world.peer.is_handshake_complete() {
            assert_eq!(secret(&world.peer), Ok(own), "another session");
        }
        self.marks.reached("opened");
    }

    /// The stream is read to its end, and nothing is left to happen.
    fn finish(&mut self, stream: &Stream) {
        let over = self.input.is_some();
        if over && self.output.as_ref().is_some_and(|end| *end != Verdict::End) {
            let exported = stream
                .connection()
                .tls_exporter(b"EXPORTER-fuzz", None, &mut [0; 32]);
            assert_eq!(
                exported,
                Err(Error::Exporter(straumr_tls::tls::ExporterFault::Ended)),
                "secrets are left"
            );
        }
        let world = self.world.borrow();
        let spoiled = world.lost.is_some() || world.panicked || world.wire.cut_off();
        if !world.untouched() {
            let error = self.witness.error.as_ref();
            if error.is_some_and(|error| error.peer_alert().is_none()) {
                self.marks.reached("interference");
            }
            return;
        }
        if spoiled {
            return;
        }
        assert!(world.plot.is_empty(), "the peer has more to say");
        assert_eq!(self.delivered, world.said, "not all was read");
        let expected = match world.truth(world.sent).1 {
            Said::Closed => Some(Verdict::End),
            Said::Alert(_) => self.witness.error.clone().map(Verdict::Own),
            Said::Open => match self.script.finale {
                Finale::Over => Some(Verdict::Own(Error::Truncated)),
                Finale::Fails => Some(Verdict::Other(ErrorKind::ConnectionReset)),
                Finale::Silence => None,
            },
        };
        assert_eq!(self.input, expected);
        if world.alive && self.delivered > 0 && self.accepted > 0 {
            assert_eq!(world.heard, self.accepted);
            self.marks.reached("whole");
        }
    }
}

/// What was so before a call that sends.
struct Before {
    output: Option<Verdict>,
    /// It is to say that there is no more to write.
    refuses: bool,
    owed: bool,
    accepted: usize,
}

/// Whether the output was last called behind the last input of a call.
fn after_input(world: &World) -> bool {
    world.lost.is_some() && world.call.reads > 0 && !world.call.read_after_loss
}

fn run(data: &[u8], marks: &mut Marks) {
    let Some(script) = Script::read(data) else {
        return;
    };
    let peers = if script.version == ProtocolVersion::TLSv1_3 {
        &*TLS13
    } else {
        &*TLS12
    };
    let client = || Connection::client(&peers.client).unwrap();
    let server = || Connection::server(&peers.server);
    let own = || {
        if script.endpoint == crate::tls_peers::Endpoint::Server {
            server()
        } else {
            client()
        }
    };
    let peer = if script.endpoint == crate::tls_peers::Endpoint::Server {
        client()
    } else {
        server()
    };

    let blocking = (script.driver == Driver::Blocking).then(|| Blocking {
        silence: if script.times_out {
            ErrorKind::TimedOut
        } else {
            ErrorKind::WouldBlock
        },
        waits: script.waits.then(TransportWaits::default),
        strict: script.strict,
    });
    let mut wire = Wire::new(&[]);
    for side in [Side::Input, Side::Output] {
        wire.script(side, script.cues[side as usize][0].iter().copied());
    }
    let mut world = World::new(wire, peer, script.version, blocking);
    world.plot.clone_from(&script.deeds);
    world.bend = script.bend;
    world.gone = script.gone;
    world.go_on();
    let world = Rc::new(RefCell::new(world));
    let run = Run {
        script: &script,
        world: Rc::clone(&world),
        witness: Witness::new(own()),
        marks,
        delivered: 0,
        accepted: 0,
        input: None,
        output: None,
        leaving: false,
        updates: 0,
    };
    match script.driver {
        Driver::Blocking => blocking::run(run, own()),
        Driver::Tokio | Driver::Futures => asynchronous::run(run, own()),
    }
}
