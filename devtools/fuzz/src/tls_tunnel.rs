//! One [`TlsStream`] over another, as to an origin through an `https` proxy. The transport below
//! both cuts, holds off and interrupts as the input says, and at its other end are two sessions of
//! ours, one within the other.
//!
//! What a single stream does in each call is for [`tls_stream`](crate::tls_stream). Here it is what
//! the two make of each other: that a call which one of them could not finish goes on in the other,
//! that whoever waits is woken through both, that all data arrive in order and whole both ways, and
//! that only the goodbye of the inner session is an end of its data. A goodbye of the outer one, or
//! the end of the transport, cuts them off.
//!
//! Failures of the transport and changed records are not here.

use crate::tls_peers::Endpoint;
use straumr_tls::tls::ProtocolVersion;

use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, ErrorKind, Read, Write},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use straumr_fuzz_engine::{
    Marks, Seed, Target,
    wire::{Answer, End, Wire},
};
use straumr_tls::{
    TlsStream,
    tls::{Connection, Error},
    transport_error,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tls_peers::{Peers, TLS12, TLS13};

pub const TARGETS: &[Target] = &[Target {
    name: "tls_tunnel",
    run,
    words: &[],
    seeds,
    mutate: None,
}];

const NOW: Duration = Duration::ZERO;
/// All that one input can have sent each way.
const BUDGET: usize = 64 * 1024;
/// Far below the limit of a session on those in a row.
const UPDATES: usize = 40;

/// What each direction carries. No two places near each other look the same.
fn pattern(input: bool, from: usize, len: usize) -> Vec<u8> {
    let salt = if input { 0x5a } else { 0xc3 };
    let byte = |at: usize| {
        let [a, b, c, ..] = at.to_le_bytes();
        a.wrapping_mul(167) ^ b.wrapping_mul(59) ^ c ^ salt
    };
    (from..from + len).map(byte).collect()
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Write(usize),
    Read(usize),
    Flush,
}

/// What the other end does once both handshakes are done.
#[derive(Clone, Copy, Debug)]
enum Deed {
    Say(usize),
    Update {
        inner: bool,
    },
    /// It goes on once it has so much of our data.
    Gate(usize),
}

/// How the other end leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finale {
    /// With a goodbye in both sessions.
    Both,
    Inner,
    Outer,
    /// Without any.
    Cut,
}

/// Both sessions of the other end.
struct Far {
    outer: Connection,
    inner: Connection,
    deeds: VecDeque<Deed>,
    gate: Option<usize>,
    said: usize,
    heard: usize,
}

impl Far {
    fn take(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.outer.feed(bytes).expect("the outer session is sound");
        let within = self.outer.recv();
        if !within.is_empty() {
            self.inner
                .feed(&within)
                .expect("the inner session is sound");
        }
        let data = self.inner.recv();
        assert!(
            data == pattern(false, self.heard, data.len()),
            "other data than was written"
        );
        self.heard += data.len();
    }

    /// All that it has to say by now, on its way.
    fn say(&mut self) -> Vec<u8> {
        loop {
            straumr_fuzz_engine::turn();
            self.pass();
            if !self.inner.is_handshake_complete()
                || self.gate.is_some_and(|need| self.heard < need)
            {
                break;
            }
            self.gate = None;
            match self.deeds.pop_front() {
                None => break,
                Some(Deed::Say(len)) => {
                    self.inner.send(&pattern(true, self.said, len)).unwrap();
                    self.said += len;
                }
                Some(Deed::Update { inner: true }) => self.inner.request_key_update().unwrap(),
                Some(Deed::Update { inner: false }) => self.outer.request_key_update().unwrap(),
                Some(Deed::Gate(need)) => self.gate = Some(need),
            }
        }
        self.outer.pop()
    }

    /// What the inner session has to say is data of the outer one.
    fn pass(&mut self) {
        if self.outer.is_handshake_complete() {
            let within = self.inner.pop();
            if !within.is_empty() {
                self.outer.send(&within).unwrap();
            }
        }
    }
}

struct World {
    wire: Wire,
    far: Far,
    /// A blocking handshake cannot be made again, so the transport waits in it.
    shaking: bool,
    /// The last call of a blocking stream was ended by the want of input. One that was only put
    /// off is made again: the outer session can hold more by then than the inner one has asked for.
    starved: bool,
    /// Of whoever waits for input.
    reader: straumr_fuzz_engine::wire::ReplyWaiter,
    /// Of the call that was last given up for want of input. Its wake is still owed.
    sleeper: Option<Arc<Flag>>,
}

impl World {
    fn go_on(&mut self) {
        let said = self.far.say();
        self.wire.push(NOW, &said);
    }

    fn waiting(&self) -> bool {
        self.wire.waiting(NOW)
    }

    fn flush(&mut self) -> Answer<()> {
        let answer = self.wire.flush(NOW);
        if matches!(answer, Answer::Ready(())) {
            let flushed = self.wire.take_flushed().to_vec();
            self.far.take(&flushed);
            self.go_on();
        }
        answer
    }

    /// Nothing else happens. Whether something does now.
    fn rest(&mut self) -> bool {
        let gated = self.far.gate.take().is_some();
        if gated {
            self.go_on();
            self.arrived();
        }
        gated
    }

    fn leave(&mut self, finale: Finale) {
        if matches!(finale, Finale::Both | Finale::Inner) {
            self.far.inner.close().unwrap();
            self.far.pass();
        }
        if matches!(finale, Finale::Both | Finale::Outer) {
            self.far.outer.close().unwrap();
        }
        let last = self.far.outer.pop();
        self.wire.push(NOW, &last);
        self.wire.end(NOW, End::Eof);
        self.arrived();
    }

    /// There is input again, or an end. Whoever has waited for it hears of that through both
    /// streams.
    fn arrived(&mut self) {
        if !self.waiting() {
            return;
        }
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        if let Some(sleeper) = self.sleeper.take() {
            assert!(sleeper.is_set(), "the reader sleeps on");
        }
    }
}

/// The transport as the outer stream has it.
#[derive(Clone)]
struct Lent(Rc<RefCell<World>>);

impl Lent {
    fn blocks<T>(&self, mut call: impl FnMut(&mut World) -> Answer<T>) -> io::Result<T> {
        let mut world = self.0.borrow_mut();
        loop {
            straumr_fuzz_engine::turn();
            match call(&mut world) {
                Answer::Nothing if world.shaking => panic!("both ends wait for each other"),
                Answer::PutOff | Answer::Yielded if world.shaking => {}
                answer => {
                    world.starved = matches!(answer, Answer::Nothing);
                    return answer.blocking();
                }
            }
        }
    }

    fn polled<T>(
        &self,
        cx: &Context<'_>,
        call: impl FnOnce(&mut World) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        let mut world = self.0.borrow_mut();
        let answer = call(&mut world);
        world.reader.observe(cx, &answer);
        answer.poll(cx)
    }
}

impl Read for Lent {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.blocks(|world| world.wire.read(NOW, buf))
    }
}
impl Write for Lent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.blocks(|world| world.wire.write(NOW, bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.blocks(World::flush)
    }
}
impl AsyncRead for Lent {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.polled(cx, |world| world.wire.read(NOW, buf.initialize_unfilled()));
        read.map_ok(|n| buf.advance(n))
    }
}
impl AsyncWrite for Lent {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.polled(cx, |world| world.wire.write(NOW, bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(cx, World::flush)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(cx, |world| world.wire.close(NOW))
    }
}

use crate::wake::Flag;

type Stream = TlsStream<TlsStream<Lent>>;

/// Both streams, with calls that come to nothing if there is nothing to do.
struct Near {
    stream: Stream,
    world: Rc<RefCell<World>>,
    tokio: bool,
}

/// Polls until it is done, or until nothing but input can help and there is none. It is polled
/// only once it was woken.
fn finish<T>(
    world: &RefCell<World>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<T>,
) -> Option<T> {
    loop {
        straumr_fuzz_engine::turn();
        let flag = Arc::<Flag>::default();
        let waker = Waker::from(Arc::clone(&flag));
        if let Poll::Ready(done) = poll(&mut Context::from_waker(&waker)) {
            return Some(done);
        }
        if flag.is_set() {
            continue;
        }
        let mut now = world.borrow_mut();
        if !now.waiting() {
            assert!(now.reader.waiting(), "nobody would wake it");
            now.sleeper = Some(flag);
            return None;
        }
        let reader = now.reader.take();
        drop(now);
        assert!(reader.is_some(), "nobody wakes it");
        reader.into_iter().for_each(Waker::wake);
        assert!(flag.is_set(), "the wake does not get through both streams");
    }
}

impl Near {
    fn call<T>(
        &mut self,
        block: impl FnOnce(&mut Stream) -> io::Result<T>,
        mut poll: impl FnMut(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Option<io::Result<T>> {
        if self.tokio {
            // Whoever had waited does something else now.
            self.world.borrow_mut().sleeper = None;
            let stream = &mut self.stream;
            return finish(&self.world, |cx| poll(Pin::new(stream), cx));
        }
        self.world.borrow_mut().starved = false;
        match block(&mut self.stream) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            result => Some(result),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> Option<io::Result<usize>> {
        self.call(
            |stream| stream.write(bytes),
            |stream, cx| stream.poll_write(cx, bytes),
        )
    }

    fn read(&mut self, len: usize) -> Option<io::Result<Vec<u8>>> {
        let mut buf = vec![0; len];
        let mut other = vec![0; len];
        self.call(
            |stream| stream.read(&mut buf).map(|n| buf[..n].to_vec()),
            |stream, cx| {
                let mut buf = ReadBuf::new(&mut other);
                let read = stream.poll_read(cx, &mut buf);
                read.map_ok(|()| buf.filled().to_vec())
            },
        )
    }

    /// As often as it takes.
    fn until<T>(
        &mut self,
        mut call: impl FnMut(&mut Self) -> Option<io::Result<T>>,
    ) -> io::Result<T> {
        loop {
            straumr_fuzz_engine::turn();
            if let Some(done) = call(self) {
                return done;
            }
        }
    }

    fn flush(&mut self) {
        let flush = |near: &mut Self| near.call(Write::flush, AsyncWrite::poll_flush);
        self.until(flush).expect("the output is sound");
    }

    fn close(&mut self) {
        let close = |near: &mut Self| near.call(Stream::close, AsyncWrite::poll_shutdown);
        self.until(close).expect("the output is sound");
    }
}

struct Script {
    tokio: bool,
    /// Our end is the server, of the outer session and of the inner one.
    roles: [Endpoint; 2],
    versions: [ProtocolVersion; 2],
    finale: Finale,
    closes: bool,
    answers: Vec<u8>,
    ops: Vec<Op>,
    deeds: VecDeque<Deed>,
}

prefix!(Header { flags, end, count });
const TOKIO: u8 = 1;
const OUTER_SERVER: u8 = 2;
const INNER_SERVER: u8 = 4;
const OUTER_13: u8 = 8;
const INNER_13: u8 = 16;
const CLOSES: u8 = 4;
const ANSWERS: u8 = 32;

// The residue chooses an operation, including for noncanonical tags.
const WRITE: u8 = 0;
const READ: u8 = 1;
const FLUSH: u8 = 2;
const SAY: u8 = 3;
const OUTER_UPDATE: u8 = 4;
const INNER_UPDATE: u8 = 5;
const GATE: u8 = 6;
const TAGS: u8 = GATE + 1;

#[test]
fn tunnel_header() {
    assert!(Script::read(&[1, 2]).is_none());
    let h = Header {
        flags: TOKIO | INNER_13,
        end: CLOSES,
        count: 34,
    };
    assert_eq!(h.with(&[8]), [17, 4, 34, 8]);
    let read = Script::read(&[17, 4, 34, 8]).unwrap();
    assert!(read.tokio && !read.closes);
    assert_eq!(read.answers, [8]);
    let alias = Script::read(&[0, 0, 0, 8, 9, 6]).unwrap();
    assert!(matches!(alias.ops.as_slice(), [Op::Read(10)]));
    assert_eq!(Script::read(&[0, 0, 33, 1, 2]).unwrap().answers, [1]);
}

impl Script {
    fn read(data: &[u8]) -> Option<Self> {
        let (Header { flags, end, count }, rest) = Header::read(data)?;
        let bit = |n: u8| flags & n != 0;
        let (answers, pairs) = rest.split_at(usize::from(count % ANSWERS).min(rest.len()));
        let finales = [Finale::Both, Finale::Inner, Finale::Outer, Finale::Cut];
        let mut script = Self {
            tokio: bit(TOKIO),
            roles: [bit(OUTER_SERVER), bit(INNER_SERVER)].map(Endpoint::from_server_bit),
            versions: [bit(OUTER_13), bit(INNER_13)].map(|v| {
                if v {
                    ProtocolVersion::TLSv1_3
                } else {
                    ProtocolVersion::TLSv1_2
                }
            }),
            finale: finales[usize::from(end % 4)],
            // Before TLS 1.3 a goodbye of ours ends the outer session both ways, and nothing of
            // the inner one arrives any more. Only the asynchronous stream says that one too.
            closes: end & CLOSES != 0 && !(bit(TOKIO) && !bit(OUTER_13)),
            answers: answers.to_vec(),
            ops: Vec::new(),
            deeds: VecDeque::new(),
        };
        let (mut said, mut written, mut updates) = (0, 0, 0);
        for &[tag, argument] in pairs.as_chunks::<2>().0 {
            let small = usize::from(argument);
            match tag % TAGS {
                WRITE if written + small * 80 <= BUDGET => {
                    written += small * 80;
                    script.ops.push(Op::Write(small * 80));
                }
                READ => script.ops.push(Op::Read(1 + small)),
                FLUSH => script.ops.push(Op::Flush),
                SAY if said + small * 64 < BUDGET => {
                    said += 1 + small * 64;
                    script.deeds.push_back(Deed::Say(1 + small * 64));
                }
                layer @ (OUTER_UPDATE | INNER_UPDATE)
                    if script.versions[usize::from(layer - OUTER_UPDATE)]
                        == ProtocolVersion::TLSv1_3
                        && updates < UPDATES =>
                {
                    updates += 1;
                    script.deeds.push_back(Deed::Update {
                        inner: layer == INNER_UPDATE,
                    });
                }
                GATE => script.deeds.push_back(Deed::Gate(small * 16)),
                _ => {}
            }
        }
        Some(script)
    }
}

fn peers(version: ProtocolVersion) -> &'static Peers {
    if version == ProtocolVersion::TLSv1_3 {
        &TLS13
    } else {
        &TLS12
    }
}

fn session(version: ProtocolVersion, role: Endpoint) -> Connection {
    let peers = peers(version);
    if role == Endpoint::Server {
        Connection::server(&peers.server)
    } else {
        Connection::client(&peers.client).unwrap()
    }
}

fn open(script: &Script, world: &Rc<RefCell<World>>) -> Stream {
    let lent = Lent(Rc::clone(world));
    let [outer, inner] = [0, 1].map(|at| session(script.versions[at], script.roles[at]));
    if !script.tokio {
        let below = TlsStream::new(lent, outer).expect("the outer handshake");
        return TlsStream::new(below, inner).expect("the inner handshake");
    }
    let mut opening = Box::pin(async {
        let below = TlsStream::new_async(lent, outer).await?;
        TlsStream::new_async(below, inner).await
    });
    let opened = finish(world, |cx| opening.as_mut().poll(cx));
    opened
        .expect("both ends wait for each other")
        .expect("both handshakes")
}

fn secret(conn: &Connection) -> [u8; 32] {
    let mut secret = [0; 32];
    conn.tls_exporter(b"EXPORTER-fuzz", None, &mut secret)
        .expect("an open session exports");
    secret
}

fn run(data: &[u8], marks: &mut Marks) {
    let Some(script) = Script::read(data) else {
        return;
    };
    let [outer, inner] = [0, 1].map(|at| session(script.versions[at], script.roles[at].peer()));
    let world = Rc::new(RefCell::new(World {
        wire: Wire::new(&script.answers),
        far: Far {
            outer,
            inner,
            deeds: script.deeds.clone(),
            gate: None,
            said: 0,
            heard: 0,
        },
        shaking: !script.tokio,
        starved: false,
        reader: Default::default(),
        sleeper: None,
    }));
    world.borrow_mut().go_on();
    let stream = open(&script, &world);
    world.borrow_mut().shaking = false;
    {
        let far = &world.borrow().far;
        assert_eq!(secret(stream.connection()), secret(&far.inner));
        assert_eq!(secret(stream.get_ref().connection()), secret(&far.outer));
    }
    marks.reached("opened");
    let mut near = Near {
        stream,
        world: Rc::clone(&world),
        tokio: script.tokio,
    };

    let (mut accepted, mut delivered) = (0, 0);
    // What a read gives while the peer is there.
    let check = |delivered: usize, data: &[u8]| {
        assert!(!data.is_empty(), "an end that nobody said");
        assert!(
            data == pattern(true, delivered, data.len()),
            "other data than was sent"
        );
        data.len()
    };
    for op in script.ops {
        match op {
            Op::Write(len) => {
                let wrote = near.write(&pattern(false, accepted, len));
                accepted += wrote.transpose().expect("the output is sound").unwrap_or(0);
            }
            Op::Read(len) => {
                if let Some(read) = near.read(len) {
                    delivered += check(delivered, &read.expect("the input is sound"));
                }
            }
            Op::Flush => near.flush(),
        }
    }
    near.flush();
    assert_eq!(world.borrow().far.heard, accepted, "not all of it arrived");

    loop {
        straumr_fuzz_engine::turn();
        if let Some(read) = near.read(5000) {
            delivered += check(delivered, &read.expect("the input is sound"));
            continue;
        }
        let mut now = world.borrow_mut();
        let over = (near.tokio || now.starved) && !now.waiting();
        if over && !now.rest() {
            break;
        }
    }
    {
        let far = &world.borrow().far;
        assert!(far.deeds.is_empty(), "the peer has more to say");
        assert_eq!(delivered, far.said, "not all was read");
        if delivered > 0 && accepted > 0 {
            marks.reached("whole");
        }
        if near.stream.connection().peer_key_updates() > 0
            && near.stream.get_ref().connection().peer_key_updates() > 0
        {
            marks.reached("new keys");
        }
    }

    if script.closes {
        near.close();
        let refused = near.write(b"x").expect("it does not wait");
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::BrokenPipe);
        let far = &world.borrow().far;
        assert!(far.inner.received_close_notify(), "no goodbye");
        // A blocking stream leaves the one below it to its owner.
        assert_eq!(far.outer.received_close_notify(), script.tokio);
        marks.reached("closed");
    }
    world.borrow_mut().leave(script.finale);
    let ended = matches!(script.finale, Finale::Both | Finale::Inner);
    for _ in 0..2 {
        match near.until(|near| near.read(9)) {
            Ok(data) => assert!(data.is_empty() && ended, "an end that nobody said"),
            Err(error) => {
                // The outer session has ended well, or was cut off itself and says so.
                let own = match script.finale {
                    Finale::Outer => Error::of(&error),
                    Finale::Cut => transport_error(&error).and_then(Error::of),
                    _ => None,
                };
                assert_eq!(own, Some(&Error::Truncated), "{error:?}");
            }
        }
    }
    marks.reached(if ended { "end" } else { "cut off" });
}

fn seeds() -> Vec<Seed> {
    const SERVES: u8 = OUTER_SERVER | INNER_SERVER;
    const TLS13: u8 = OUTER_13 | INNER_13;
    // Short, put off, interrupted and yielded.
    use straumr_fuzz_engine::wire::{Cue, code};
    const HOLDS: &[u8] = &[
        code(70, Cue::Take(7)),
        code(25, Cue::PutOff),
        code(45, Cue::Interrupted),
        code(100, Cue::Take(5)),
        code(5, Cue::Yielded),
        code(200, Cue::Take(usize::MAX)),
        code(150, Cue::Take(7)),
    ];
    let talk = [
        [WRITE, 200],
        [SAY, 90],
        [READ, 40],
        [OUTER_UPDATE, 0],
        [INNER_UPDATE, 0],
        [GATE, 9],
        [SAY, 255],
        [FLUSH, 0],
        [WRITE, 3],
        [READ, 255],
        [SAY, 0],
    ];
    let seed = |flags: u8, end: u8, answers: &[u8]| {
        let count = u8::try_from(answers.len()).unwrap();
        assert!(count < ANSWERS);
        Header { flags, end, count }.with(&[answers, talk.as_flattened()].concat())
    };
    let old = &["opened", "whole", "end"][..];
    vec![
        Seed::new("blocking", seed(0, 0, &[]), old),
        Seed::new("blocking, held off", seed(SERVES, 1, HOLDS), old),
        Seed::new(
            "blocking, closed",
            seed(TLS13, CLOSES, HOLDS),
            &["opened", "whole", "new keys", "closed", "end"],
        ),
        Seed::new("tokio", seed(TOKIO, 0, &[]), old),
        Seed::new(
            "tokio, held off",
            seed(TOKIO | TLS13 | SERVES, 1, HOLDS),
            &["opened", "whole", "new keys", "end"],
        ),
        Seed::new(
            "tokio, closed",
            seed(TOKIO | TLS13, CLOSES, HOLDS),
            &["opened", "whole", "new keys", "closed", "end"],
        ),
        // The server of the outer session is the client of the inner one, of another version.
        Seed::new(
            "mixed",
            seed(TOKIO | OUTER_SERVER | OUTER_13, 1, HOLDS),
            old,
        ),
        Seed::new(
            "only the outer goodbye",
            seed(0, 2, HOLDS),
            &["opened", "whole", "cut off"],
        ),
        Seed::new(
            "only the outer goodbye, tokio",
            seed(TOKIO, 2, HOLDS),
            &["opened", "whole", "cut off"],
        ),
        Seed::new(
            "no goodbye",
            seed(TOKIO | TLS13, 3, HOLDS),
            &["opened", "whole", "new keys", "cut off"],
        ),
    ]
}
