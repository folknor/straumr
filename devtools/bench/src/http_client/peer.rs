//! `http-client-peer`: the origin the workloads of this family talk to, in a
//! process of its own.
//!
//! It is written out here, and is neither `straumr_server` nor the core's
//! `ServerConn`: those share their flow control, HPACK and budgets with the
//! client, so a change in the core would move both ends at once and nothing
//! could be told from the counts. It has to misbehave on demand too. Only its
//! TLS is that of the revision under test.
//!
//! What it does is settled by its command line ([`Script`]): every request
//! gets the same answer, so nothing in it decodes HPACK. Two kinds of request
//! are told apart where a script wants one kind ended early: `GET` is ended as
//! [`Ends`] says, and `POST` without content always gets the whole answer. In
//! HTTP/2 that is the first byte of the field block, the index of `:method`.
//!
//! It prints `port N heads DIGEST`, and then answers each line `snapshot R` on stdin with
//! one line of counters, once it has read `R` streams' resets altogether and
//! has fenced every HTTP/2 connection twice with a `PING`. The client's pump
//! ends what callers gave up and returns the credit of what they read before it
//! reads the socket. The first answer ends the turn that may have been past
//! that point already, and the second comes after a whole one. So everything
//! that the finished exchanges cause is counted. It ends with its stdin.

use super::content::{Content, PIECE};
use super::heads::{Fields, Heads};
use super::peer_h1::H1;
use super::peer_h2::H2;
use super::{identity, stats::Counts};
use crate::common::{Args, Failure, Outcome};
use std::collections::BTreeMap;
use std::io::{BufRead as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use straumr_bench::procfs::cpu_ticks;
use straumr_tls::tls::{Connection, ServerConfig, ServerPolicy};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// How long the peer waits for requests to gather, resets to come or fences to
/// be answered. Past it the run has failed.
fn peer_limit() -> Duration {
    straumr_test_support::patience() * 3
}

/// Bytes of output it makes before it writes them.
const OUTPUT: usize = 256 * 1024;

/// Turns of reading and writing in one poll of a connection.
const TURNS: usize = 32;

/// How the answer to a `GET` ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ends {
    /// Properly.
    Whole,
    /// It does not: the body stops and the exchange stays open.
    Open,
    /// `RST_STREAM` behind the body.
    Reset,
    /// One byte more than its content-length.
    Fault,
    /// There is no answer at all.
    Never,
}

impl Ends {
    fn parse(name: &str) -> Result<Self, Failure> {
        Ok(match name {
            "whole" => Self::Whole,
            "open" => Self::Open,
            "reset" => Self::Reset,
            "fault" => Self::Fault,
            "never" => Self::Never,
            _ => return Err(format!("--ends {name:?}")),
        })
    }
}

/// When a connection is closed on the client without a word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Closes {
    Never,
    /// Right behind this many answers.
    Behind(u64),
    /// As soon as a request comes in after this many answers.
    Unanswered(u64),
}

/// What the peer does.
pub struct Script {
    pub h2: bool,
    /// The body of an answer.
    pub content: Content,
    /// The body of a request that has one.
    pub upload: Content,
    /// The coding that `content` is in.
    pub coding: Option<String>,
    /// Without a content-length: chunked in HTTP/1.1.
    pub unsized_body: bool,
    pub ends: Ends,
    /// The window of a stream for uploads.
    pub window: u32,
    /// The size of the application's reads, for the count of updates that are
    /// no larger.
    pub unit: u32,
    /// `DATA` frames sent on a stream once the client has reset it.
    pub late: u32,
    /// How many more resets have to come before that.
    pub lag: u64,
    pub closes: Closes,
    pub fields: Option<Fields>,
    /// Requests are answered once this many are open.
    pub gather: u64,
    /// How often that happens. After that each is answered at once.
    pub rounds: u64,
}

impl Script {
    fn from_args(args: &mut Args) -> Result<Self, Failure> {
        let number = |args: &mut Args, name: &str, default: u64| {
            args.optional_u64(name)
                .map(|value| value.unwrap_or(default))
        };
        let h2 = args.choice("protocol", &["h1", "h2"])? == "h2";
        let content = match args.raw("file") {
            Some(path) => Content::file(&PathBuf::from(path))?,
            None => Content::pattern(number(args, "body", 2)?),
        };
        let small = |args: &mut Args, name: &str, default: u64| {
            u32::try_from(number(args, name, default)?)
                .map_err(|e| args.reject(format!("--{name}: {e}")))
        };
        let window = small(args, "window", 1 << 20)?;
        if window == 0 {
            return Err(args.reject("--window 0 never lets an upload begin"));
        }
        let fields = match args.optional("fields")? {
            None => None,
            Some(count) => Some(Fields {
                count: count
                    .parse()
                    .map_err(|e| args.reject(format!("--fields: {e}")))?,
                value: usize::try_from(number(args, "value", 32)?).map_err(|e| e.to_string())?,
                huffman: args.choice("huffman", &["yes", "no"])? == "yes",
                index: args.choice("index", &["yes", "no"])? == "yes",
            }),
        };
        let closes = match args.optional("close")?.as_deref() {
            None => Closes::Never,
            Some("behind") => Closes::Behind(number(args, "after", 1)?),
            Some(_) => Closes::Unanswered(number(args, "after", 1)?),
        };
        Ok(Self {
            h2,
            content,
            upload: Content::pattern(number(args, "upload", 0)?),
            coding: args.optional("coding")?,
            unsized_body: args.optional("unsized")?.is_some(),
            ends: Ends::parse(&args.optional("ends")?.unwrap_or_else(|| "whole".to_owned()))
                .map_err(|e| args.reject(e))?,
            window,
            unit: small(args, "unit", 0)?,
            late: small(args, "late", 0)?,
            lag: number(args, "lag", 0)?,
            closes,
            fields,
            gather: number(args, "gather", 0)?,
            rounds: number(args, "rounds", 0)?,
        })
    }
}

/// One protocol's side of a connection, without I/O.
pub trait Machine: Send {
    /// Takes what the client sent.
    fn feed(&mut self, bytes: &[u8], shared: &Shared, counts: &mut Counts) -> Outcome;
    /// Adds what can be sent to `out`, up to about `room` bytes.
    fn fill(&mut self, out: &mut Vec<u8>, room: usize, shared: &Shared, counts: &mut Counts);
    /// The connection ends once `out` is written.
    fn over(&self) -> bool;
    /// Queues a `PING` as the fence `n`, or says that this protocol has none.
    fn fence(&mut self, n: u64) -> bool;
    /// The last fence that was acknowledged.
    fn fenced(&self) -> u64;
}

/// What a connection shows to the rest of the process.
#[derive(Default)]
struct Slot {
    counts: Mutex<Counts>,
    waker: Mutex<Option<Waker>>,
    fence: AtomicU64,
    fenced: AtomicU64,
    closed: AtomicBool,
}

impl Slot {
    fn wake(&self) {
        let pending = lock(&self.waker).take();
        if let Some(waker) = pending {
            waker.wake();
        }
    }
}

#[derive(Default)]
struct Connections {
    last: u64,
    live: BTreeMap<u64, Arc<Slot>>,
    /// The counts of those that are over.
    ended: Counts,
}

#[derive(Default)]
struct Gathering {
    open: u64,
    since: Option<Instant>,
}

/// What the connections share. Lock order is connections, slot counts, gathering.
/// Release all three before output or invoking a waker.
pub struct Shared {
    pub script: Script,
    pub heads: Heads,
    connections: Mutex<Connections>,
    gathering: Mutex<Gathering>,
    round: AtomicU64,
    gathered: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// How many gatherings are complete.
    pub fn round(&self) -> u64 {
        self.round.load(SeqCst)
    }

    /// A request is complete. Returns the round it is answered in, and 0 for at
    /// once.
    pub fn arrived(&self) -> u64 {
        if self.script.gather == 0 {
            return 0;
        }
        let mut gathering = lock(&self.gathering);
        let round = self.round.load(SeqCst);
        if round >= self.script.rounds {
            return 0;
        }
        gathering.open += 1;
        gathering.since.get_or_insert_with(Instant::now);
        if gathering.open == self.script.gather {
            *gathering = Gathering::default();
            self.round.store(round + 1, SeqCst);
            drop(gathering);
            self.gathered.store(true, SeqCst);
        }
        round + 1
    }

    /// Wakes every connection if a gathering has become complete. Apart from
    /// [`Self::arrived`], whose caller holds the lock on its own counters.
    fn announce(&self) {
        if self.gathered.swap(false, SeqCst) {
            // The receiver watches the latest completed round. Serialize notices
            // independently so concurrent publishers cannot move it backwards.
            if self.script.ends == Ends::Never {
                static OUTPUT_ORDER: Mutex<()> = Mutex::new(());
                let _order = lock(&OUTPUT_ORDER);
                say(&format!("gathered {}", self.round()));
            }
            let live: Vec<_> = lock(&self.connections).live.values().cloned().collect();
            for slot in live {
                slot.wake();
            }
        }
    }

    fn overdue(&self) -> bool {
        let since = lock(&self.gathering).since;
        since.is_some_and(|since| since.elapsed() > peer_limit())
    }

    fn open(&self) -> (u64, Arc<Slot>) {
        let mut connections = lock(&self.connections);
        connections.last += 1;
        let id = connections.last;
        let slot = Arc::new(Slot {
            counts: Mutex::new(Counts {
                accepted: 1,
                ..Counts::default()
            }),
            waker: Mutex::default(),
            fence: AtomicU64::new(0),
            fenced: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        });
        connections.live.insert(id, Arc::clone(&slot));
        (id, slot)
    }

    fn close(&self, id: u64) {
        let mut connections = lock(&self.connections);
        if let Some(slot) = connections.live.remove(&id) {
            let mut counts = std::mem::take(&mut *lock(&slot.counts));
            counts.closed = 1;
            counts.late_lost = std::mem::take(&mut counts.late_pending);
            connections.ended.add(&counts);
            slot.closed.store(true, SeqCst);
        }
    }

    fn resets(&self) -> u64 {
        let connections = lock(&self.connections);
        let live = connections.live.values().map(|s| lock(&s.counts).resets);
        connections.ended.resets + live.sum::<u64>()
    }

    /// Every counter, summed over all connections there were.
    fn totals(&self) -> Counts {
        let mut connections = lock(&self.connections);
        let mut totals = connections.ended.clone();
        connections.ended.restart();
        for slot in connections.live.values() {
            let mut counts = lock(&slot.counts);
            totals.add(&counts);
            counts.restart();
        }
        totals
    }

    fn fence(&self, n: u64) -> Outcome {
        let live: Vec<Arc<Slot>> = lock(&self.connections).live.values().cloned().collect();
        for slot in &live {
            slot.fence.store(n, SeqCst);
            slot.wake();
        }
        let passed = |slot: &Arc<Slot>| slot.closed.load(SeqCst) || slot.fenced.load(SeqCst) >= n;
        wait_for("the client to acknowledge a PING", || {
            live.iter().all(passed)
        })
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) -> Outcome {
    let begun = Instant::now();
    while !done() {
        if begun.elapsed() > peer_limit() {
            return Err(format!("the peer waited too long for {what}"));
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    Ok(())
}

/// One whole line on stdout, whichever thread says it.
fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        // The instrument is gone, and with it the reason to go on.
        std::process::exit(1);
    }
}

pub(super) fn give_up(why: &str) -> ! {
    eprintln!("error: {why}");
    std::process::exit(1);
}

/// Serves until stdin closes.
pub fn run(args: &mut Args) -> Outcome {
    let tls = match args.raw("root") {
        Some(root) => {
            let (own, _) = identity(
                &PathBuf::from(root),
                &args.path("leaf")?,
                &args.path("key")?,
            )?;
            Some(own)
        }
        None => None,
    };
    let script = Script::from_args(args)?;
    args.finish()?;
    let tls = tls
        .map(|own| {
            let alpn: &[u8] = if script.h2 {
                straumr_tls::ALPN_H2
            } else {
                straumr_tls::ALPN_HTTP_11
            };
            ServerConfig::builder(ServerPolicy::public(), own)
                .alpn(vec![alpn.to_vec()])
                .build()
                .map_err(|e| format!("server config: {e:?}"))
        })
        .transpose()?;
    let shared = Arc::new(Shared {
        heads: Heads::new(&script),
        script,
        connections: Mutex::default(),
        gathering: Mutex::default(),
        round: AtomicU64::new(0),
        gathered: AtomicBool::new(false),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (v4, v6) = runtime.block_on(listen())?;
    let port = v4.local_addr().map_err(|e| e.to_string())?.port();
    for listener in [Some(v4), v6].into_iter().flatten() {
        runtime.spawn(serve(listener, Arc::clone(&shared), tls.clone()));
    }
    let watched = Arc::clone(&shared);
    runtime.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if watched.overdue() {
                give_up("fewer requests came at once than the workload has callers");
            }
        }
    });
    say(&format!("port {port} heads {}", shared.heads.digest()));
    let mut fences = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| format!("reading stdin: {e}"))?;
        let resets: u64 = line
            .strip_prefix("snapshot ")
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| format!("the peer was told {line:?}"))?;
        wait_for("the client's resets", || shared.resets() >= resets)?;
        for _ in 0..2 {
            fences += 1;
            shared.fence(fences)?;
        }
        let totals = shared.totals();
        say(&format!(
            "snapshot epoch={} cpu_ticks={}{totals}",
            fences / 2,
            cpu_ticks()?
        ));
    }
    // The connections go with the process.
    std::process::exit(0);
}

/// The same port on both loopback addresses, since `localhost` can be either.
/// A host without IPv6 has the one.
async fn listen() -> Result<(TcpListener, Option<TcpListener>), Failure> {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    for _ in 0..16 {
        let v4 = TcpListener::bind(any)
            .await
            .map_err(|e| format!("bind: {e}"))?;
        let port = v4.local_addr().map_err(|e| e.to_string())?.port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(v6) => return Ok((v4, Some(v6))),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(_) => return Ok((v4, None)),
        }
    }
    Err("no port is free on both loopback addresses".to_owned())
}

async fn serve(listener: TcpListener, shared: Arc<Shared>, tls: Option<ServerConfig>) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => give_up(&format!("the peer could not accept: {e}")),
        };
        let shared = Arc::clone(&shared);
        let tls = tls.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(stream, &shared, tls).await {
                // In one write: the instrument's report goes to the same place.
                let note = format!("note: a connection of the peer ended early: {e}\n");
                if std::io::stderr().write_all(note.as_bytes()).is_err() {
                    give_up("the peer has nowhere to complain");
                }
            }
        });
    }
}

async fn connection(
    stream: TcpStream,
    shared: &Shared,
    tls: Option<ServerConfig>,
) -> Result<(), Failure> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a client that is gone already ends the connection all the same"
    )]
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    let (id, slot) = shared.open();
    let result = match tls {
        None => drive(stream, shared, &slot).await,
        Some(config) => {
            let session = Connection::server(&config);
            match straumr_tls::TlsStream::new_async(stream, session).await {
                Ok(stream) => drive(stream, shared, &slot).await,
                Err(e) => Err(format!("handshake: {e}")),
            }
        }
    };
    shared.close(id);
    result
}

/// Reads and writes in turns, so that credit is seen while an answer goes out
/// and an answer goes out while an upload comes in.
async fn drive(
    io: impl AsyncRead + AsyncWrite + Unpin,
    shared: &Shared,
    slot: &Slot,
) -> Result<(), Failure> {
    let mut link = Link {
        io,
        machine: if shared.script.h2 {
            Box::new(H2::new(&shared.script))
        } else {
            Box::new(H1::new())
        },
        input: vec![0; 4 * PIECE],
        out: Vec::with_capacity(OUTPUT + PIECE),
        sent: 0,
        flush: false,
        broken: false,
    };
    std::future::poll_fn(move |cx| {
        let next = cx.waker().clone();
        let old = lock(&slot.waker).replace(next);
        drop(old);
        for _ in 0..TURNS {
            match link.turn(cx, shared, slot) {
                Ok(Turn::Again) => {}
                Ok(Turn::Wait) => return Poll::Pending,
                Ok(Turn::Over) => return Poll::Ready(Ok(())),
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

enum Turn {
    Again,
    Wait,
    Over,
}

/// A connection and what is on its way.
struct Link<S> {
    io: S,
    machine: Box<dyn Machine>,
    input: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
    flush: bool,
    /// The client takes no more. That is its right, and it says so itself if it
    /// is not what the workload expects. What it sent before is still read.
    broken: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Link<S> {
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        shared: &Shared,
        slot: &Slot,
    ) -> std::io::Result<bool> {
        if self.sent == self.out.len() {
            self.out.clear();
            self.sent = 0;
            let mut counts = lock(&slot.counts);
            self.machine
                .fill(&mut self.out, OUTPUT, shared, &mut counts);
        }
        let mut progress = false;
        let rest = self.out.get(self.sent..).unwrap_or_default();
        if !rest.is_empty()
            && let Poll::Ready(written) = Pin::new(&mut self.io).poll_write(cx, rest)
        {
            let n = written?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.sent += n;
            self.flush = true;
            progress = true;
        }
        if self.flush
            && self.sent == self.out.len()
            && let Poll::Ready(flushed) = Pin::new(&mut self.io).poll_flush(cx)
        {
            flushed?;
            self.flush = false;
        }
        Ok(progress)
    }

    fn turn(
        &mut self,
        cx: &mut Context<'_>,
        shared: &Shared,
        slot: &Slot,
    ) -> Result<Turn, Failure> {
        let wanted = slot.fence.load(SeqCst);
        if !self.machine.fence(wanted) {
            slot.fenced.store(wanted, SeqCst);
        }
        let mut progress = false;
        if !self.broken {
            let written = self.write(cx, shared, slot);
            self.broken = written.is_err();
            progress = written.unwrap_or(false);
            if self.machine.over() && self.sent == self.out.len() && !self.flush {
                return Ok(Turn::Over);
            }
        }
        let mut buf = ReadBuf::new(&mut self.input);
        match Pin::new(&mut self.io).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                self.machine
                    .feed(buf.filled(), shared, &mut lock(&slot.counts))?;
                shared.announce();
                slot.fenced.fetch_max(self.machine.fenced(), SeqCst);
                progress = true;
            }
            Poll::Ready(_) => return Ok(Turn::Over),
            Poll::Pending => {}
        }
        Ok(if progress { Turn::Again } else { Turn::Wait })
    }
}

#[test]
fn peer_waker_can_register_again() {
    struct Register(Arc<Slot>);
    impl std::task::Wake for Register {
        fn wake(self: Arc<Self>) {
            assert!(self.0.waker.try_lock().unwrap().is_none());
        }
    }
    let slot = Arc::new(Slot::default());
    *lock(&slot.waker) = Some(Waker::from(Arc::new(Register(Arc::clone(&slot)))));
    slot.wake();
}
