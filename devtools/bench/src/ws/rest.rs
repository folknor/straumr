//! `ws-blocking-idle`: blocking connections, each with a thread that waits in
//! `read`, over a fixed observation time. What the process holds and what it
//! does meanwhile is the result, and how late it answers.
//!
//! The peer opens no traffic before the observation begins. Then, by
//! `--traffic`, each connection gets nothing, or every `--interval`
//! milliseconds a Ping or a burst of `--burst` text messages of `--size` bytes
//! at once, which are sent back one by one. The connections take turns, spread
//! over the interval. The peer answers the Pings of the measured keepalive,
//! which `--ping-interval` turns on.

use super::peer::{self, Peer};
use super::shape::{self, Content, Flow, Plan, Side};
use super::wire::{Counted, Counts};
use crate::common::{Args, Failure, Outcome, Report};
use crate::common::{Origin, Unit};
use std::io::Read as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_bench::procfs::{cpu_ticks, resident_kib};
use straumr_ws::blocking::{TimedSocket, WebSocket};
use straumr_ws::{ClientHandshake, Connection, Keepalive, Message, NonZeroDuration};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant as At, MissedTickBehavior, interval_at};

/// A turn this long before the end has to be answered.
const GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Traffic {
    Silent,
    Ping,
    Messages,
}

/// What both processes are told.
#[derive(Clone)]
struct Quiet {
    side: Side,
    traffic: Traffic,
    connections: u64,
    interval: u64,
    burst: u64,
    size: u64,
}

impl Quiet {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let side = Side::parse(args)?;
        let traffic = args.string("traffic")?;
        Ok(Self {
            side,
            traffic: match traffic.as_str() {
                "ping" => Traffic::Ping,
                "messages" => Traffic::Messages,
                "silent" => Traffic::Silent,
                _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
            },
            connections: args.u64("connections")?,
            interval: args.u64("interval")?,
            burst: args.u64("burst")?,
            size: args.u64("size")?,
        })
    }

    fn traffic(&self) -> &'static str {
        match self.traffic {
            Traffic::Silent => "silent",
            Traffic::Ping => "ping",
            Traffic::Messages => "messages",
        }
    }

    fn numbers(&self) -> [(&'static str, u64); 4] {
        [
            ("connections", self.connections),
            ("interval", self.interval),
            ("burst", self.burst),
            ("size", self.size),
        ]
    }

    /// One exchange, in the terms of `ws-messages`.
    fn exchange(&self) -> Result<Plan, Failure> {
        let number = |n: u64| usize::try_from(n).map_err(|e| e.to_string());
        let ping = self.traffic == Traffic::Ping;
        Ok(Plan {
            side: self.side,
            flow: Flow::Echo,
            content: if ping { Content::Ping } else { Content::Text },
            size: if ping { 8 } else { number(self.size)? },
            frame: None,
            depth: if ping { 1 } else { number(self.burst)? },
            messages: 1,
        })
    }
}

/// What the threads of all connections count together.
#[derive(Default)]
struct Received {
    messages: AtomicU64,
    pings: AtomicU64,
    pongs: AtomicU64,
}

/// The sum over all connections: reads, empty reads, writes, what they received.
struct Sums {
    calls: super::wire::Calls,
    messages: u64,
    pings: u64,
    pongs: u64,
}
fn sums(counts: &[Arc<Counts>], received: &Received) -> Sums {
    let mut calls = super::wire::Calls::default();
    for counter in counts {
        let now = counter.now();
        calls.reads += now.reads;
        calls.empty += now.empty;
        calls.writes += now.writes;
    }
    Sums {
        calls,
        messages: received.messages.load(Ordering::Relaxed),
        pings: received.pings.load(Ordering::Relaxed),
        pongs: received.pongs.load(Ordering::Relaxed),
    }
}
pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let peer_command = crate::process::Role::WsBlockingPeer.with_plan(args)?;
    if !cfg!(target_os = "linux") {
        return Err("ws-blocking-idle requires Linux process counters in /proc"
            .to_owned()
            .into());
    }
    let quiet = Quiet::parse(args)?;
    let read_timeout = args.u64("read-timeout")?;
    let ping_interval = args.u64("ping-interval")?;
    let seconds = args.u64("seconds")?;
    args.finish()?;

    let mut peer = Peer::start(peer_command)?;
    let before = resident_kib()?;
    let received = Arc::new(Received::default());
    let over = Arc::new(AtomicBool::new(false));
    let mut counts = Vec::new();
    let mut threads = Vec::new();
    for i in 0..quiet.connections {
        let mut socket = TimedSocket::new(peer.dial()?).map_err(|e| e.to_string())?;
        socket.set_read_timeout(if read_timeout > 0 {
            Duration::from_millis(read_timeout).into()
        } else {
            straumr_base::time::Timeout::Off
        });
        let connection = match quiet.side {
            Side::Server => Connection::server(),
            // A client as a dial makes one.
            Side::Client => ClientHandshake::template()
                .connection()
                .map_err(|e| e.to_string())?,
        };
        let mut keepalive = Keepalive::new();
        if let Some(interval) = NonZeroDuration::new(Duration::from_millis(ping_interval)) {
            keepalive = keepalive.with_ping_interval(interval);
        }
        let count = Arc::new(Counts::default());
        counts.push(Arc::clone(&count));
        let (received, over) = (Arc::clone(&received), Arc::clone(&over));
        let thread = std::thread::Builder::new()
            .name(format!("ws-rest-{i}"))
            .spawn(move || {
                let stream = Counted::new(socket, &count);
                let mut connection = connection;
                connection.set_keepalive(keepalive, connection.last_sample());
                let mut ws = WebSocket::from_upgraded(stream, &[], connection);
                serve(&mut ws, &received).or_else(|e| {
                    // The peer goes away at the end.
                    let expected = over.load(Ordering::SeqCst);
                    if expected { Ok(()) } else { Err(e) }
                })
            })
            .map_err(|e| format!("starting a thread: {e}"))?;
        threads.push(thread);
    }
    std::thread::sleep(Duration::from_secs(1));
    let at_rest = resident_kib()?;

    let measuring = setup.open();
    let start = sums(&counts, &received);
    let ticks = cpu_ticks()?;
    peer.next()?;
    std::thread::sleep(Duration::from_secs(seconds));
    // It keeps the connections until its input ends.
    peer.next()?;
    let ticks = cpu_ticks()?.saturating_sub(ticks);
    let mut sums = sums(&counts, &received);
    let alive = threads
        .iter()
        .filter(|thread| !thread.is_finished())
        .count();
    let measured = measuring.close();
    let window = measured.duration();
    let resident = resident_kib()?;
    let offered: u64 = counts
        .iter()
        .map(|count| count.offered.load(Ordering::Relaxed))
        .sum();
    sums.calls = sums.calls.since(start.calls);
    sums.messages -= start.messages;
    sums.pings -= start.pings;
    sums.pongs -= start.pongs;

    over.store(true, Ordering::SeqCst);
    peer.finish(report)?;
    for thread in threads {
        thread
            .join()
            .map_err(|_| "a connection's thread panicked".to_owned())??;
    }
    let finished = measured.finish(report);
    report.describe(field::SIDE, quiet.side.name());
    report.describe(field::TRAFFIC, quiet.traffic());
    for (name, value) in quiet.numbers() {
        report.number(
            name,
            Origin::Asked,
            match name {
                "size" => Unit::Bytes,
                "interval" => Unit::Millis,
                _ => Unit::Count,
            },
            value,
        );
    }
    report.measure(field::READ_TIMEOUT, read_timeout);
    report.measure(field::PING_INTERVAL, ping_interval);
    report.measure(field::OBSERVATION_S, window.as_secs_f64());
    report.measure(field::LIVE_CONNECTIONS, alive);
    let connections = quiet.connections;
    let per_connection = |now: usize| {
        let bytes = now.saturating_sub(before) as u64 * 1024;
        bytes / connections
    };
    report.measure(field::UNUSED_BYTES_PER_CONNECTION, per_connection(at_rest));
    report.measure(
        field::RESIDENT_BYTES_PER_CONNECTION,
        per_connection(resident),
    );
    report.measure(field::OFFERED_BYTES_PER_CONNECTION, offered / connections);
    report.measure(field::CPU_TICKS, ticks);
    let connection_seconds = connections as f64 * window.as_secs_f64();
    let Sums {
        calls:
            super::wire::Calls {
                reads,
                empty: empty_reads,
                writes,
            },
        messages,
        pings,
        pongs,
    } = sums;
    for (name, count) in [
        ("reads", reads),
        ("empty_reads", empty_reads),
        ("writes", writes),
    ] {
        report.number(name, Origin::Observed, Unit::Count, count);
        report.number(
            &format!("{name}_per_conn_s"),
            Origin::Derived,
            Unit::PerConnectionSecond,
            count as f64 / connection_seconds,
        );
    }
    report.measure(field::MESSAGES_RECEIVED, messages);
    report.measure(field::PINGS_ANSWERED, pings);
    report.measure(field::KEEPALIVE_PONGS, pongs);
    Ok(finished)
}

/// Reads until the connection ends, and sends messages back.
fn serve(ws: &mut WebSocket<Counted<TimedSocket>>, received: &Received) -> Outcome {
    loop {
        let counter = match ws.read() {
            Ok(message @ Message::Text(_)) => {
                ws.send(&message).map_err(|e| format!("sending: {e}"))?;
                &received.messages
            }
            Ok(Message::Ping(_)) => &received.pings,
            Ok(Message::Pong(_)) => &received.pongs,
            Err(e) if e.is_timeout() => continue,
            other => return Err(format!("a connection ended: {other:?}").into()),
        };
        let _before = counter.fetch_add(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// The other end

/// What one connection of the peer saw.
#[derive(Default)]
struct Seen {
    /// Turns that had time enough to be answered, and those that were.
    due: u64,
    done: u64,
    /// From the turn's write to its first and to its last answer.
    first: Vec<Duration>,
    all: Vec<Duration>,
    keepalive_pings: u64,
}

/// `ws-blocking-peer`: raw frames on one thread. A byte of its stdin begins the
/// traffic, the next one ends it, and the end of the input ends the connections.
#[expect(
    clippy::print_stdout,
    reason = "return exchange and keepalive counts to the runner"
)]
pub fn peer(args: &mut Args) -> Outcome {
    let quiet = Quiet::parse(args)?;
    args.finish()?;
    let (tell, told) = watch::channel(Phase::Waiting);
    let input = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        if stdin.read_exact(&mut [0]).is_ok() {
            tell.send_replace(Phase::Going);
            stdin.read_exact(&mut [0]).ok();
        }
        tell.send_replace(Phase::Over(At::now()));
        std::io::copy(&mut stdin, &mut std::io::sink()).ok();
    });
    let runtime = crate::runtime::current()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (seen, streams): (Vec<_>, Vec<_>) = runtime
        .block_on(serve_all(&quiet, &told))?
        .into_iter()
        .unzip();
    input.join().map_err(|_| "reading stdin panicked")?;
    drop(streams);

    let sum = |of: fn(&Seen) -> u64| seen.iter().map(of).sum::<u64>();
    println!("exchanges_due={}", sum(|seen| seen.due));
    println!("exchanges_done={}", sum(|seen| seen.done));
    println!("keepalive_pings={}", sum(|seen| seen.keepalive_pings));
    let neglected = seen.iter().filter(|seen| seen.due > 0 && seen.done == 0);
    println!("neglected_connections={}", neglected.count());
    let gather = |of: fn(&Seen) -> &Vec<Duration>| -> Vec<Duration> {
        seen.iter().flat_map(of).copied().collect()
    };
    peer::percentiles("first_answer", &mut gather(|seen| &seen.first));
    peer::percentiles("last_answer", &mut gather(|seen| &seen.all));
    Ok(())
}

#[derive(Clone, Copy)]
enum Phase {
    Waiting,
    Going,
    Over(At),
}

async fn serve_all(
    quiet: &Quiet,
    told: &watch::Receiver<Phase>,
) -> Result<Vec<(Seen, TcpStream)>, Failure> {
    let listener = peer::listen().map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let listener = TcpListener::from_std(listener).map_err(|e| e.to_string())?;
    let mut tasks = Vec::new();
    for i in 0..quiet.connections {
        let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        #[expect(clippy::disallowed_methods, reason = "the run is over if it fails")]
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        tasks.push(tokio::spawn(converse(
            quiet.clone(),
            i,
            stream,
            told.clone(),
        )));
    }
    let mut seen = Vec::new();
    for task in tasks {
        seen.push(task.await.map_err(|e| e.to_string())??);
    }
    Ok(seen)
}

/// One connection: a burst at each turn, unless the last one is not answered
/// yet, and an answer to every Ping. It reads while it writes, since the
/// measured side sends answers before it has read the whole burst.
async fn converse(
    quiet: Quiet,
    index: u64,
    mut stream: TcpStream,
    mut told: watch::Receiver<Phase>,
) -> Result<(Seen, TcpStream), Failure> {
    let plan = quiet.exchange()?;
    let burst = plan.incoming(plan.depth);
    let mut answers = plan.answers();
    let wanted = answers.len() * plan.depth;
    let mut seen = Seen::default();
    let gone = |e: std::io::Error| format!("the peer: {e}");
    // Read and not parsed, and to be written with how much of it was.
    let mut buf = Vec::with_capacity(64 << 10);
    let (mut out, mut written) = (Vec::new(), 0);
    let mut replies = Vec::with_capacity(wanted);
    // The turn that is not answered yet, with the time of its write.
    let mut open: Option<(At, Instant)> = None;
    let mut answered = Vec::new();

    let waiting = told.wait_for(|phase| !matches!(phase, Phase::Waiting));
    drop(waiting.await.map_err(|e| e.to_string())?);
    let period = Duration::from_millis(quiet.interval);
    let first = At::now() + period.mul_f64((index + 1) as f64 / quiet.connections as f64);
    let mut turns = interval_at(first, period);
    // At their times, whatever happened to those before.
    turns.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let end = loop {
        if let Phase::Over(end) = *told.borrow_and_update() {
            break end;
        }
        let (mut from, mut to) = stream.split();
        tokio::select! {
            changed = told.changed() => changed.map_err(|e| e.to_string())?,
            turn = turns.tick(), if quiet.traffic != Traffic::Silent => {
                if open.is_none() {
                    open = Some((turn, Instant::now()));
                    out.extend_from_slice(&burst);
                }
            }
            wrote = to.write(&out[written..]), if written < out.len() => {
                written += wrote.map_err(gone)?;
                if written == out.len() {
                    out.clear();
                    written = 0;
                }
            }
            read = from.read_buf(&mut buf) => {
                if read.map_err(gone)? == 0 {
                    return Err("a measured connection closed".to_owned().into());
                }
                let now = Instant::now();
                let mut at = 0;
                while let Some(frame) =
                    shape::frame_len(&buf[at..]).and_then(|len| buf.get(at..at + len))
                {
                    at += frame.len();
                    if let Some(payload) = shape::ping(quiet.side, frame) {
                        seen.keepalive_pings += 1;
                        out.extend(shape::pong(quiet.side, &payload));
                        continue;
                    }
                    let (turn, since) = open.ok_or("an answer to nothing")?;
                    if replies.is_empty() {
                        seen.first.push(now - since);
                    }
                    replies.extend_from_slice(frame);
                    if replies.len() >= wanted {
                        seen.all.push(now - since);
                        answers.check(&replies)?;
                        replies.clear();
                        open = None;
                        answered.push(turn);
                    }
                }
                buf.drain(..at);
            }
        }
    };
    // Only turns that had time enough count, and all of those do.
    if let Some(last) = end.checked_sub(GRACE)
        && quiet.traffic != Traffic::Silent
    {
        if first <= last {
            let turns = (last - first).as_nanos() / period.as_nanos() + 1;
            seen.due = u64::try_from(turns).map_err(|e| e.to_string())?;
        }
        seen.done = answered.iter().filter(|turn| **turn <= last).count() as u64;
    }
    answers.finish()?;
    Ok((seen, stream))
}
