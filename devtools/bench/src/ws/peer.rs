//! The other end of a measured connection, in a process of its own (this
//! binary started again), and `ws-peer`, the one for `ws-messages`: raw frames
//! over a plain socket, none of straumr-ws.
//!
//! Every peer listens, whichever role of the WebSocket it plays, and prints
//! `port N`. When it is done it prints `key=value` lines about what it saw and
//! exits with 0, or with 1 and the reason on stderr.

use super::shape::{self, Answers, Flow, Plan};
use super::wire::wire_limit;
use crate::common::{Args, Failure, Origin, Outcome, Report, Unit};
use crate::process::{Process as Child, SpawnPeer as _};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use straumr_ws::blocking::TimedSocket;

/// A peer process.
pub struct Peer {
    child: Child,
    stdout: crate::process::Lines,
    port: u16,
}

impl Peer {
    pub fn start(mut command: Command) -> Result<Self, Failure> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| crate::common::Class::Peer.error(format!("cannot start the peer: {e}")))?;
        let stdout = child.lines(|_| true)?;
        let mut peer = Self {
            child,
            stdout,
            port: 0,
        };
        let line = peer.stdout.next("WebSocket peer port", wire_limit())?;
        peer.port = line
            .trim()
            .strip_prefix("port ")
            .and_then(|port| port.parse().ok())
            .ok_or_else(|| {
                crate::common::Class::Peer.error(format!("the peer said {line:?}, not its port"))
            })?;
        Ok(peer)
    }

    /// A connection to it.
    pub fn dial(&self) -> Result<TcpStream, Failure> {
        TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .and_then(prompt)
            .map_err(|e| format!("connecting to the peer: {e}").into())
    }

    /// Tells it to go on to what comes next.
    pub fn next(&mut self) -> Outcome {
        let stdin = self.child.stdin.as_mut().ok_or("the peer has no stdin")?;
        stdin
            .write_all(b"\n")
            .map_err(|e| format!("telling the peer to go on: {e}").into())
    }

    /// Ends its input, waits for it, and puts what it saw into `report`.
    pub fn finish(mut self, report: &mut Report) -> Outcome {
        report.describe(straumr_bench::figure::field::LATENCY_RESOLUTION, "exact");
        drop(self.child.stdin.take());
        let said = self.stdout.rest()?;
        self.child.finish()?;
        for line in said {
            let (key, value) = line.split_once('=').ok_or_else(|| {
                crate::common::Class::Peer.error(format!("the peer said {line:?}"))
            })?;
            match key {
                "peer_checked"
                | "exchanges_due"
                | "exchanges_done"
                | "keepalive_pings"
                | "neglected_connections" => {
                    report.number(
                        key,
                        Origin::Observed,
                        Unit::Count,
                        value.parse::<u64>().map_err(|e| e.to_string())?,
                    );
                }
                "first_answer_p50_us"
                | "first_answer_p99_us"
                | "last_answer_p50_us"
                | "last_answer_p99_us"
                | "round_p50_us"
                | "round_p99_us" => {
                    report.number(
                        key,
                        Origin::Derived,
                        Unit::Micros,
                        value.parse::<f64>().map_err(|e| e.to_string())?,
                    );
                }
                _ => return Err(format!("unknown WebSocket peer field {key}").into()),
            }
        }
        Ok(())
    }
}

/// Small messages must not wait for each other's acknowledgment.
pub fn prompt(stream: TcpStream) -> std::io::Result<TcpStream> {
    #[expect(clippy::disallowed_methods, reason = "the run is over if it fails")]
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Says where it listens.
pub fn listen() -> std::io::Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "port {}", listener.local_addr()?.port())?;
    out.flush()?;
    Ok(listener)
}

/// The one connection of a peer, whose reads and writes end some time.
pub fn accept_one() -> std::io::Result<TimedSocket> {
    let (stream, _) = listen()?.accept()?;
    timed(prompt(stream)?)
}

pub fn timed(stream: TcpStream) -> std::io::Result<TimedSocket> {
    let mut socket = TimedSocket::new(stream)?;
    socket.set_read_timeout(straumr_base::time::Timeout::After(wire_limit()));
    socket.set_write_timeout(straumr_base::time::Timeout::After(wire_limit()));
    Ok(socket)
}

/// Prints the `p50` and the `p99` of `times` in microseconds.
#[expect(
    clippy::print_stdout,
    reason = "emit latency percentiles for the benchmark"
)]
pub fn percentiles(name: &str, times: &mut [Duration]) {
    times.sort_unstable();
    for (key, per_mille) in straumr_bench::stats::TAIL {
        if let Some(time) = straumr_bench::stats::quantile(times, per_mille) {
            println!("{name}_{key}_us={:.3}", time.as_secs_f64() * 1e6);
        }
    }
}

/// `ws-peer`: the plan of `ws-messages`, from the other side.
#[expect(
    clippy::print_stdout,
    reason = "return verified peer totals to the runner"
)]
pub fn run(args: &mut Args) -> Outcome {
    let plan = Plan::parse(args)?;
    args.finish()?;
    let mut socket = accept_one().map_err(|e| format!("the peer: {e}"))?;
    let mut answers = plan.answers();
    let checked = match plan.flow {
        Flow::Echo => echo(&plan, &mut socket, &mut answers)?,
        Flow::Recv => {
            feed(&plan, &mut socket)?;
            answers = shape::ack_answers(plan.side);
            let mut buf = vec![0; answers.len()];
            exact(&mut socket, &mut buf)?;
            answers.check(&buf)?;
            1
        }
        Flow::Send => drain(&plan, &mut socket, &mut answers)?,
    };
    answers.finish()?;
    println!("peer_checked={checked}");
    Ok(())
}

fn exact(socket: &mut TimedSocket, buf: &mut [u8]) -> Outcome {
    socket
        .read_exact(buf)
        .map_err(|e| format!("the peer reads: {e}").into())
}

fn write(socket: &mut TimedSocket, data: &[u8]) -> Outcome {
    socket
        .write_all(data)
        .map_err(|e| format!("the peer writes: {e}").into())
}

fn echo(plan: &Plan, socket: &mut TimedSocket, answers: &mut Answers) -> Result<u64, Failure> {
    let batch = plan.incoming(plan.depth);
    let mut buf = vec![0; answers.len() * plan.depth];
    let depth = plan.depth as u64;
    let warmup = plan.warmup() / depth;
    let rounds = plan.total() / depth;
    let mut times =
        Vec::with_capacity(usize::try_from(rounds - warmup).map_err(|e| e.to_string())?);
    for round in 0..rounds {
        let start = Instant::now();
        write(socket, &batch)?;
        exact(socket, &mut buf)?;
        if round >= warmup {
            times.push(start.elapsed());
        }
        answers.check(&buf)?;
    }
    percentiles("round", &mut times);
    Ok(plan.total())
}

/// Sends without waiting for anything.
fn feed(plan: &Plan, socket: &mut TimedSocket) -> Outcome {
    let group = plan.group();
    let block = plan.incoming(group);
    let one = block.len() / group;
    let mut left = plan.total();
    while left > 0 {
        let now = usize::try_from(left).unwrap_or(usize::MAX).min(group);
        write(socket, &block[..now * one])?;
        left -= now as u64;
    }
    Ok(())
}

/// Takes everything as fast as it comes, then acknowledges it.
fn drain(plan: &Plan, socket: &mut TimedSocket, answers: &mut Answers) -> Result<u64, Failure> {
    let group = plan.group();
    let mut buf = vec![0; answers.len() * group];
    let mut left = plan.total();
    while left > 0 {
        let now = usize::try_from(left).unwrap_or(usize::MAX).min(group);
        let part = &mut buf[..now * answers.len()];
        exact(socket, part)?;
        answers.check(part)?;
        left -= now as u64;
    }
    write(socket, &shape::ack(plan.side))?;
    Ok(plan.total())
}
