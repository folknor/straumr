//! The other end of a measured connection, in a process of its own (this
//! binary started again), and `ws-peer`, the one for `ws-messages`: raw frames
//! over a plain socket, none of straumr-ws.
//!
//! Every peer listens, whichever role of the WebSocket it plays, and prints
//! `port N`. When it is done it prints `key=value` lines about what it saw and
//! exits with 0, or with 1 and the reason on stderr.

use super::shape::{self, Answers, Flow, Plan};
use super::wire::PATIENCE;
use crate::common::{Args, Failure, Outcome, Report};
use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};
use straumr_ws::blocking::TimedSocket;

/// A peer process.
pub struct Peer {
    child: Child,
    stdout: BufReader<ChildStdout>,
    port: u16,
}

impl Peer {
    pub fn start(name: &str, args: &[String]) -> Result<Self, Failure> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut child = Command::new(exe)
            .arg(name)
            .args(args)
            // The marker FIFO is the measured child's alone.
            .env_remove("BROKKR_MARKER_FIFO")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        let stdout = child.stdout.take().ok_or("the peer has no stdout")?;
        let mut peer = Self {
            child,
            stdout: BufReader::new(stdout),
            port: 0,
        };
        let mut line = String::new();
        peer.stdout
            .read_line(&mut line)
            .map_err(|e| format!("cannot read the peer's port: {e}"))?;
        peer.port = line
            .trim()
            .strip_prefix("port ")
            .and_then(|port| port.parse().ok())
            .ok_or_else(|| format!("the peer said {line:?}, not its port"))?;
        Ok(peer)
    }

    /// A connection to it.
    pub fn dial(&self) -> Result<TcpStream, Failure> {
        TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .and_then(prompt)
            .map_err(|e| format!("connecting to the peer: {e}"))
    }

    /// Tells it to go on to what comes next.
    pub fn next(&mut self) -> Outcome {
        let stdin = self.child.stdin.as_mut().ok_or("the peer has no stdin")?;
        stdin
            .write_all(b"\n")
            .map_err(|e| format!("telling the peer to go on: {e}"))
    }

    /// Ends its input, waits for it, and puts what it saw into `report`.
    pub fn finish(mut self, report: &mut Report) -> Outcome {
        drop(self.child.stdin.take());
        let mut said = String::new();
        self.stdout
            .read_to_string(&mut said)
            .map_err(|e| format!("cannot read what the peer saw: {e}"))?;
        let status = self.child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("the peer ended with {status}"));
        }
        for line in said.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("the peer said {line:?}"))?;
            report.put(key, value);
        }
        Ok(())
    }
}

/// After a failure here the peer may wait for something that never comes.
impl Drop for Peer {
    fn drop(&mut self) {
        // An error only says that it has ended, or was waited for.
        self.child.kill().ok();
        self.child.wait().ok();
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
    socket.set_read_timeout(Some(PATIENCE));
    socket.set_write_timeout(Some(PATIENCE));
    Ok(socket)
}

/// Prints the `p50` and the `p99` of `times` in microseconds.
pub fn percentiles(name: &str, times: &mut [Duration]) {
    times.sort_unstable();
    for (percent, key) in [(50, "p50"), (99, "p99")] {
        if let Some(time) = times.get(times.len() * percent / 100) {
            println!("{name}_{key}_us={:.3}", time.as_secs_f64() * 1e6);
        }
    }
}

/// `ws-peer`: the plan of `ws-messages`, from the other side.
pub fn run(args: &mut Args) -> Outcome {
    let plan = Plan::parse(args)?;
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
        .map_err(|e| format!("the peer reads: {e}"))
}

fn write(socket: &mut TimedSocket, data: &[u8]) -> Outcome {
    socket
        .write_all(data)
        .map_err(|e| format!("the peer writes: {e}"))
}

fn echo(plan: &Plan, socket: &mut TimedSocket, answers: &mut Answers) -> Result<u64, Failure> {
    let batch = plan.incoming(plan.depth);
    let mut buf = vec![0; answers.len() * plan.depth];
    let depth = plan.depth as u64;
    let warmup = plan.warmup() / depth;
    let rounds = plan.total() / depth;
    let mut times = Vec::with_capacity(usize::try_from(rounds).map_err(|e| e.to_string())?);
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
