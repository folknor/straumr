//! The HTTP client's send path and idle connections, and the server's replies.
//!
//! Two workloads drive `straumr_http::BlockingClient` against a loopback
//! peer that runs in a process of its own (`http-peer`, this binary started
//! again), so the instrument's process holds only the client: the timers it
//! reports, and the CPU time and context switches the sidecar reads over
//! its window, are the client's alone, never the server's. The peer prints `port N` on its
//! stdout once it listens and exits when its stdin closes, which the
//! instrument does in teardown (and which happens anyway if the instrument
//! dies), so it never outlives the measured child.
//!
//! * `http-send` (`send`): a fixed number of sequential requests of one
//!   prebuilt shape over one established session.
//! * `http-idle` (`idle`): pooled connections held idle for a fixed
//!   observation time, with the timers they arm counted through the
//!   client's `Clock`.
//! * `http-peer` (`peer`): the loopback server both drive; not a bench.
//!
//! Two are about the server and run it in the instrument's process:
//!
//! * `http-reply` (`reply`): a fixed number of replies of one kind from a web
//!   server over one connection.
//! * `http-compress` (`compress`): a fixed number of compressed replies from
//!   an application called without one.

mod clock;
mod compress;
mod idle;
mod peer;
mod reply;
mod send;

use crate::common::{Args, Failure, Markers, Outcome, Report};
use std::io::{BufRead as _, BufReader, Read as _};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use straumr_http::{
    BlockingResponse, ClientLimits, Config, Connect, ConnectUntil, Connector, Protocol, Resolver,
    StatusCode, Target, Tcp,
};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    Some(match name {
        "http-send" => send::run(args, report, markers),
        "http-idle" => idle::run(args, report, markers),
        "http-reply" => reply::run(args, report, markers),
        "http-compress" => compress::run(args, report, markers),
        "http-peer" => peer::run(args),
        _ => return None,
    })
}

/// The body every answered request gets.
const ANSWER: &[u8] = b"ok";

/// A request to this path is never answered: the idle workload's one
/// genuine pending deadline.
const HOLD_PATH: &str = "/hold";

/// The HTTP version a workload speaks: HTTP/1.1, or HTTP/2 with prior
/// knowledge over cleartext.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    H1,
    H2,
}

impl Wire {
    /// `--protocol h1|h2`, h1 when absent.
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(
            match choice_or(args, "protocol", &["h1", "h2"], "h1")?.as_str() {
                "h2" => Self::H2,
                _ => Self::H1,
            },
        )
    }

    fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
        }
    }

    fn protocol(self) -> Protocol {
        match self {
            Self::H1 => Protocol::Http1,
            Self::H2 => Protocol::Http2,
        }
    }
}

/// One of `choices`, or `default` when the flag is absent.
fn choice_or(
    args: &mut Args,
    name: &str,
    choices: &[&str],
    default: &str,
) -> Result<String, Failure> {
    let value = args.optional(name).unwrap_or_else(|| default.to_owned());
    if choices.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(format!("--{name} {value:?}: expected one of {choices:?}"))
    }
}

/// The loopback server process.
struct Peer {
    child: Child,
    port: u16,
}

impl Peer {
    /// Starts `http-peer` and waits until it listens. `send_continue` has an
    /// HTTP/2 peer answer every request that has a body with `100 Continue`
    /// first (an HTTP/1.1 peer answers `expect: 100-continue` on its own).
    fn start(wire: Wire, send_continue: bool) -> Result<Self, Failure> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut child = Command::new(exe)
            .args(["http-peer", "--protocol", wire.name(), "--continue"])
            .arg(if send_continue { "yes" } else { "no" })
            // The marker FIFO is the measured child's alone.
            .env_remove("BROKKR_MARKER_FIFO")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        let port = Self::port(&mut child);
        let port = match port {
            Ok(port) => port,
            Err(e) => {
                // Closing its stdin ends it; reap it before failing.
                drop(child.stdin.take());
                if let Err(wait) = child.wait() {
                    eprintln!("note: the peer could not be reaped: {wait}");
                }
                return Err(e);
            }
        };
        Ok(Self { child, port })
    }

    fn port(child: &mut Child) -> Result<u16, Failure> {
        let stdout = child.stdout.take().ok_or("the peer has no stdout")?;
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .map_err(|e| format!("cannot read the peer's port: {e}"))?;
        line.trim()
            .strip_prefix("port ")
            .and_then(|port| port.parse().ok())
            .ok_or_else(|| format!("the peer said {line:?}, not its port"))
    }

    /// An `http://` URL on the peer.
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        if let Err(e) = self.child.wait() {
            eprintln!("note: the peer could not be reaped: {e}");
        }
    }
}

/// Plain TCP that counts the connections it dials, so a workload can prove
/// that its requests reused the session it meant them to.
struct Dialer {
    dialed: Arc<AtomicU64>,
}

impl Connector for Dialer {
    fn connect(&self, target: Target) -> Connect {
        self.dialed.fetch_add(1, Relaxed);
        Tcp.connect(target)
    }

    fn connect_until<'a>(
        &'a self,
        target: Target,
        resolver: Option<&'a dyn Resolver>,
        limits: &'a ClientLimits,
    ) -> ConnectUntil<'a> {
        const TCP: &Tcp = &Tcp;
        self.dialed.fetch_add(1, Relaxed);
        TCP.connect_until(target, resolver, limits)
    }
}

/// The client settings both client workloads start from: `wire`, dials counted
/// into `dialed`, no content decoding (the peer sends none, and the
/// decoder's setup is not what either finding is about), and no HTTP/2
/// keepalive ping, which would add frames and wakes neither finding names.
fn config(wire: Wire, dialed: &Arc<AtomicU64>) -> Config {
    Config {
        protocol: wire.protocol(),
        connector: Arc::new(Dialer {
            dialed: Arc::clone(dialed),
        }),
        decode: false,
        ping_interval: None,
        ..Config::default()
    }
}

/// Checks one response and reads its body to the end into `sink`, which
/// is reused, so reading allocates nothing of the instrument's own.
fn finish(response: &mut BlockingResponse, wire: Wire, sink: &mut [u8]) -> Outcome {
    if response.status != StatusCode::OK {
        return Err(format!("the peer answered {}", response.status));
    }
    if response.protocol != wire.protocol() {
        return Err(format!("the response came over {:?}", response.protocol));
    }
    let mut got = 0;
    loop {
        let Some(room) = sink.get_mut(got..).filter(|room| !room.is_empty()) else {
            return Err("the response body is longer than the peer sends".to_owned());
        };
        let n = response
            .read(room)
            .map_err(|e| format!("reading the response body: {e}"))?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if sink.get(..got) != Some(ANSWER) {
        return Err("the response body is not the peer's".to_owned());
    }
    Ok(())
}
