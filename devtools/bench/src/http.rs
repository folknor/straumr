//! The HTTP client's send path and idle connections, and the server's replies.
//!
//! Two workloads drive `straumr_http::BlockingClient` against a loopback
//! peer in a separate process (`http-client-peer`, this binary started
//! again). The timers, CPU time and context switches observed in the
//! instrument belong to the client alone. The peer prints
//! `port N heads DIGEST` when it starts listening. It exits when stdin
//! closes in teardown or when the measured child dies.
//!
//! * `http-send` (`send`): a fixed number of sequential requests of one
//!   prebuilt shape over one established session.
//! * `http-idle` (`idle`): pooled connections held idle for a fixed
//!   observation time, with the timers they arm counted through the
//!   client's `Clock`.
//!
//! Two are about the server and run it in the instrument's process:
//!
//! * `http-reply` (`reply`): a fixed number of replies of one kind from a web
//!   server over one connection.
//! * `http-compress` (`compress`): a fixed number of compressed replies from
//!   an application called without one.
//!
//! And one has neither: `hpack-decode` (`hpack`) decodes a field block.

mod clock;
mod compress;
mod hpack;
mod idle;
mod reply;
mod send;

use crate::common::{Args, Failure, Markers, Outcome, Report};
use crate::process::{Process as Child, SpawnPeer as _};
use std::io::Read as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use straumr_http::{
    BlockingResponse, Config, Connect, Connector, Protocol, ProtocolPolicy, StatusCode, Target, Tcp,
};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    Some(match name {
        "http-send" => send::run(args, report, markers),
        "http-idle" if !cfg!(target_os = "linux") => {
            Err("http-idle requires Linux thread counters in /proc".to_owned())
        }
        "http-idle" => idle::run(args, report, markers),
        "http-reply" => reply::run(args, report, markers),
        "http-compress" => compress::run(args, report, markers),
        "hpack-decode" => hpack::run(args, report, markers),
        _ => return None,
    })
}

/// The body every answered request gets.
pub(crate) const ANSWER: &[u8] = b"ok";

/// Request shapes understood by the sender and the origin.
pub(crate) const SEND_BODIES: &[&str] = &["none", "sized", "expect"];

/// Both sides of the sized and Expect arms use this same upload.
pub(crate) const PAYLOAD: [u8; 256] = [b'x'; 256];

/// The HTTP version a workload speaks: HTTP/1.1, or HTTP/2 with prior
/// knowledge over cleartext.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    H1,
    H2,
}

impl Wire {
    /// `--protocol h1|h2`.
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        Ok(match args.choice("protocol", &["h1", "h2"])?.as_str() {
            "h2" => Self::H2,
            _ => Self::H1,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
        }
    }

    fn policy(self) -> ProtocolPolicy {
        match self {
            Self::H1 => ProtocolPolicy::Http1,
            Self::H2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        }
    }

    fn protocol(self) -> Protocol {
        match self {
            Self::H1 => Protocol::Http1,
            Self::H2 => Protocol::Http2,
        }
    }
}

/// The loopback server process.
struct Peer {
    child: Child,
    port: u16,
}

impl Peer {
    /// The origin uses the same independent wire machines as the other
    /// client workloads. These two need only the greeting and EOF.
    fn start(wire: Wire, option: &str, value: &str) -> Result<Self, Failure> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut child = Command::new(exe)
            .args(["http-client-peer", "--protocol", wire.name(), option, value])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        let port = Self::port(&mut child)?;
        Ok(Self { child, port })
    }

    fn port(child: &mut Child) -> Result<u16, Failure> {
        let stdout = child.lines(|_| true)?;
        let line = stdout.next("HTTP peer port", straumr_test_support::patience() * 6)?;
        line.trim()
            .strip_prefix("port ")
            .and_then(|rest| rest.split_once(" heads "))
            .and_then(|(port, _)| port.parse().ok())
            .ok_or_else(|| format!("the peer said {line:?}, not its port"))
    }

    /// An `http://` URL on the peer.
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Peer {
    fn finish(self) -> Outcome {
        self.child.finish()
    }
}

/// Plain TCP that counts the connections it dials, so a workload can prove
/// that its requests reused the session it meant them to.
struct Dialer {
    dialed: Arc<AtomicU64>,
}

impl Connector for Dialer {
    fn connect(&self, target: Target) -> Connect<'_> {
        self.dialed.fetch_add(1, Relaxed);
        Tcp.connect(target)
    }
}

/// The client settings both client workloads start from: `wire`, dials counted
/// into `dialed`, no content decoding (the peer sends none, and the
/// decoder's setup is not what either workload measures), and no HTTP/2
/// keepalive ping, which would add frames and wakes of its own.
fn config(wire: Wire, dialed: &Arc<AtomicU64>) -> Config {
    Config {
        protocol: wire.policy(),
        connector: Arc::new(Dialer {
            dialed: Arc::clone(dialed),
        }),
        decode: false,
        ping_interval: straumr_http::NonZeroDuration::MAX,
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
