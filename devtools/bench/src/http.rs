//! The HTTP client's send path and idle connections.
//!
//! Two workloads drive `straumr_http::BlockingClient` against a loopback
//! peer in a separate process (`http-client-peer`, this binary started
//! again). The timers, CPU time and context switches observed in the
//! instrument belong to the client alone. The peer prints
//! its port when it starts listening. It exits when stdin
//! closes in teardown or when the measured child dies.
//!
//! * `http-send` (`send`): a fixed number of sequential requests of one
//!   prebuilt shape over one established session.
//! * `http-idle` (`idle`): pooled connections held idle for a fixed
//!   observation time, with the timers they arm counted through the
//!   client's `Clock`.
//!
//! These two count a fixed prebuilt request and the live pool with an
//! independent origin. The snapshot protocol and concurrent callers live
//! in http_client, since their peer must remain responsive during load.

mod idle;
mod send;

use crate::common::{Failure, Outcome};
use crate::process::{Process as Child, SpawnPeer as _};
use std::io::Read as _;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use straumr_dial::{Connect, Connector, Target, Tcp};
use straumr_http::{BlockingResponse, Config, StatusCode};

#[path = "generated/http.rs"]
pub(crate) mod commands;

/// The body every answered request gets.
pub(crate) const ANSWER: &[u8] = b"ok";

/// Request shapes understood by the sender and the origin.
pub(crate) const SEND_BODIES: &[&str] = &["none", "sized", "expect"];

/// Both sides of the sized and Expect arms use this same upload.
pub(crate) const PAYLOAD: [u8; 256] = [b'x'; 256];

use straumr_bench::wire::Version as Wire;
/// The loopback server process.
struct Peer {
    child: Child,
    port: u16,
}

impl Peer {
    /// The origin uses the same independent wire machines as the other
    /// client workloads. These two need only the greeting and EOF.
    fn start(wire: Wire, option: &str, value: &str) -> Result<Self, Failure> {
        let mut child = crate::process::Role::HttpClientPeer
            .command()?
            .args(["--protocol", wire.name(), option, value])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn_peer()
            .map_err(|e| crate::common::Class::Peer.error(format!("cannot start the peer: {e}")))?;
        let port = Self::port(&mut child)?;
        Ok(Self { child, port })
    }

    fn port(child: &mut Child) -> Result<u16, Failure> {
        let stdout = child.lines(|_| true)?;
        let line = stdout.next("HTTP peer port", crate::process::Step::Progress.limit())?;
        crate::http_client::greeting(&line).map(|(port, _)| port)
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
        protocol: wire.policy(straumr_bench::wire::Transport::Clear),
        connector: straumr_base::Shared::new(Arc::new(Dialer {
            dialed: Arc::clone(dialed),
        })),
        decode: false,
        ping_interval: straumr_base::time::Timeout::Off,
        ..Config::default()
    }
}

/// Checks one response and reads its body to the end into `sink`, which
/// is reused, so reading allocates nothing of the instrument's own.
fn finish(response: &mut BlockingResponse, wire: Wire, sink: &mut [u8]) -> Outcome {
    if response.status != StatusCode::OK {
        return Err(format!("the peer answered {}", response.status).into());
    }
    if response.protocol != wire.protocol() {
        return Err(format!("the response came over {:?}", response.protocol).into());
    }
    let mut got = 0;
    loop {
        let Some(room) = sink.get_mut(got..).filter(|room| !room.is_empty()) else {
            return Err("the response body is longer than the peer sends"
                .to_owned()
                .into());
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
        return Err("the response body is not the peer's".to_owned().into());
    }
    Ok(())
}
