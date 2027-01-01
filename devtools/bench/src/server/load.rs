//! Load on `web::blocking::Server` and `web::runtime::Server`, for the benches of
//! `brokkr.d/benches-server.toml`:
//!
//! * `server-reply` (`reply`): GETs over standing connections, by what the reply
//!   and its handler are.
//! * `server-upload` (`upload`): POSTs over standing connections, by who reads
//!   the body and how.
//! * `server-connect` (`connect`): one request on each connection, which then
//!   ends, or has to make room for the next.
//! * `server-bodies` (`bodies`): uploads held back before their last byte, to
//!   see what the server keeps of them.
//! * `server-client` (`client`): the load generator, not a bench.
//!
//! `server-cancel` (`cancel`) instead drives one completed request and one
//! cancelled handler in memory, with both ends on the same thread.
//!
//! For the four load benches the instrument's process is the server alone.
//! It starts this binary again as `server-client`. The two speak in lines
//! over the generator's stdin and stdout. They exchange `ready`, `go`,
//! `done`, then the generator's figures up to `end`. So
//! what the sidecar reads is the server's, and so is the peak of its memory. Each
//! side has CPUs of its own, see [`pin`], and the two together have a network of
//! their own, see [`network`].
//!
//! The generator writes prepared bytes and has a reader of its own for each
//! version of HTTP, which checks every reply: its status, framing, length and
//! content. Two parts of it are of the crates under test all the same, since
//! there are no others to take: the TLS client, and the HPACK decoder, which has
//! to follow whatever the server's encoder does. A revision that changes those
//! changes the generator as well. `client_cpu_ms` shows whether it did.
//!
//! The loop is closed: every slot of a connection sends its next request once it
//! has the reply to the last. So latencies are those under as much load as the
//! slots can make, and a stalled server is asked less, not later. A run with one
//! connection and one slot shows them without load.

mod app;
mod bodies;
mod client;
straumr_bench::control_words!(Signal { Ready="ready", Go="go", Held="held", Release="release", Done="done", Probe="probe", End="end" });
mod connect;
mod h1;
mod h2;
mod pin;
mod reply;
mod serving;
mod stats;
mod upload;
mod wire;

use straumr_bench::wire::Transport;

use straumr_bench::wire::Version;

use crate::common::{Args, Failure, Report};
use std::path::PathBuf;
use straumr_bench::figure::field;

#[path = "../generated/server_load.rs"]
pub(crate) mod commands;

/// The most content of a request or a reply.
const MAX_SIZE: u64 = 64 << 20;

use crate::runtime::Driver;

/// What every bench has: which server, on how many cores, spoken to how.
struct Common {
    cpus: pin::Split,
    driver: Driver,
    cores: usize,
    version: Version,
    transport: Transport,
    root: PathBuf,
    leaf: PathBuf,
    key: PathBuf,
}

impl Common {
    /// Plan the split. Apply it only once all workload options have been validated.
    fn enter(args: &mut Args) -> Result<Self, Failure> {
        let driver = Driver::parse(args)?;
        let cores = size(args.u64("cores")?)?;
        let cpus = pin::Split::new(cores)?;
        Ok(Self {
            cpus,
            driver,
            cores,
            version: Version::parse(args)?,
            transport: Transport::parse(args)?,
            root: args.path("root")?,
            leaf: args.path("leaf")?,
            key: args.path("key")?,
        })
    }
    fn put(&self, report: &mut Report) {
        let driver = self.driver.name();
        report.describe(field::DRIVER, driver);
        report.measure(field::CORES, self.cores);
        report.describe(field::ASKED_PROTOCOL, self.version.name());
        report.describe(field::TLS, self.transport.name());
    }
}

/// Connections that stand for the whole run, and the work of each.
struct Standing {
    connections: u64,
    depth: u64,
    requests: u64,
}

impl Standing {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let connections = args.u64("connections")?;
        let depth = args.u64("depth")?;
        let requests = args.u64("requests")?;
        Ok(Self {
            connections,
            depth,
            requests,
        })
    }
    /// How many requests there can be at once.
    fn callers(&self) -> u64 {
        self.connections * self.depth
    }
    /// What the generator's `standing` is told.
    fn args(&self) -> Vec<(&'static str, String)> {
        vec![
            ("connections", self.connections.to_string()),
            ("depth", self.depth.to_string()),
            ("quota", (self.requests / self.connections).to_string()),
            ("warmup", self.warmup().to_string()),
        ]
    }
    fn put(&self, report: &mut Report) {
        report.measure(field::ASKED_CONNECTIONS, self.connections);
        report.measure(field::DEPTH, self.depth);
        report.measure(field::ASKED_REQUESTS, self.requests);
    }
    /// Sent by each connection before the window: enough for buffers, header
    /// tables and threads to be there.
    fn warmup(&self) -> u64 {
        (self.requests / self.connections / 20).clamp(self.depth, 1000)
    }
}

fn size(value: u64) -> Result<usize, Failure> {
    usize::try_from(value).map_err(|e| e.to_string().into())
}

/// What a request has for a body.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Sends {
    Nothing,
    Fill,
    /// The fill as the one file of a form.
    Form,
}

/// What a reply has to be, if it is a 200.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Wants {
    Fill,
    /// The count of the bytes that were sent, in digits.
    Count,
}

/// The one request a run sends again and again, and its reply. The bench says it,
/// and the generator makes the bytes.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Shape {
    path: String,
    sends: Sends,
    /// Bytes of the request's fill.
    sent: usize,
    /// The request says how long its body is.
    sized: bool,
    /// The request asks for the connection to be closed.
    close: bool,
    wants: Wants,
    /// Bytes of the reply's fill.
    wanted: usize,
    /// The reply says how long it is.
    wanted_sized: bool,
}

impl Shape {
    /// A GET whose reply is `wanted` bytes with their length.
    fn get(wanted: usize) -> Self {
        Self {
            path: "/".to_owned(),
            sends: Sends::Nothing,
            sent: 0,
            sized: true,
            close: false,
            wants: Wants::Fill,
            wanted,
            wanted_sized: true,
        }
    }
    fn post(sent: usize, sized: bool, form: bool) -> Self {
        Self {
            sends: if form { Sends::Form } else { Sends::Fill },
            sent,
            sized,
            wants: Wants::Count,
            ..Self::get(0)
        }
    }

    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let shape: Self = serde_json::from_str(&args.string("shape")?)
            .map_err(|e| args.reject(format!("--shape: {e}")))?;
        if shape.sent.max(shape.wanted) as u64 > MAX_SIZE {
            return Err(args.reject("oversized request or reply"));
        }
        Ok(shape)
    }
}
