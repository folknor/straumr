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
//! The instrument's process is the server alone. It starts this binary again as
//! `server-client`, and the two speak in lines over the generator's stdin and
//! stdout: `ready`, `go`, `done`, then the generator's figures up to `end`. So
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
mod cancel;
mod client;
mod connect;
mod h1;
mod h2;
mod pin;
mod reply;
mod serving;
mod stats;
mod upload;
mod wire;

use crate::common::{Args, Failure, Markers, Outcome, Report};
use crate::network;
use std::path::PathBuf;

pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    let bench = match name {
        "server-reply" => reply::run,
        "server-cancel" => return Some(cancel::run(args, report, markers)),
        "server-upload" => upload::run,
        "server-connect" => connect::run,
        "server-bodies" => bodies::run,
        "server-client" => return Some(client::run(args)),
        _ => return None,
    };
    Some(network::own(report).and_then(|()| bench(args, report, markers)))
}

/// The most synchronous work an application has at once by default, less what
/// may still be on its way out. Beyond that the servers answer 503.
const MAX_WORKERS: u64 = 128;
/// The streams the servers allow on a connection by default.
const MAX_STREAMS: u64 = 100;
const MAX_CONNECTIONS: u64 = 4096;
/// The most content of a request or a reply.
const MAX_SIZE: u64 = 64 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Blocking,
    Tokio,
    TokioMulti,
}

/// What every bench has: which server, on how many cores, spoken to how.
struct Common {
    cpus: pin::Split,
    driver: Driver,
    cores: usize,
    h2: bool,
    tls: bool,
    root: PathBuf,
    leaf: PathBuf,
    key: PathBuf,
}

impl Common {
    /// Read it, and take the server's CPUs. Before any thread is started, which would
    /// keep all of them, and the bench's own do count as the server's.
    fn enter(args: &mut Args) -> Result<Self, Failure> {
        let driver = args.choice("driver", &["blocking", "tokio", "tokio-multi"])?;
        let cores = size(within(args, "cores", 1, 1024)?)?;
        let cpus = pin::Split::new(cores)?;
        pin::to(&cpus.server)?;
        Ok(Self {
            cpus,
            driver: match driver.as_str() {
                "blocking" => Driver::Blocking,
                "tokio" => Driver::Tokio,
                _ => Driver::TokioMulti,
            },
            cores,
            h2: args.choice("protocol", &["h1", "h2"])? == "h2",
            tls: args.choice("tls", &["no", "yes"])? == "yes",
            root: args.path("root")?,
            leaf: args.path("leaf")?,
            key: args.path("key")?,
        })
    }
    fn put(&self, report: &mut Report) {
        let driver = match self.driver {
            Driver::Blocking => "blocking",
            Driver::Tokio => "tokio",
            Driver::TokioMulti => "tokio-multi",
        };
        report.put("driver", driver);
        report.put("cores", self.cores);
        report.put("protocol", if self.h2 { "h2" } else { "h1" });
        report.put("tls", if self.tls { "yes" } else { "no" });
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
        let connections = within(args, "connections", 1, MAX_CONNECTIONS)?;
        let depth = within(args, "depth", 1, MAX_STREAMS)?;
        let requests = args.u64("requests")?;
        if !requests.is_multiple_of(connections) || requests / connections < depth {
            return Err(format!(
                "--requests {requests}: a multiple of --connections with at least --depth for each"
            ));
        }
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
        report.put("connections", self.connections);
        report.put("depth", self.depth);
        report.put("requests", self.requests);
    }
    /// Sent by each connection before the window: enough for buffers, header
    /// tables and threads to be there.
    fn warmup(&self) -> u64 {
        (self.requests / self.connections / 20).clamp(self.depth, 1000)
    }
}

fn within(args: &mut Args, name: &str, least: u64, most: u64) -> Result<u64, Failure> {
    let value = args.u64(name)?;
    if (least..=most).contains(&value) {
        Ok(value)
    } else {
        Err(format!("--{name} {value}: {least} to {most}"))
    }
}

fn size(value: u64) -> Result<usize, Failure> {
    usize::try_from(value).map_err(|e| e.to_string())
}

/// What a request has for a body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sends {
    Nothing,
    Fill,
    /// The fill as the one file of a form.
    Form,
}

/// What a reply has to be, if it is a 200.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wants {
    Fill,
    /// The count of the bytes that were sent, in digits.
    Count,
}

/// The one request a run sends again and again, and its reply. The bench says it,
/// and the generator makes the bytes.
#[derive(Clone)]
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

    fn to_args(&self) -> Vec<(&'static str, String)> {
        let yes = |yes: bool| if yes { "yes" } else { "no" }.to_owned();
        let sends = match self.sends {
            Sends::Nothing => "nothing",
            Sends::Fill => "fill",
            Sends::Form => "form",
        };
        let wants = match self.wants {
            Wants::Fill => "fill",
            Wants::Count => "count",
        };
        vec![
            ("path", self.path.clone()),
            ("sends", sends.to_owned()),
            ("sent", self.sent.to_string()),
            ("sized", yes(self.sized)),
            ("close", yes(self.close)),
            ("wants", wants.to_owned()),
            ("wanted", self.wanted.to_string()),
            ("wanted-sized", yes(self.wanted_sized)),
        ]
    }
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let mut yes = |name| -> Result<bool, Failure> {
            args.choice(name, &["no", "yes"]).map(|word| word == "yes")
        };
        let (sized, close, wanted_sized) = (yes("sized")?, yes("close")?, yes("wanted-sized")?);
        Ok(Self {
            path: args.string("path")?,
            sends: match args.choice("sends", &["nothing", "fill", "form"])?.as_str() {
                "nothing" => Sends::Nothing,
                "fill" => Sends::Fill,
                _ => Sends::Form,
            },
            sent: size(within(args, "sent", 0, MAX_SIZE)?)?,
            sized,
            close,
            wants: match args.choice("wants", &["fill", "count"])?.as_str() {
                "fill" => Wants::Fill,
                _ => Wants::Count,
            },
            wanted: size(within(args, "wanted", 0, MAX_SIZE)?)?,
            wanted_sized,
        })
    }
}
