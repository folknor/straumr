//! The execution policy is independent of the I/O traits. In particular,
//! manually polling a Tokio stream needs no runtime worker.
use crate::common::{Args, Failure, Report};
use crate::figure::field;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Blocking,
    TokioCurrent,
    TokioMulti,
}

impl Driver {
    pub fn parse(args: &mut Args) -> Result<Self, Failure> {
        match args.string("driver")?.as_str() {
            "blocking" => Ok(Self::Blocking),
            "tokio-current" => Ok(Self::TokioCurrent),
            "tokio-multi" => Ok(Self::TokioMulti),
            name => Err(args.reject(format!("unknown driver {name}"))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::TokioCurrent => "tokio-current",
            Self::TokioMulti => "tokio-multi",
        }
    }

    pub fn builder(self, workers: usize) -> Option<tokio::runtime::Builder> {
        match self {
            Self::Blocking => None,
            Self::TokioCurrent => Some(current()),
            Self::TokioMulti => Some(multi(workers)),
        }
    }
}

pub fn current() -> tokio::runtime::Builder {
    tokio::runtime::Builder::new_current_thread()
}

pub fn host() -> tokio::runtime::Builder {
    tokio::runtime::Builder::new_multi_thread()
}

pub fn multi(workers: usize) -> tokio::runtime::Builder {
    let mut builder = host();
    builder.worker_threads(workers.max(1));
    builder
}

pub fn observed(report: &mut Report, workers: usize) {
    report.measure(field::RUNTIME_WORKERS, workers);
}

#[path = "generated/needs.rs"]
mod needs;

enum Policy {
    None,
    Driver,
    Server,
    Api,
    Measured,
    Current,
    Multi,
    Stream,
}
enum Isolation {
    None,
    Network,
    Tcp,
    Mount,
}

struct Needs {
    linux: bool,
    isolation: Isolation,
    runtime: Policy,
    built: bool,
}

pub fn prepare(name: &str, args: &mut Args, report: &mut Report) -> crate::common::Outcome {
    let Some(needs) = needs::get(name) else {
        return Ok(());
    };
    if needs.linux && !cfg!(target_os = "linux") {
        return Err(format!("{name} requires Linux").into());
    }
    if !needs.built {
        return Err(format!("missing instrument features for {name}").into());
    }
    let is = |key, value: &str| args.forwarded(key).is_some_and(|v| v == value);
    let tcp = is("transport", "tcp");
    if is("clock", "tokio") {
        report.measure(field::CLOCK_WORKERS, CLOCK_WORKERS);
    }
    let axis = match needs.runtime {
        Policy::Server => "server",
        Policy::Api => "api",
        _ => "driver",
    };
    let selected = if is(axis, "tokio-current") || is(axis, "tokio-split") {
        ("tokio-current", 1)
    } else if is(axis, "tokio-multi") {
        ("tokio-multi", 0)
    } else if is(axis, "blocking") || is(axis, "callback") {
        ("blocking", 0)
    } else {
        ("manual", 0)
    };
    let (kind, workers) = match needs.runtime {
        Policy::None => ("none", 0),
        Policy::Driver | Policy::Server | Policy::Api | Policy::Measured => selected,
        Policy::Current => ("tokio-current", 1),
        Policy::Multi => ("tokio-multi", 0),
        Policy::Stream if tcp && !is("driver", "blocking") => ("tokio-multi", STREAM_WORKERS),
        Policy::Stream if is("flow", "duplex") => ("tokio-current", 1),
        Policy::Stream => selected,
    };
    match needs.isolation {
        Isolation::Network => crate::network::own(report)?,
        Isolation::Tcp if tcp => crate::network::own(report)?,
        Isolation::Mount => {
            #[cfg(target_os = "linux")]
            crate::mount::start(
                args,
                (name == "proxy-settings").then_some(crate::mount::HELPERS),
            )?;
            #[cfg(not(target_os = "linux"))]
            return Err("mount isolation requires Linux".into());
            #[cfg(target_os = "linux")]
            report.describe(field::ISOLATION, "linux_net_mount");
        }
        Isolation::None | Isolation::Tcp => report.describe(field::ISOLATION, "none"),
    }
    report.describe(field::RUNTIME, kind);
    if !matches!(needs.runtime, Policy::Measured | Policy::Multi) {
        report.measure(field::PLANNED_WORKERS, workers);
    }
    Ok(())
}

pub const STREAM_WORKERS: usize = 2;
pub const CLIENT_WORKERS: usize = 4;
#[path = "generated/workers.rs"]
mod workers;
pub use workers::CONNECT_WORKERS;
pub const CLOCK_WORKERS: usize = 1;
pub const PEER_WORKERS: usize = 8;

impl Driver {
    pub async fn sleep(self, time: std::time::Duration) {
        if self == Self::Blocking {
            std::thread::sleep(time);
        } else {
            tokio::time::sleep(time).await;
        }
    }
}
