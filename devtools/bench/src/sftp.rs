//! The SFTP decoder and idle sessions (PERF-008, PERF-009).
//!
//! `sftp-decode --arm decoder` feeds `straumr_sftp::proto::Decoder` a
//! stream of DATA replies built here; `--arm session` downloads a file
//! through `Sftp::from_io` from a server thread in this process.
//! `sftp-idle --case idle` holds `sftp-server` sessions open and reads what
//! their stderr workers cost; `--case stop-to-join` closes sessions whose
//! stderr a descendant still holds and times how long the workers take to
//! go.

mod decode;
mod idle;
mod session;

use crate::common::{Args, Markers, Outcome, Report};

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    match name {
        "sftp-decode" => Some(sftp_decode(args, report, markers)),
        "sftp-idle" => Some(idle::run(args, report, markers)),
        _ => None,
    }
}

fn sftp_decode(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let arm = args.choice("arm", &["decoder", "session"])?;
    report.put("arm", arm.as_str());
    if arm == "decoder" {
        decode::run(args, report, markers)
    } else {
        session::run(args, report, markers)
    }
}

/// The decoder's counters, by their report key.
const DECODER_KEYS: &[&str] = &[
    "decoder_feeds",
    "decoder_fed_bytes",
    "decoder_zero_survivor_drains",
    "decoder_compactions",
    "decoder_surviving_bytes_moved",
];

/// The stderr worker's counters, by their report key.
const STDERR_KEYS: &[&str] = &[
    "stderr_reads",
    "stderr_would_block",
    "stderr_waits_timed_out",
    "stderr_waits_returned",
];

/// The crate's event counters as the window opened. In the clean build it
/// holds nothing and reports nothing, so the keys are absent, never zero.
struct Counters {
    #[cfg(straumr_bench_counters)]
    before: [(&'static str, u64); 9],
}

impl Counters {
    fn start() -> Self {
        Self {
            #[cfg(straumr_bench_counters)]
            before: straumr_sftp::bench_counters::all(),
        }
    }

    /// Puts the change in each of `keys` since [`Counters::start`].
    fn put(&self, report: &mut Report, keys: &[&str]) {
        #[cfg(straumr_bench_counters)]
        for ((key, after), (_, before)) in straumr_sftp::bench_counters::all()
            .iter()
            .zip(self.before.iter())
        {
            if keys.contains(key) {
                report.put(key, after - before);
            }
        }
        #[cfg(not(straumr_bench_counters))]
        let _unused = (report, keys);
    }
}
