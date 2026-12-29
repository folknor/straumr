//! `proxy-down --silence connect|reply --deadline-ms N --following N`: a
//! request with a silent proxy before a live one, and the requests after it.
//!
//! The deadline is the client's `connect_timeout`, which is the caller's limit
//! for the connector as long as it is below the connector's own of 9 s. The routes
//! share it, so with two of them the silent proxy gets half.
//!
//! * `connect`: nobody answers the connection request (a full queue, see
//!   `peer`), as with a host that is gone.
//! * `reply`: the connection is taken and the `CONNECT` never answered.
//!
//! The live proxy closes each connection with its answer, so that every request
//! has to choose a proxy. Whether the silent one was remembered shows in
//! `silent_dials_following`: 0 if it was moved behind the other after the first
//! request, and one for each request if not.
//!
//! Both are asked with `CONNECT`. A proxy that a request is forwarded to has
//! done its part for the connector once it is connected to, and its silence then
//! is the response timeout's business.

use super::isolate;
use super::peer::{CLOSE, Peer, is_silent};
use super::support::{Counted, Dials, client, config, exchange, through};
use crate::common::{Args, Markers, Outcome, Phases, Report, millis};
use std::sync::Arc;
use std::time::{Duration, Instant};
use straumr_http::Config;
use straumr_proxy::{HttpConnector, ProxyConnector, Resolver};

/// The connector's own limit is above it, or the deadline would not be the
/// caller's.
const MAX_DEADLINE_MS: u64 = 8900;
const MAX_FOLLOWING: u64 = 100_000;

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    isolate::enter(args, None)?;
    let silence = args.choice("silence", &["connect", "reply"])?;
    let deadline = args.u64("deadline-ms")?;
    if !(100..=MAX_DEADLINE_MS).contains(&deadline) {
        return Err(args.reject(format!(
            "--deadline-ms {deadline}: 100 to {MAX_DEADLINE_MS}"
        )));
    }
    let following = args.u64("following")?;
    if !(1..=MAX_FOLLOWING).contains(&following) {
        return Err(args.reject(format!("--following {following}: 1 to {MAX_FOLLOWING}")));
    }

    let mut phases = Phases::start(markers);
    let mut peer = Peer::start(Duration::ZERO)?;
    let ports = peer.ports;
    let unanswered = silence == "connect";
    let silent = if unanswered { ports.silent } else { ports.mute };
    if unanswered {
        is_silent(silent)?;
    }
    let dials = Arc::new(Dials::default());
    let routes = vec![
        through(&format!("http://127.0.0.1:{silent}"))?,
        through(&format!("http://127.0.0.1:{}", ports.proxy))?,
    ];
    let connector = ProxyConnector::new(Resolver::routes(routes))
        .with_network(Arc::new(Counted(Arc::clone(&dials))));
    let client = client(Config {
        connect_timeout: straumr_http::NonZeroDuration::new(Duration::from_millis(deadline))
            .ok_or("zero deadline")?,
        ..config(HttpConnector::new(connector))
    })?;
    let url = format!("http://127.0.0.1:{}{CLOSE}0", ports.origin);
    let before = peer.counts()?;

    phases.open_window();
    let started = Instant::now();
    exchange(&client, &url)?;
    let first = started.elapsed();
    let silent_first = dials.to(silent);
    let (mut least, mut most) = (Duration::MAX, Duration::ZERO);
    let mut last_wait = 0;
    let mut asked = silent_first;
    for n in 1..=following {
        let started = Instant::now();
        exchange(&client, &url)?;
        let took = started.elapsed();
        least = least.min(took);
        most = most.max(took);
        let now = dials.to(silent);
        if now > asked {
            last_wait = n;
        }
        asked = now;
    }
    let window = phases.close_window();

    let after = peer.counts()?;
    after.all_by(&before, "connect", following + 1)?;
    if unanswered {
        is_silent(silent)?;
    } else if after.since(&before, "mute")? != asked {
        return Err("the mute proxy was not sent a CONNECT for every dial".to_owned());
    }
    drop(client);
    peer.finish()?;
    phases.finish(report);
    report.put("silence", silence);
    report.put("deadline_ms", deadline);
    report.put("following", following);
    report.put("first_ms", millis(first));
    let rest = window.saturating_sub(first);
    report.put(
        "following_ms_mean",
        format!("{:.3}", rest.as_secs_f64() * 1e3 / following as f64),
    );
    report.put("following_ms_min", millis(least));
    report.put("following_ms_max", millis(most));
    report.put("silent_dials_first", silent_first);
    report.put("silent_dials_following", asked - silent_first);
    // The number of the last of the following requests that asked it, or 0.
    report.put("silent_last_asked_by", last_wait);
    report.put("live_dials", dials.to(ports.proxy));
    Ok(())
}
