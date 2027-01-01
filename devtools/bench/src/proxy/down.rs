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

use super::peer::{CLOSE, Peer, is_silent};
use super::support::{Counted, Dials, client, config, exchange, through};
use crate::common::{Args, Report, millis};
use std::sync::Arc;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_http::Config;
use straumr_proxy::{HttpConnector, ProxyConnector, Resolver};

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let silence = args.string("silence")?;
    let deadline = args.u64("deadline-ms")?;
    let following = args.u64("following")?;

    args.finish()?;

    let mut peer = Peer::start(Duration::ZERO)?;
    let ports = peer.ports;
    let unanswered = silence == "connect";
    let silent = if unanswered {
        ports.silent.0
    } else {
        ports.mute.0
    };
    if unanswered {
        is_silent(silent)?;
    }
    let dials = Arc::new(Dials::default());
    let routes = vec![
        through(&format!("http://127.0.0.1:{silent}"))?,
        through(&format!("http://127.0.0.1:{}", ports.proxy.0))?,
    ];
    let connector = ProxyConnector::new(Resolver::routes(routes))
        .with_network(Arc::new(Counted(Arc::clone(&dials))));
    let client = client(Config {
        connect_timeout: straumr_base::time::Timeout::After(
            straumr_http::NonZeroDuration::new(Duration::from_millis(deadline))
                .ok_or("zero deadline")?,
        ),
        ..config(HttpConnector::new(connector))
    })?;
    let url = format!("http://127.0.0.1:{}{CLOSE}0", ports.origin.0);
    let before = peer.counts()?;

    let measuring = setup.open();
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
    let measured = measuring.close();
    let window = measured.duration();

    let after = peer.counts()?;
    after.all_by(&before, super::peer::Route::Connect, following + 1)?;
    if unanswered {
        is_silent(silent)?;
    } else if after.mute(&before)? != asked {
        return Err("the mute proxy was not sent a CONNECT for every dial"
            .to_owned()
            .into());
    }
    drop(client);
    peer.finish()?;
    let finished = measured.finish(report);
    report.describe(field::SILENCE, silence);
    report.measure(field::DEADLINE_MS, deadline);
    report.measure(field::FOLLOWING, following);
    report.measure(field::FIRST_MS, millis(first));
    let rest = window.saturating_sub(first);
    report.measure(
        field::FOLLOWING_MS_MEAN,
        rest.as_secs_f64() * 1e3 / following as f64,
    );
    report.measure(field::FOLLOWING_MS_MIN, millis(least));
    report.measure(field::FOLLOWING_MS_MAX, millis(most));
    report.measure(field::SILENT_DIALS_FIRST, silent_first);
    report.measure(field::SILENT_DIALS_FOLLOWING, asked - silent_first);
    // The number of the last of the following requests that asked it, or 0.
    report.measure(field::SILENT_LAST_ASKED_BY, last_wait);
    report.measure(field::LIVE_DIALS, dials.to(ports.proxy.0));
    Ok(finished)
}
