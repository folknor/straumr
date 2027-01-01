//! `proxy-http --route direct|connect|forward|socks4|socks5 --resolver
//! fixed|explicit|script --paths N --reuse yes|no --requests N`: sequential
//! requests to one plain-HTTP origin through `HttpConnector`, over N paths in
//! rotation.
//!
//! The client is warmed on a second origin behind the same proxy, so that the
//! window finds it warm and without any connection for the measured origin. What
//! connections the paths cost is therefore in the window, whatever the pool
//! shares. The first rotation is timed apart from the rest. With `--reuse no` the
//! peer closes each connection with its answer, so every request opens one.
//!
//! The peer counts requests by the way they came, those in a tunnel included,
//! and all of the window have to have come the way that was asked for. How many
//! connections that took is what a change can move, and is reported: dials as
//! the connector asks its `Network` for them, and what the peer has accepted.
//!
//! A script that always gives the same route cannot be told from a fixed one by
//! that. So a path of the second origin makes it give another, which setup asks
//! for once.

use super::peer::{CLOSE, KEEP, Peer, Reading};
use super::support::{Counted, Dials, client, config, exchange, through};
use crate::common::{Args, Failure, Report, millis};
use std::sync::Arc;
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver, Route};

const WARMUP: u64 = 1000;
/// The number of the path for which the script gives its other route.
const CHALLENGE: u64 = 999_999;

/// The URL of the proxy, unless the route is direct, and the words of a script
/// for it.
fn way(route: super::peer::Route, port: u16) -> (Option<String>, String) {
    let (scheme, word) = match route {
        super::peer::Route::Connect | super::peer::Route::Forward => ("http", "PROXY"),
        super::peer::Route::Socks4 => ("socks4", "SOCKS"),
        super::peer::Route::Socks5 => ("socks5h", "SOCKS5"),
        super::peer::Route::Direct => return (None, "DIRECT".to_owned()),
    };
    let at = format!("127.0.0.1:{port}");
    (Some(format!("{scheme}://{at}")), format!("{word} {at}"))
}

fn resolver(kind: &str, route: super::peer::Route, port: u16) -> Result<Resolver, Failure> {
    let (url, answer) = way(route, port);
    Ok(match kind {
        "fixed" => Resolver::routes(vec![match &url {
            Some(url) => through(url)?,
            None => Route::Direct,
        }]),
        "explicit" => Resolver::explicit(&ProxyConfig {
            http: url.unwrap_or_default().into(),
            ..ProxyConfig::default()
        })
        .map_err(|e| e.to_string())?,
        "script" => {
            let other = if url.is_some() {
                "DIRECT".to_owned()
            } else {
                way(super::peer::Route::Connect, port).1
            };
            Resolver::pac_script(&format!(
                "function FindProxyForURL(url, host) {{\
                   if (shExpMatch(url, \"*{KEEP}{CHALLENGE}\")) return \"{other}\";\
                   return \"{answer}\";\
                 }}"
            ))
        }
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    })
}

/// How many requests of the second origin came by `route` since `earlier`.
fn warmed(
    now: &Reading,
    earlier: &Reading,
    route: super::peer::Route,
) -> Result<u64, crate::common::Failure> {
    now.warmed(earlier, route)
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let route = super::peer::Route::parse(&args.string("route")?)?;
    let kind = args.string("resolver")?;
    let paths = args.u64("paths")?;
    let reuse = args.string("reuse")?;
    let requests = args.u64("requests")?;

    args.finish()?;

    let mut peer = Peer::start(Duration::ZERO)?;
    let ports = peer.ports;
    let dials = Arc::new(Dials::default());
    let routes = ProxyConnector::new(resolver(&kind, route, ports.proxy.0)?)
        .with_network(Arc::new(Counted(Arc::clone(&dials))));
    let mut connector = HttpConnector::new(routes);
    if route == super::peer::Route::Forward {
        connector = connector.forward_http();
    }
    let client = client(config(connector))?;
    let below = if reuse == "yes" { KEEP } else { CLOSE };
    let urls: Vec<_> = (0..paths)
        .map(|n| format!("http://127.0.0.1:{}{below}{n}", ports.origin.0))
        .collect();
    let warm = |n: u64, below: &str| format!("http://127.0.0.1:{}{below}{n}", ports.warm.0);
    let start = peer.counts()?;
    for _ in 0..WARMUP {
        exchange(&client, &warm(0, below))?;
    }
    let settled = peer.counts()?;
    if warmed(&settled, &start, route)? != WARMUP {
        return Err(format!("the warm-up did not come by {route}").into());
    }
    if kind == "script" {
        exchange(&client, &warm(CHALLENGE, KEEP))?;
        let other = if route == super::peer::Route::Direct {
            super::peer::Route::Connect
        } else {
            super::peer::Route::Direct
        };
        if warmed(&peer.counts()?, &settled, other)? != 1 {
            return Err("the script was not asked about a path of its own"
                .to_owned()
                .into());
        }
    }
    let before = peer.counts()?;
    let dialled = dials.all();

    let measuring = setup.open();
    let opened = Instant::now();
    for url in &urls {
        exchange(&client, url)?;
    }
    let first = opened.elapsed();
    for url in urls.iter().cycle().take(usize_of(requests - paths)?) {
        exchange(&client, url)?;
    }
    let measured = measuring.close();
    let window = measured.duration();

    let dialled = dials.all() - dialled;
    let after = peer.counts()?;
    after.all_by(&before, route, requests)?;
    let accepted = after.accepted(&before)?;
    if accepted == 0 || dialled == 0 {
        return Err("the measured origin was connected to before the window"
            .to_owned()
            .into());
    }
    if after.paths != paths {
        return Err(format!("{} paths were asked for", after.paths).into());
    }
    drop(client);
    peer.finish()?;
    let finished = measured.finish(report);
    report.describe(field::ROUTE, route);
    report.describe(field::RESOLVER, kind);
    report.measure(field::PATHS, paths);
    report.describe(field::REUSE, reuse);
    report.measure(field::ASKED_REQUESTS, requests);
    report.measure(field::WARMUP_REQUESTS, WARMUP);
    report.measure(field::WINDOW_DIALS, dialled);
    report.measure(field::WINDOW_ACCEPTS, accepted);
    let each = |time: Duration, n: u64| time.as_secs_f64() * 1e6 / n as f64;
    report.measure(field::FIRST_ROTATION_MS, millis(first));
    report.measure(field::US_PER_FIRST_REQUEST, each(first, paths));
    report.measure(
        field::US_PER_LATER_REQUEST,
        each(window.saturating_sub(first), requests - paths),
    );
    Ok(finished)
}

fn usize_of(n: u64) -> Result<usize, Failure> {
    usize::try_from(n).map_err(|e| e.to_string().into())
}
