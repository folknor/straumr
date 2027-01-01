use super::{Tables, bytes, time};
use std::fmt::Write;
pub(super) fn tables(out: &mut Tables) {
    use straumr_proxy::{PacTuning, ProxyConnector, Resolver};
    let builder = Resolver::builder();
    let times = builder.times();
    let c = ProxyConnector::new(builder.build()).settings();
    let p = PacTuning::default();
    let s = &p.script;
    let connect = straumr_http::Config::default().connect_timeout.get();
    let margin = connect
        .expect("finite HTTP timeout")
        .checked_sub(c.timeout.expect("finite proxy timeout"))
        .unwrap();
    let table = format!(
        "| Setting | Default | What it counts |
| --- | --- | --- |
| `ProxyConnector::with_timeout` | {timeout} | Whole connection attempt from route lookup to open stream, without what the request waits in the pool of an HTTP client between the two. The wait for the login of a forwarded request has as much for itself. Bounded by any shorter HTTP/caller deadline. Each route gets an equal share of the time left among routes yet to start. If the network is silent when that share expires, [the next route can start beside it](proxy-discovery.md#failover-between-routes). A local wait or a proxy that has answered keeps the remaining time. With no deadline, silence alone never starts another route. Default is {margin} under `straumr-http`'s {http_timeout} `connect_timeout` so proxy timeouts report themselves first. |
| `ProxyConnector::with_down_ttl` | {down_ttl} | How long a proxy that did not answer goes behind the other proxies of its group, for all targets or for one. [Proxy discovery](proxy-discovery.md#failover-between-routes) says when, and that it is still asked if another one refuses. |
| `ProxyConnector::with_login_backoff` | {login_backoff} | Maximum wait after password attempts that received no clear verdict. |
| `ProxyConnector::with_limits` | {limits} | `Limits` for a [tunnel handshake](proxy-discovery.md#tunnels-http-forwarding-and-failover). Total reads include reconnections. Head and request counts apply to CONNECT, including the initial request. |
| `ProxyConnector::with_socks_addresses` | {socks_addresses} | Origin addresses actually tried with local DNS and SOCKS 5. A skipped family costs no attempts. |
| `ProxyConnector::with_keepalive` | {keepalive} | OS TCP keepalive idle time (overridden by `straumr-http`'s `dial.keepalive` when used through `HttpConnector`). |
| `ResolverBuilder::lookup_timeout` | {lookup_timeout} | Time allowed for system proxy settings reads and PAC lookups, including script fetching and evaluation. |
| `ResolverBuilder::refresh` | {refresh} | How long to cache a successful read of system proxy settings. `Timeout::Off` keeps the first one. |
| `ResolverBuilder::settings_failure_ttl` | {settings_failure_ttl} | How long a failed system-settings read is cached. A read that failed for want of a reader, a thread or a process is tried again at once. |
| `PacScriptTuning` (`straumr-proxy/pac` feature) | {PacScriptTuning} | Name lookups and the quarantine of one script on the portable PAC engine, for a `PacScript` and as `PacTuning::script`; any field may be `Timeout::Off`. |
| `PacTuning` (`straumr-proxy/pac` feature) | {PacTuning} | How long a resolver keeps a script on that engine, and a failure to load one; both may be `Timeout::Off`. |",
        timeout = time(c.timeout),
        margin = time(margin),
        http_timeout = time(connect),
        down_ttl = time(c.down_ttl),
        login_backoff = time(c.login_backoff),
        limits = format_args!("{} per head, {} total, {} requests",bytes(c.limits.head_bytes()),bytes(c.limits.total_bytes()),c.limits.login_requests()),
        socks_addresses = c.socks_addresses,
        keepalive = time(c.keepalive),
        lookup_timeout = time(times.lookup_timeout),
        refresh = time(times.refresh),
        settings_failure_ttl = time(times.failure_ttl),
        PacScriptTuning = format_args!("`dns_timeout` {}, `dns_ttl` {}, `quarantine` {}",time(s.dns_timeout),time(s.dns_ttl),time(s.quarantine)),
        PacTuning = format_args!("`script_ttl` {}, `failure_ttl` {}",time(p.script_ttl),time(p.failure_ttl))
    );
    out.push(("proxy", table));
}
pub(super) fn variables() -> String {
    let mut table = String::from(
        "| Variables | Target | `straumr-proxy` | `ureq` |
| --- | --- | --- | --- |
",
    );
    let route = |r: &str| {
        if r.contains("://") {
            format!("`{r}`")
        } else {
            r.to_owned()
        }
    };
    for row in straumr_family_tests::proxy_variables::PORTABLE {
        let vars = row
            .variables
            .iter()
            .map(|(k, v)| format!("`{k}={v}`"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            table,
            "| {vars} | `{}` | {} | {} |",
            row.target,
            route(row.ours),
            route(row.ureq)
        )
        .unwrap();
    }
    table
}
