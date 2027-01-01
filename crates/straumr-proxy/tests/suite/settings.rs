//! Settings in the proxy guide, API documentation and timeout tables.
use straumr_base::time::Timeout;
use straumr_test_support::guide::{TIMEOUTS, contains_in, contains_once, tables, time};

// Bind the printed name to the same tokens Rust resolves.
macro_rules! method {
    ($path:path) => {{
        let _ = $path;
        concat!("`", stringify!($path), "`")
    }};
}

const CONNECTOR: &str = include_str!("../../src/connector/settings.rs");
const RESOLVER: &str = include_str!("../../src/resolver/builder.rs");
const DISCOVERY: &str = include_str!("../../../../docs/proxy-discovery.md");

#[test]
fn guide_proxy() {
    use straumr_dial::socket::DEFAULT_TCP_KEEPALIVE;
    use straumr_proxy::{PacTuning, ProxyConnector, ResolverBuilder};

    let builder = straumr_proxy::Resolver::builder();
    let times = builder.times();
    let config = ProxyConnector::new(builder.build()).settings();
    let timeout = config.timeout;
    assert_eq!(config.keepalive, Timeout::After(DEFAULT_TCP_KEEPALIVE));
    let down = config.down_ttl;
    let backoff = config.login_backoff;
    let lookup = times.lookup_timeout;
    let refresh = times.refresh;
    let failure = times.failure_ttl;
    let limits = config.limits;
    let pac = PacTuning::default();
    let script = &pac.script;
    macro_rules! pac_fields {
        ($of:ident: $($field:ident),+) => {
            [$(format!("`{}` {}",stringify!($field),time($of.$field))),+].join(", ")
        };
    }
    tables(
        "proxy",
        &[(
            TIMEOUTS,
            &[
                (method!(ProxyConnector::with_timeout), time(timeout)),
                (method!(ProxyConnector::with_down_ttl), time(down)),
                (method!(ProxyConnector::with_login_backoff), time(backoff)),
                (
                    method!(ProxyConnector::with_limits),
                    format!(
                        "{} bytes per head, {} bytes total, {} requests",
                        limits.head_bytes(),
                        limits.total_bytes(),
                        limits.login_requests()
                    ),
                ),
                (
                    method!(ProxyConnector::with_socks_addresses),
                    config.socks_addresses.to_string(),
                ),
                (
                    method!(ProxyConnector::with_keepalive),
                    time(DEFAULT_TCP_KEEPALIVE),
                ),
                (method!(ResolverBuilder::lookup_timeout), time(lookup)),
                (method!(ResolverBuilder::refresh), time(refresh)),
                (
                    method!(ResolverBuilder::settings_failure_ttl),
                    time(failure),
                ),
                (
                    "`PacScriptTuning` (`straumr-proxy/pac` feature)",
                    pac_fields!(script: dns_timeout, dns_ttl, quarantine),
                ),
                (
                    "`PacTuning` (`straumr-proxy/pac` feature)",
                    pac_fields!(pac: script_ttl, failure_ttl),
                ),
            ],
        )],
    );
    // The README's socket read timeout is set by the example itself.
    contains_once(
        CONNECTOR,
        &format!(
            "For everything from the lookup to the open stream, {} seconds by /// default.",
            timeout.expect("finite test budget").as_secs()
        ),
    );
    contains_once(
        CONNECTOR,
        &format!(
            "Idle time before TCP probes the peer, {} seconds by default.",
            DEFAULT_TCP_KEEPALIVE.as_secs()
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "How long successful settings reads are kept, {} by default.",
            time(refresh)
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "after at most {} seconds by default. pub fn refresh",
            failure.expect("finite test budget").as_secs()
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "For reading settings or getting a script, {} seconds by default.",
            lookup.expect("finite test budget").as_secs()
        ),
    );
    assert_eq!(
        script
            .quarantine
            .expect("finite test budget")
            .subsec_nanos(),
        0
    );
    for (anchor, claim) in [
        (
            "To bypass environment and system discovery",
            format!(
                "`refresh`, default {} seconds",
                refresh.expect("finite test budget").as_secs()
            ),
        ),
        (
            "To bypass environment and system discovery",
            format!(
                "`settings_failure_ttl`, default {} seconds",
                failure.expect("finite test budget").as_secs()
            ),
        ),
        (
            "Boa bounds execution time",
            format!(
                "`PacScriptTuning::quarantine`, default {} seconds",
                script.quarantine.expect("finite test budget").as_secs()
            ),
        ),
        (
            "Clones of `ProxyConnector` share",
            format!(
                "`with_down_ttl` (default {} seconds)",
                down.expect("finite test budget").as_secs()
            ),
        ),
        (
            "If an attempt with an unproven password",
            format!(
                "`ProxyConnector::with_login_backoff` (default {} seconds)",
                backoff.expect("finite test budget").as_secs()
            ),
        ),
    ] {
        contains_in(DISCOVERY, anchor, &claim);
    }
}
