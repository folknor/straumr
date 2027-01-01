//! The two readers of the proxy variables that one program can have: straumr-proxy, and ureq
//! under the connector of straumr-tls. Each environment gets a process of its own, since
//! ureq takes no other than that of the process.

use std::{io::Write, net::TcpListener, thread};
use straumr_pki::RootCertStore;
use straumr_proxy::{Resolver, Route, SettingsSource, Target};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::{child, child_with_environment, patience};
use straumr_tls::{
    TlsConnector,
    tls::{ClientConfig, ClientPolicy, Trust},
};
use ureq::http::Uri;

const GUIDE: &str = include_str!("../../../docs/proxy-discovery.md");
const HEADER: &str = "| Variables | Target | `straumr-proxy` | `ureq` |";

fn run_again(test: &str, case: &str, variables: &[(&str, &str)]) {
    child::run(
        &mut child_with_environment(test, case, straumr_proxy::proxy_variables(), variables),
        test,
        case,
    );
}

struct Row<'a> {
    variables: Vec<(&'a str, &'a str)>,
    target: &'a str,
    ours: &'a str,
    ureq: &'a str,
}

/// The table of the guide.
fn rows(guide: &str) -> Vec<Row<'_>> {
    assert_eq!(guide.lines().filter(|line| *line == HEADER).count(), 1);
    let (_, section) = guide.split_once(HEADER).unwrap();
    let (table, _) = section.split_once("\n## ").unwrap();
    let mut lines = table.trim().lines();
    assert_eq!(lines.next(), Some("| --- | --- | --- | --- |"));
    fn plain(cell: &str) -> &str {
        match cell.trim() {
            word @ ("direct" | "fails") => word,
            other => other.strip_prefix('`').unwrap().strip_suffix('`').unwrap(),
        }
    }
    let rows = lines
        .map(|line| {
            let cells: Vec<_> = line.split('|').collect();
            let ["", assignments, target, ours, ureq, ""] = cells[..] else {
                panic!("malformed proxy guide row");
            };
            let mut seen = std::collections::BTreeSet::new();
            let assignments = plain(assignments);
            let variables = assignments
                .split("`, `")
                .map(|pair| {
                    assert!(!pair.contains('`'));
                    let (name, value) = pair.split_once('=').unwrap();
                    let folded = name.to_ascii_uppercase();
                    assert!(straumr_proxy::proxy_variables().any(|name| name == folded));
                    assert!(name == folded || name == name.to_ascii_lowercase());
                    assert!(seen.insert(if cfg!(windows) {
                        folded
                    } else {
                        name.to_owned()
                    }));
                    (name, value)
                })
                .collect();
            Row {
                variables,
                target: plain(target),
                ours: plain(ours),
                ureq: plain(ureq),
            }
        })
        .collect::<Vec<_>>();
    assert!(!rows.is_empty());
    rows
}

#[test]
fn the_guide_rejects_incomplete_tables() {
    for changed in [
        GUIDE.replacen("| `HTTP_PROXY=", "\n| `HTTP_PROXY=", 1),
        GUIDE.replacen("| `HTTP_PROXY=", "| EXTRA=1, `HTTP_PROXY=", 1),
        GUIDE.replacen("| `HTTP_PROXY=", "| `UNKNOWN_PROXY=", 1),
    ] {
        assert!(std::panic::catch_unwind(|| rows(&changed)).is_err());
    }
}

fn ours(target: &str) -> String {
    let resolver = Resolver::builder()
        .settings(SettingsSource::Disabled)
        .build();
    match resolver.lookup(&Target::parse(target).unwrap()) {
        Ok(routes) => match &routes[..] {
            [Route::Direct] => "direct".into(),
            [Route::Proxy(proxy)] => {
                let scheme = proxy.scheme().as_str();
                format!("{scheme}://{}:{}", proxy.host(), proxy.port())
            }
            routes => panic!("{routes:?}"),
        },
        Err(error) => {
            assert!(
                resolver.invalid_environment_variables().next().is_some(),
                "{error:?}"
            );
            "fails".into()
        }
    }
}

/// By the default configuration, which is what whoever sets no proxy gives the connector.
fn by_ureq(target: &str) -> String {
    let config = ureq::Agent::config_builder().build();
    let target: Uri = target.parse().unwrap();
    match config.proxy() {
        Some(proxy) if !proxy.is_no_proxy(&target) => {
            // The scheme in its URI can be `socks`, which does not say what is spoken.
            let scheme = proxy.protocol().to_string().to_lowercase();
            format!("{scheme}://{}:{}", proxy.host(), proxy.port())
        }
        _ => "direct".into(),
    }
}

/// If ureq changes its rule, the guide has to change, and not ureq. A row that no longer
/// differs may be dropped from it.
#[test]
fn the_guide_says_what_each_reader_makes_of_the_variables() {
    #[allow(unused_mut)]
    let mut rows = rows(GUIDE);
    // Command represents one value per exact name. Unix can also
    // represent both spellings, while Windows folds them together.
    #[cfg(unix)]
    for (upper, expected) in [
        ("http://upper.test:80", "http://upper.test:80"),
        ("", "http://lower.test:80"),
    ] {
        rows.push(Row {
            variables: vec![
                ("HTTP_PROXY", upper),
                ("http_proxy", "http://lower.test:80"),
            ],
            target: "http://example.com",
            ours: expected,
            ureq: expected,
        });
    }
    const TEST: &str = "the_guide_says_what_each_reader_makes_of_the_variables";
    if let Some(id) = child::case(TEST) {
        assert!(child::enter(TEST, &id));
        let row = &rows[id.parse::<usize>().unwrap()];
        assert_eq!(ours(row.target), row.ours, "straumr-proxy");
        assert_eq!(by_ureq(row.target), row.ureq, "ureq");
        child::complete(TEST, &id);
        return;
    }
    assert!(!rows.is_empty());
    for (n, row) in rows.iter().enumerate() {
        run_again(TEST, &n.to_string(), &row.variables);
    }
}

/// Asks for a page of each scheme through an agent of the connector, with a proxy that refuses
/// everything. ureq forwards a plain request, whose refusal is the answer to it, and asks for a
/// tunnel to a server that speaks TLS.
fn asks_the_proxy_of_the_environment(test: &str, name: &str, others: &[(&str, &str)]) {
    if child::enter(test, "agent") {
        let trust = Trust::roots(RootCertStore::mozilla()).unwrap();
        let tls = ClientConfig::builder(ClientPolicy::public(), trust)
            .build()
            .unwrap();
        let config = ureq::Agent::config_builder().timeout_global(Some(patience()));
        let agent = TlsConnector::new(&tls)
            .unwrap()
            .agent(straumr_tls::UreqRouting::Builder, config)
            .unwrap();
        let error = agent.get("http://origin.test/").call().unwrap_err();
        assert!(matches!(error, ureq::Error::StatusCode(403)), "{error:?}");
        let error = agent.get("https://origin.test/").call().unwrap_err();
        assert!(
            matches!(error, ureq::Error::ConnectProxyFailed(_)),
            "{error:?}"
        );
        child::complete(test, "agent");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let proxy = thread::spawn(move || {
        [(); 2].map(|()| {
            let mut client = Peer::accept_within(&listener, patience());
            let head = read_head(&mut client);
            let refusal =
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            client.write_all(refusal).unwrap();
            head.lines().next().unwrap().to_owned()
        })
    });
    let mut variables = vec![(name, url.as_str())];
    variables.extend(others);
    // It fails here if the proxy was not asked, and nobody waits for the thread then.
    run_again(test, "agent", &variables);
    assert_eq!(
        straumr_test_support::joined("proxy", patience(), proxy),
        [
            "GET http://origin.test/ HTTP/1.1",
            "CONNECT origin.test:443 HTTP/1.1"
        ]
    );
}

/// The agent goes by the configuration of ureq, whoever chose the proxy in it.
#[test]
fn the_agent_of_the_connector_takes_the_proxy_that_ureq_found() {
    asks_the_proxy_of_the_environment(
        "the_agent_of_the_connector_takes_the_proxy_that_ureq_found",
        "ALL_PROXY",
        &[],
    );
}

/// This is what the documents warn of, and nothing that anybody wants. If it fails because ureq
/// has learned to ignore the variable, the warnings go and this test with them.
#[test]
fn ureq_still_takes_http_proxy_under_cgi() {
    asks_the_proxy_of_the_environment(
        "ureq_still_takes_http_proxy_under_cgi",
        "HTTP_PROXY",
        &[("REQUEST_METHOD", "GET")],
    );
}

#[test]
fn proxy_environment_includes_bypass_and_cgi() {
    assert!(straumr_proxy::proxy_variables().eq([
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "REQUEST_METHOD"
    ]));
}
