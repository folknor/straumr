//! The two readers of the proxy variables that one program can have: straumr-proxy, and ureq
//! under the connector of straumr-tls. Each environment gets a process of its own, since
//! ureq takes no other than that of the process.

use std::{io::Write, net::TcpListener, process::Command, thread};
use straumr_proxy::{Resolver, Route, SettingsSource, Target};
use straumr_test_support::{Peer, patience, read_head};
use straumr_tls::{
    TlsConnector,
    tls::{ClientConfig, ClientPolicy, RootCertStore, Trust},
};
use ureq::http::Uri;

const GUIDE: &str = include_str!("../../../docs/proxy-discovery.md");
const HEADER: &str = "| Variables | Target | `straumr-proxy` | `ureq` |";

/// Set in the process that has the environment, to what it is there for.
const CASE: &str = "PROXY_VARIABLES_CASE";

/// Runs this test alone in another process, with these variables and no other proxy settings.
fn run_again(test: &str, case: &str, variables: &[(&str, &str)]) {
    let mut run = Command::new(std::env::current_exe().unwrap());
    run.args([test, "--exact", "--nocapture", "--test-threads=1"]);
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "REQUEST_METHOD",
    ] {
        run.env_remove(name);
    }
    run.env(CASE, case).envs(variables.iter().copied());
    let run = run.output().unwrap();
    let [out, err] = [&run.stdout, &run.stderr].map(|text| String::from_utf8_lossy(text));
    // A name that no test has is a success too.
    let ran = out.contains("test result: ok. 1 passed; 0 failed; 0 ignored;");
    assert!(run.status.success() && ran, "{variables:?}: {out}{err}");
}

struct Row {
    variables: Vec<(&'static str, &'static str)>,
    target: &'static str,
    ours: &'static str,
    ureq: &'static str,
}

/// The table of the guide.
fn rows() -> Vec<Row> {
    assert_eq!(GUIDE.lines().filter(|line| *line == HEADER).count(), 1);
    let table = GUIDE.lines().skip_while(|line| *line != HEADER).skip(2);
    let plain = |cell: &'static str| cell.trim().trim_matches('`');
    table
        .take_while(|line| line.starts_with('|'))
        .map(|line| {
            let cells: Vec<_> = line.split('|').collect();
            let ["", variables, target, ours, ureq, ""] = cells[..] else {
                panic!("{line}");
            };
            Row {
                // Between the backticks. What is outside of them is only commas.
                variables: variables
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .map(|variable| variable.split_once('=').unwrap())
                    .collect(),
                target: plain(target),
                ours: plain(ours),
                ureq: plain(ureq),
            }
        })
        .collect()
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
    let rows = rows();
    if let Ok(row) = std::env::var(CASE) {
        let row = &rows[row.parse::<usize>().unwrap()];
        assert_eq!(ours(row.target), row.ours, "straumr-proxy");
        assert_eq!(by_ureq(row.target), row.ureq, "ureq");
        return;
    }
    assert!(!rows.is_empty());
    for (n, row) in rows.iter().enumerate() {
        run_again(
            "the_guide_says_what_each_reader_makes_of_the_variables",
            &n.to_string(),
            &row.variables,
        );
    }
}

/// Asks for a page of each scheme through an agent of the connector, with a proxy that refuses
/// everything. ureq forwards a plain request, whose refusal is the answer to it, and asks for a
/// tunnel to a server that speaks TLS.
fn asks_the_proxy_of_the_environment(test: &str, name: &str, others: &[(&str, &str)]) {
    if std::env::var_os(CASE).is_some() {
        let trust = Trust::roots(RootCertStore::mozilla()).unwrap();
        let tls = ClientConfig::builder(ClientPolicy::public(), trust)
            .build()
            .unwrap();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(patience()))
            .build();
        let agent = TlsConnector::new(&tls).unwrap().agent(config);
        let error = agent.get("http://origin.test/").call().unwrap_err();
        assert!(matches!(error, ureq::Error::StatusCode(403)), "{error:?}");
        let error = agent.get("https://origin.test/").call().unwrap_err();
        assert!(
            matches!(error, ureq::Error::ConnectProxyFailed(_)),
            "{error:?}"
        );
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
        proxy.join().unwrap(),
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
