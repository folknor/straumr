//! The two readers of the proxy variables that one program can have: straumr-proxy, and ureq
//! under the connector of straumr-tls. Each environment gets a process of its own, since
//! ureq takes no other than that of the process.

use std::{io::Write, net::TcpListener, thread};
use straumr_pki::RootCertStore;
use straumr_proxy::{Resolver, Route, SettingsSource, Target};
use straumr_test_host::{Peer, read_head};
use straumr_test_wait::{child, patience};
use straumr_tls::{
    TlsConnector,
    tls::{ClientConfig, ClientPolicy, Trust},
};
use ureq::http::Uri;

use straumr_family_tests::proxy_variables as cases;

fn run_again(case: child::Case<'_>, variables: &[(&str, &str)]) {
    let mut command = case.command();
    command.environment(straumr_proxy::proxy_variables(), variables);
    command.run();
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
        Err(straumr_proxy::LookupError::InvalidEnvironment(problem)) => {
            assert!(
                resolver.invalid_environment_variables().next().is_some(),
                "{problem:?}"
            );
            "fails".into()
        }
        Err(error) => panic!("unexpected lookup failure: {error:?}"),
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

#[test]
fn proxy_variable_readers() {
    const TEST: &str = "proxy_variable_readers";
    if let Some(entered) = child::enter_selected(TEST) {
        let id = entered.id();
        let row = cases::rows().nth(id.parse().unwrap()).unwrap();
        assert_eq!(
            ours(row.target),
            row.ours,
            "straumr-proxy row {id} for {}",
            row.target
        );
        assert_eq!(
            by_ureq(row.target),
            row.ureq,
            "ureq row {id} for {}",
            row.target
        );
        entered.complete();
        return;
    }
    assert!(!cases::PORTABLE.is_empty());
    for (n, row) in cases::rows().enumerate() {
        run_again(child::Case::new(TEST, &n.to_string()), row.variables);
    }
}

/// Asks for a page of each scheme through an agent of the connector, with a proxy that refuses
/// everything. ureq forwards a plain request, whose refusal is the answer to it, and asks for a
/// tunnel to a server that speaks TLS.
fn asks_the_proxy_of_the_environment(test: &str, name: &str, others: &[(&str, &str)]) {
    let case = child::Case::new(test, "agent");
    if let Some(entered) = case.enter() {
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
        entered.complete();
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
    run_again(case, &variables);
    assert_eq!(
        straumr_test_wait::joined("proxy", patience(), proxy),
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
