use super::*;
use std::{io::Write, time::Duration};
use straumr_proxy::{LookupError as Error, Origin, PacFailure, Route, SystemRules, Target};

fn script_server(reply: String) -> (straumr_test_support::Server, String) {
    let addr = serve(move |mut s| {
        head_so_far(&mut s);
        drop(s.write_all(reply.as_bytes()));
    });
    let url = format!("http://{}/proxy.pac", addr.address());
    (addr, url)
}
fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
fn system(url: &str, failure: PacFailure) -> Resolver {
    let mut s = SystemRules::new(Origin::Application);
    s.pac = Some(straumr_proxy::PacSource::url(url));
    s.proxies.https =
        straumr_proxy::ProxySlot::from(straumr_proxy::Proxy::parse("manual:1").unwrap());
    Resolver::builder()
        .environment([("", ""); 0])
        .settings(s)
        .pac_failure(failure)
        .lookup_timeout(straumr_base::time::Timeout::After(Duration::from_secs(1)))
        .build()
}
/// An inconclusive answer cannot pass a script or poison its shared cache.
/// The next caller must be able to reach the recovered server immediately.
#[test]
fn resolver_failure_does_not_bypass_a_system_script() {
    use std::sync::atomic::AtomicUsize;
    use straumr_http::socket::LookupError;
    struct Recovering(AtomicUsize, std::net::SocketAddr);
    impl straumr_http::Resolver for Recovering {
        fn resolve(&self, host: &str, _: u16) -> straumr_http::Resolve {
            assert_eq!(host, "pac.example");
            let answer = match self.0.fetch_add(1, SeqCst) {
                0 => Err(LookupError::Unknown(std::io::ErrorKind::Other.into())),
                1 => Err(LookupError::Unknown(std::io::ErrorKind::TimedOut.into())),
                2 => Err(LookupError::TooMany),
                _ => Ok(vec![self.1]),
            };
            Box::pin(async move { answer })
        }
    }
    let (server, _) = script_server(ok(
        "function FindProxyForURL() { return 'PROXY recovered:80'; }",
    ));
    let mut rules = SystemRules::new(Origin::Application);
    rules.pac = Some(straumr_proxy::PacSource::url("http://pac.example/script"));
    let mut tuning = straumr_proxy::PacTuning::default();
    tuning.script.inputs = straumr_proxy::PacInputs::default()
        .fetch_resolver(Arc::new(Recovering(AtomicUsize::new(0), server.address())));
    let resolver = Resolver::builder()
        .environment([("", ""); 0])
        .settings(rules)
        .pac_tuning(tuning)
        .pac_failure(PacFailure::NextSource)
        .build();
    let target = Target::parse("https://outside.example/").unwrap();
    use straumr_http::{DialKind, socket::InvalidAddress};
    for (kind, timeout) in [
        (DialKind::UnknownName, false),
        (DialKind::UnknownName, true),
        (DialKind::Invalid(InvalidAddress::TooMany), false),
    ] {
        let error = resolver.clone().lookup(&target).unwrap_err();
        let http = fetched(&error);
        assert_eq!(http.dial(), Some(kind));
        assert_eq!(http.ran_out(), timeout);
    }
    let routes = resolver.lookup(&target).unwrap();
    assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "recovered"));
}

/// Most networks have no host `wpad`, and that is no failure of the search. A resolver that
/// cannot say whether there is one is: the script may be the one this machine is meant to use.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn a_search_for_a_name_that_does_not_exist_goes_on() {
    use std::sync::Mutex;
    use straumr_http::socket::LookupError;
    struct Names(Mutex<Vec<String>>, fn(std::io::Error) -> LookupError);
    impl straumr_http::Resolver for Names {
        fn resolve(&self, host: &str, _: u16) -> straumr_http::Resolve {
            self.0.lock().unwrap().push(host.into());
            let answer = Err((self.1)(std::io::ErrorKind::NotFound.into()));
            Box::pin(async move { answer })
        }
    }
    let target = Target::parse("https://outside.example/").unwrap();
    let ask = |names: &Arc<Names>, named: bool, manual: bool, policy| {
        let mut rules = SystemRules::new(Origin::Application);
        rules.discovery = straumr_proxy::Discovery::Search;
        rules.pac = named.then(|| {
            let script = "function FindProxyForURL() { return 'PROXY named:1'; }";
            straumr_proxy::PacSource::inline(script)
        });
        if manual {
            let proxy = straumr_proxy::Proxy::parse("manual:1").unwrap();
            rules.proxies.https = straumr_proxy::ProxySlot::from(proxy);
        }
        let mut tuning = straumr_proxy::PacTuning::default();
        let resolver: Arc<dyn straumr_http::Resolver> = Arc::<Names>::clone(names);
        tuning.script.inputs = straumr_proxy::PacInputs::default()
            .hostname(|_| Ok(Some("pc.office.corp.example.com".into())))
            .fetch_resolver(resolver);
        Resolver::builder()
            .environment([("", ""); 0])
            .settings(rules)
            // Nobody there says what the lease has.
            .helper_environment([("PATH", "/nowhere")])
            .unwrap()
            .pac_tuning(tuning)
            .pac_failure(policy)
            .build()
            .lookup(&target)
    };
    for policy in [PacFailure::NextSource, PacFailure::Error] {
        for (named, manual, next) in [
            (true, true, Some("named")),
            (false, true, Some("manual")),
            (false, false, None),
        ] {
            let names = Arc::new(Names(Mutex::default(), LookupError::Missing));
            let routes = ask(&names, named, manual, policy).unwrap();
            let host = match &routes[..] {
                [Route::Proxy(proxy)] => Some(proxy.host()),
                [Route::Direct] => None,
                other => panic!("{other:?}"),
            };
            assert_eq!(host.as_deref(), next);
            let asked = names.0.lock().unwrap();
            assert_eq!(
                asked[..2],
                ["wpad.office.corp.example.com", "wpad.corp.example.com"]
            );
        }
        let names = Arc::new(Names(Mutex::default(), LookupError::Unknown));
        let error = ask(&names, true, true, policy).unwrap_err();
        assert!(matches!(
            error,
            Error::PacLookup {
                discovery: straumr_proxy::PacDiscovery::Wpad(Some(
                    straumr_proxy::WpadCandidate::Guess { index }
                )),
                ..
            } if index.get() == 0
        ));
        assert_eq!(*names.0.lock().unwrap(), ["wpad.office.corp.example.com"]);
    }
}

#[test]
fn a_script_picks_the_proxy() {
    let (https, _, policy) = https_origin();
    let https = https.address();
    let (addr, log) = proxy(Rules::default());
    let body = format!(
        "function FindProxyForURL(url, host) {{
                if (url.indexOf('secret') >= 0) return 'PROXY leak:1';
                return host == 'localhost' ? 'PROXY {addr}' : 'DIRECT';
            }}"
    );
    let (_script, url) = script_server(ok(&body));
    let resolver = Resolver::pac_url(&url);
    let c = client(ProxyConnector::new(resolver).with_origin_tls(policy));
    let url = format!("https://localhost:{}/secret", https.port());
    let page = c.send(Request::get(&url).unwrap()).unwrap();
    assert_eq!(page.text().unwrap(), "origin");
    assert_eq!(log.lock().unwrap().len(), 1);
}
#[test]
fn scripts_that_cannot_be_had() {
    let target = Target::parse("https://a.x/").unwrap();
    let closed = straumr_test_support::ClosedPort::new();
    let gone = format!("http://{}/proxy.pac", closed.address());
    let manual = system(&gone, PacFailure::NextSource).lookup(&target);
    assert!(matches!(&manual.unwrap()[..], [Route::Proxy(p)] if p.host() == "manual"));
    let strict = system(&gone, PacFailure::Error).lookup(&target);
    assert!(matches!(strict, Err(Error::PacLookup { .. })));
    assert!(Resolver::pac_url(&gone).lookup(&target).is_err());
    // A server that answers and a script that is broken are never passed
    // over, whatever the policy.
    for reply in [
        "HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n".to_string(),
        ok("not a script"),
        ok("function FindProxyForURL() { return 'CARRIER pigeon'; }"),
        ok("function FindProxyForURL() { throw 1; }"),
        ok(&" ".repeat(2 << 20)),
    ] {
        let (_script, url) = script_server(reply);
        let result = system(&url, PacFailure::NextSource).lookup(&target);
        assert!(matches!(result, Err(Error::PacLookup { .. })), "{result:?}");
    }
    let (_script, url) = script_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{}/private-pac-token\r\nContent-Length: 0\r\n\r\n",
        closed.address(),
    ));
    let error = system(&url, PacFailure::NextSource)
        .lookup(&target)
        .unwrap_err();
    let failure = fetched(&error);
    assert_eq!(failure.kind(), straumr_http::ErrorKind::Connect);
    assert!(failure.redirected());
    assert_eq!(error.tls(), None);
    no_place(&error, closed.address().port());
    // Nor is one whose server cannot prove who it is, whoever sent us there.
    let (https, _, _) = https_origin();
    let https = https.address();
    let secure = format!("https://localhost:{}/private-pac-token", https.port());
    let (_script, sent) = script_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: {secure}\r\nContent-Length: 0\r\n\r\n"
    ));
    for (url, redirected) in [(secure, false), (sent, true)] {
        let error = system(&url, PacFailure::NextSource)
            .lookup(&target)
            .unwrap_err();
        let failure = fetched(&error);
        assert_eq!(failure.kind(), straumr_http::ErrorKind::OriginCertificate);
        assert_eq!(failure.redirected(), redirected);
        // It is the server of the script, and not the origin of any request.
        let (peer, cause) = error.tls().unwrap();
        assert_eq!(peer, straumr_proxy::TlsPeer::PacServer);
        assert!(cause.certificate().is_some());
        no_place(&error, https.port());
        // The request that needed the script has it as a failure of the proxy.
        let c = client(ProxyConnector::new(system(&url, PacFailure::NextSource)));
        let error = c.send(Request::get("https://a.x/").unwrap()).err().unwrap();
        assert_eq!(error.kind(), straumr_http::ErrorKind::Proxy);
        assert_eq!(error.tls().unwrap().0, straumr_proxy::TlsPeer::PacServer);
    }
}
/// The policy is for the server that was named and for the one that a redirect names. What
/// the connector says of origins is not asked.
#[test]
fn a_script_from_a_server_that_the_application_trusts() {
    use std::sync::atomic::AtomicUsize;
    let target = Target::parse("https://a.x/").unwrap();
    let (config, policy) = identity(&[b"http/1.1"]);
    let fetches = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&fetches);
    let server = serve(move |s| {
        let server = straumr_tls::tls::Connection::server(&config);
        if let Ok(mut s) = straumr_proxy::TlsStream::new(s, server) {
            head_so_far(&mut s);
            count.fetch_add(1, SeqCst);
            let reply = ok("function FindProxyForURL() { return 'PROXY secure:1'; }");
            drop(s.write_all(reply.as_bytes()));
            drop(s.close());
        }
    });
    let server = server.address();
    let secure = format!("https://localhost:{}/proxy.pac", server.port());
    let (_script, sent) = script_server(format!(
        "HTTP/1.1 302 Found\r\nLocation: {secure}\r\nContent-Length: 0\r\n\r\n"
    ));
    let picks = |resolver: &Resolver| {
        let routes = resolver.lookup(&target).unwrap();
        assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "secure"));
    };
    for url in [&secure, &sent] {
        for plain in [Resolver::pac_url(url), system(url, PacFailure::NextSource)] {
            assert!(plain.lookup(&target).is_err());
            let before = fetches.load(SeqCst);
            let trusting = plain.with_pac_tls(policy.clone());
            assert!(trusting.validate().is_empty(), "{:?}", trusting.validate());
            // Once for all that share it, and never for the other one.
            picks(&trusting);
            picks(&trusting.clone());
            assert_eq!(fetches.load(SeqCst), before + 1);
            assert!(plain.lookup(&target).is_err());
        }
    }
    let connector = ProxyConnector::new(Resolver::pac_url(&secure));
    let origins = connector.clone().with_tls(policy.clone());
    assert!(origins.resolver().lookup(&target).is_err());
    picks(connector.with_pac_tls(policy).resolver());
}
/// A failure on this side is not remembered: the next lookup asks the policy again.
#[test]
fn a_policy_that_fails_is_asked_again() {
    use std::sync::atomic::AtomicUsize;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let policy = straumr_proxy::TlsPolicy::custom(move |name, _| {
        assert_eq!(name.to_string(), "localhost");
        count.fetch_add(1, SeqCst);
        Err(std::io::ErrorKind::NotFound.into())
    });
    let target = Target::parse("https://a.x/").unwrap();
    let resolver = Resolver::pac_url("https://localhost:1/proxy.pac").with_pac_tls(policy);
    for asked in 1..=2 {
        let error = resolver.lookup(&target).unwrap_err();
        assert_eq!(fetched(&error).kind(), straumr_http::ErrorKind::TlsSetup);
        assert_eq!(calls.load(SeqCst), asked);
    }
}
/// Resolvers that trust differently read the settings once, and go on sharing them when
/// they are read again.
#[test]
fn settings_are_shared_whoever_is_trusted() {
    use std::sync::atomic::AtomicUsize;
    let reads = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reads);
    let clock = straumr_test_support::HandClock::new();
    let one = Resolver::builder()
        .environment([("", ""); 0])
        .clock(clock.handle())
        .settings(straumr_proxy::SettingsSource::reader(move |_| {
            count.fetch_add(1, SeqCst);
            Ok(None)
        }))
        .build();
    let other = one.with_pac_tls(straumr_proxy::TlsPolicy::disabled());
    for expected in 1..=3 {
        for resolver in [&other, &one] {
            assert!(resolver.settings().unwrap().is_none());
            assert_eq!(reads.load(SeqCst), expected);
        }
        clock.advance(Duration::from_secs(60));
    }
}
/// The lease that a search begins with is asked for in the environment that was
/// pinned, also where the settings are the application's own.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn a_pinned_environment_reaches_the_lease() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = straumr_test_support::Scratch::new("pinned-lease");
    let program = scratch.path().join("nmcli");
    std::fs::write(
        &program,
        "#!/bin/sh\n[ -z \"$HOME\" ] && echo \"DHCP4.OPTION[1]:wpad = $LEASED\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = Target::parse("https://a.x/").unwrap();
    let resolver = |leased: &str| {
        let mut s = SystemRules::new(Origin::Application);
        s.discovery = straumr_proxy::Discovery::Search;
        Resolver::builder()
            .environment([("PATH", "/nowhere")])
            .settings(s)
            .helper_environment([
                ("PATH", scratch.path().to_str().unwrap()),
                ("LEASED", leased),
            ])
            .unwrap()
            .lookup_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)))
            .build()
    };
    let ask = |leased: &str| resolver(leased).lookup(&target);
    let (_script, leased) = script_server(ok(
        "function FindProxyForURL() { return 'PROXY leased:1'; }",
    ));
    let routes = ask(&leased).unwrap();
    assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "leased"));
    // The trust for scripts is that for a leased one too.
    let (secure, _, policy) = https_origin();
    let secure = secure.address();
    let secure = format!("https://localhost:{}/proxy.pac", secure.port());
    let kind = |resolver: Resolver| match resolver.lookup(&target).unwrap_err() {
        Error::PacLookup { cause, .. } => cause.http().map(straumr_http::Error::kind),
        other => panic!("{other:?}"),
    };
    let refused = Some(straumr_http::ErrorKind::OriginCertificate);
    assert_eq!(kind(resolver(&secure)), refused);
    // The server is let in now, and what it has is no script.
    assert_eq!(kind(resolver(&secure).with_pac_tls(policy)), None);
    let error = ask("file:///etc/hosts").unwrap_err();
    assert!(matches!(
        error,
        Error::PacLookup {
            discovery: straumr_proxy::PacDiscovery::Wpad(Some(
                straumr_proxy::WpadCandidate::Lease { index }
            )),
            ..
        } if index.get()==0
    ));
}
/// What the fetch of a script came to.
fn fetched(error: &Error) -> &straumr_http::Error {
    let Error::PacLookup { discovery, cause } = error else {
        panic!("{error:?}");
    };
    assert_eq!(*discovery, straumr_proxy::PacDiscovery::Named);
    assert!(matches!(**cause, straumr_proxy::PacFailureCause::Fetch(_)));
    cause.http().unwrap()
}
/// Neither the text nor any error of the chain says where the script is.
fn no_place(error: &Error, port: u16) {
    fn origins(error: &straumr_http::Error) {
        assert!(error.origin().is_none());
        error.lost_attempts().iter().for_each(origins);
    }
    let mut link: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(this) = link {
        let shown = format!("{this:?} {this}");
        for secret in ["private-pac-token", "localhost", &port.to_string()] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        if let Some(http) = this.downcast_ref::<straumr_http::Error>() {
            origins(http);
        }
        link = this.source();
    }
}
#[test]
fn pac_connection_closed_before_the_response() {
    let target = Target::parse("https://a.x/").unwrap();
    let (_script, url) = script_server(String::new());
    let routes = system(&url, PacFailure::NextSource)
        .lookup(&target)
        .unwrap();
    assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "manual"));

    let (_script, url) = script_server(String::new());
    assert!(matches!(
        system(&url, PacFailure::Error).lookup(&target),
        Err(Error::PacLookup { cause, .. }) if matches!(
            &*cause,
            straumr_proxy::PacFailureCause::Unreachable(
                straumr_proxy::PacUnreachable::Http(error)
            ) if error.kind() == straumr_http::ErrorKind::Truncated
        )
    ));

    let (_script, url) = script_server("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx".into());
    assert!(matches!(
        system(&url, PacFailure::NextSource).lookup(&target),
        Err(Error::PacLookup { cause, .. })
            if matches!(*cause, straumr_proxy::PacFailureCause::Fetch(_))
    ));
}
#[test]
fn scripts_from_files_and_text() {
    let target = Target::parse("https://a.x/").unwrap();
    let text = "function FindProxyForURL(u, h) { return 'SOCKS5 s:1; DIRECT'; }";
    let scratch = straumr_test_support::Scratch::new("pac");
    let path = scratch.path().join("proxy-test.pac");
    std::fs::write(&path, text).unwrap();
    for r in [
        Resolver::pac_script(text),
        Resolver::pac_url(&format!("file://{}", path.display())),
    ] {
        let routes = r.lookup(&target).unwrap();
        assert!(matches!(&routes[..], [Route::Proxy(p), Route::Direct]
                if p.to_string() == "socks5h://s:1"));
    }
    assert!(
        Resolver::pac_url("file:///no/such.pac")
            .lookup(&target)
            .is_err()
    );
}
