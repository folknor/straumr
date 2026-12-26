//! One process-wide observer. Each operation has one terminal event at its own layer.
#![cfg(feature = "http-connector")]
mod support;
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};
use straumr_diagnostics::{Event, ProxyLookupFailure as Cause, set_observer};
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route, Target};
use support::{head, serve};

#[test]
fn failures_before_and_after_route_attempts() {
    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    set_observer(|event| {
        if matches!(
            event,
            Event::ProxyLookupFailed { .. }
                | Event::ProxyHelperFailed { .. }
                | Event::ProxyHelperMissing { .. }
                | Event::ProxyPacShortage { .. }
                | Event::ProxyRouteFailed { .. }
                | Event::ProxyForward407 { .. }
                | Event::ProxyOriginTlsFailed { .. }
        ) {
            EVENTS.lock().unwrap().push(event);
        }
    })
    .unwrap();
    let one = |expected| assert_eq!(std::mem::take(&mut *EVENTS.lock().unwrap()), [expected]);
    let target = Target::parse("https://example.test").unwrap();
    let r = Resolver::builder()
        .environment([("HTTPS_PROXY", "secret:bad")])
        .build();
    assert!(ProxyConnector::new(r).connect_blocking(&target).is_err());
    one(Event::ProxyLookupFailed {
        cause: Cause::InvalidEnvironment,
    });
    assert!(
        ProxyConnector::new(Resolver::direct())
            .with_timeout(Duration::ZERO)
            .connect_blocking(&target)
            .is_err()
    );
    one(Event::ProxyLookupFailed {
        cause: Cause::Timeout {
            caller: false,
            shared_out: false,
            routes_known: false,
        },
    });
    let client = |connector| {
        BlockingClient::new(Config {
            connector: Arc::new(connector),
            ..Config::default()
        })
    };
    let failed_read = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(straumr_proxy::SettingsSource::reader(|_| {
            Err(straumr_proxy::Error::Closed)
        }))
        .build();
    let routes = ProxyConnector::new(failed_read);
    for _ in 0..2 {
        assert!(routes.connect_blocking(&target).is_err());
        one(Event::ProxyLookupFailed {
            cause: Cause::SettingsRead,
        });
    }
    #[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
    {
        let failed_script = Resolver::pac_script("function FindProxyForURL() { throw 'private'; }");
        assert!(
            ProxyConnector::new(failed_script)
                .connect_blocking(&target)
                .is_err()
        );
        one(Event::ProxyLookupFailed {
            cause: Cause::PacEvaluation,
        });
    }
    #[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
    shortages_of_a_script(&target, || std::mem::take(&mut *EVENTS.lock().unwrap()));
    #[cfg(all(unix, not(target_os = "macos")))]
    helpers_without_an_answer(&target, || std::mem::take(&mut *EVENTS.lock().unwrap()));
    let policy = straumr_proxy::TlsPolicy::custom(|_, _| Err(std::io::Error::other("private")));
    let c = client(HttpConnector::new(
        ProxyConnector::new(Resolver::direct()).with_origin_tls(policy),
    ));
    assert!(c.send(Request::get("https://localhost/").unwrap()).is_err());
    one(Event::ProxyOriginTlsFailed {
        setup: true,
        timeout: false,
    });
    let origin = serve(|_| {});
    let c = client(HttpConnector::new(ProxyConnector::new(Resolver::direct())));
    assert!(
        c.send(Request::get(&format!("https://{origin}/")).unwrap())
            .is_err()
    );
    one(Event::ProxyOriginTlsFailed {
        setup: false,
        timeout: false,
    });
    let proxy = serve(|mut peer| {
        head(&mut peer);
        peer.write_all(b"HTTP/1.1 407 Login\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    for (login, rejected) in [("", false), ("u:p@", true)] {
        let p = Proxy::parse(&format!("http://{login}{proxy}")).unwrap();
        let routes = ProxyConnector::new(Resolver::routes(vec![Route::Proxy(p.clone())]));
        let c = client(
            HttpConnector::new(routes.clone())
                .forward_http()
                .refusals_as_responses(),
        );
        let response = c
            .send(Request::get("http://example.invalid/").unwrap())
            .unwrap();
        assert_eq!(response.status, 407);
        one(Event::ProxyForward407 {
            complete: true,
            rejected,
        });
        assert_eq!(routes.refusal_count(), usize::from(rejected));
        assert_eq!(routes.clone().clear_refusal(&p), rejected);
        assert_eq!(routes.refusal_count(), 0);
    }
}

/// A script that catches what it is refused gives routes, and one that does not fails. Both
/// are told of, each load and each question by itself.
#[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
fn shortages_of_a_script(target: &Target, events: impl Fn() -> Vec<Event>) {
    use straumr_diagnostics::ProxyPacShortage::WorkLimit;
    let short = |loading| Event::ProxyPacShortage {
        loading,
        cause: WorkLimit,
    };
    let script = |load: &str, call: &str| {
        Resolver::pac_script(&format!(
            "function costly() {{ shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*'); }}
             function tried() {{ for (var i = 0; i < 2; i++) try {{ costly(); }} catch (e) {{}} }}
             {load}
             function FindProxyForURL() {{ {call} return 'DIRECT'; }}"
        ))
    };
    let resolver = script("tried();", "tried();");
    assert_eq!(resolver.lookup(target).unwrap(), [Route::Direct]);
    assert_eq!(events(), [short(true), short(false)]);
    assert_eq!(resolver.lookup(target).unwrap(), [Route::Direct]);
    assert_eq!(events(), [short(false)]);
    assert!(script("", "costly();").lookup(target).is_err());
    assert_eq!(events(), [short(false)]);
    assert!(script("costly();", "").lookup(target).is_err());
    assert_eq!(events(), [short(true)]);
}

/// The settings are read as if the programs had nothing to say, and only this tells.
#[cfg(all(unix, not(target_os = "macos")))]
fn helpers_without_an_answer(target: &Target, events: impl Fn() -> Vec<Event>) {
    use std::os::unix::fs::PermissionsExt;
    use straumr_diagnostics::ProxyHelperQuery::{GnomeSettings, NetworkManagerSettings};
    let scratch = straumr_test_support::Scratch::new("helpers");
    let install = |name: &str, script: &str| {
        let program = scratch.path().join(name);
        std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let read = || {
        let path = scratch.path().to_str().unwrap();
        let resolver = Resolver::builder()
            .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
            .helper_environment([("PATH", path)])
            .unwrap()
            .lookup_timeout(Duration::from_secs(20))
            .build();
        assert_eq!(resolver.lookup(target).unwrap(), [Route::Direct]);
        events()
    };
    let failed = |query, code| Event::ProxyHelperFailed { query, code };
    let missing = |query| Event::ProxyHelperMissing { query };
    assert_eq!(
        read(),
        [missing(GnomeSettings), missing(NetworkManagerSettings)]
    );
    install("gsettings", "exit 1");
    install("nmcli", "exit 8");
    assert_eq!(
        read(),
        [failed(GnomeSettings, 1), failed(NetworkManagerSettings, 8)]
    );
    // It is asked again after the first time, which nobody has to know.
    install("gsettings", "exit 0");
    install(
        "nmcli",
        "case \"$*\" in *--active) echo gone ;; *) exit 10 ;; esac",
    );
    assert_eq!(read(), [failed(NetworkManagerSettings, 10)]);
}
