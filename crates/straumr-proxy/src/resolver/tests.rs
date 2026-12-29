use super::*;
use crate::Origin;
use std::sync::Mutex;

fn show(result: Result<Vec<Route>>) -> String {
    match result {
        Err(e) => format!("{e}"),
        Ok(routes) => routes
            .iter()
            .map(|r| match r {
                Route::Direct => "direct".into(),
                Route::Proxy(p) => p.to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
    }
}
fn env(vars: &[(&str, &str)], url: &str) -> String {
    let r = Resolver::builder()
        .environment(vars.iter().copied())
        .settings(SettingsSource::Disabled)
        .build();
    show(r.lookup(&Target::parse(url).unwrap()))
}
const BAD: &str = "invalid proxy environment variable HTTPS_PROXY";

#[test]
fn empty_first_copy_shadows_a_duplicate() {
    let vars = [
        ("HTTP_PROXY".into(), "".into()),
        ("HTTP_PROXY".into(), "p".into()),
    ];
    assert!(environment(&vars, false).proxies.is_empty());
}

fn environment(vars: &[(OsString, OsString)], ignore_case: bool) -> Table {
    let vars = hold_variables(vars.iter().cloned());
    let snapshot = EnvironmentSnapshot::new(vars, ignore_case);
    super::environment(&snapshot)
}

#[test]
fn discovery_environment_precedence() {
    let vars = [
        ("HTTP_PROXY".into(), "  ".into()),
        ("http_proxy".into(), "p".into()),
    ];
    assert_eq!(
        environment(&vars, false).proxies.http.expect_proxy().host(),
        "p"
    );
    let windows = [
        ("http_proxy".into(), "p".into()),
        ("Request_Method".into(), "".into()),
    ];
    assert!(environment(&windows, true).proxies.is_empty());
    assert!(!environment(&windows, false).proxies.is_empty());
}

#[test]
fn discovery_loopback_override_reaches_system_routes() {
    let mut settings = SystemSettings::new(Origin::Application);
    settings.proxies.http = ProxySlot::from(Proxy::parse("p").unwrap());
    let target = Target::new("http", "localhost", 80).unwrap();
    assert_eq!(show(settings.manual(&target)), "direct");
    assert!(Bypass::default().matches(&target));
    let explicit = Resolver::explicit(&ProxyConfig {
        http: "p".into(),
        ..ProxyConfig::default()
    })
    .unwrap();
    assert_eq!(show(explicit.lookup(&target)), "http://p:80");
    settings.bypass = Bypass::parse("<-loopback>;localhost:81", Dialect::WinInet);
    assert_eq!(show(settings.manual(&target)), "direct");
    let protected = Resolver::builder()
        .environment([("NO_PROXY", "")])
        .settings(settings.clone())
        .build();
    assert_eq!(show(protected.lookup(&target)), "direct");
    let resolver = Resolver::builder()
        .environment([("NO_PROXY", "<-loopback>")])
        .settings(settings)
        .build();
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let target = Target::new("http", host, 80).unwrap();
        assert_eq!(show(resolver.lookup(&target)), "http://p:80");
    }
    let listed = Target::new("http", "localhost", 81).unwrap();
    assert_eq!(show(resolver.lookup(&listed)), "direct");
}

#[test]
fn slot_projections() {
    let keys = RouteSlot::ALL;
    assert_eq!(
        keys.iter().map(|k| k.field()).collect::<Vec<_>>(),
        ["http", "https", "ftp", "fallback"]
    );
    assert_eq!(
        keys.iter().filter_map(|k| k.variable()).collect::<Vec<_>>(),
        ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
    );
    assert!(ProxyVariable::matched(RouteSlot::Http, "HTTP_PROXY_OVERSIZED").is_none());
    assert!(ProxyVariable::matched(RouteSlot::Ftp, "ALL_PROXY").is_none());
}

#[test]
fn variables() {
    for (vars, url, expected) in [
        (&[][..], "http://a.x/", "direct"),
        (&[("HTTP_PROXY", "p:1")], "http://a.x/", "http://p:1"),
        (&[("HTTP_PROXY", "p:1")], "ws://a.x/", "http://p:1"),
        (&[("HTTP_PROXY", "p:1")], "https://a.x/", "direct"),
        (&[("https_proxy", "p:1")], "wss://a.x/", "http://p:1"),
        (
            &[("ALL_PROXY", "socks5h://s"), ("HTTP_PROXY", "p:1")],
            "https://a.x/",
            "socks5h://s:1080",
        ),
        (
            &[("ALL_PROXY", "socks5h://s"), ("HTTP_PROXY", "p:1")],
            "http://a.x/",
            "http://p:1",
        ),
        (
            &[("ALL_PROXY", "socks://s")],
            "https://a.x/",
            "socks4://s:1080",
        ),
        // Uppercase first, and an empty value is no value. Windows names
        // are case-insensitive, so there the first spelling listed wins
        // (its own environment block cannot hold both).
        (
            &[("http_proxy", "low:1"), ("HTTP_PROXY", "up:1")],
            "http://a.x/",
            if cfg!(windows) {
                "http://low:1"
            } else {
                "http://up:1"
            },
        ),
        (
            &[("http_proxy", "low:1"), ("HTTP_PROXY", "")],
            "http://a.x/",
            "http://low:1",
        ),
        (&[("HTTP_PROXY", "  ")], "http://a.x/", "direct"),
        // A request header cannot choose the proxy of a CGI program. On
        // Windows `http_proxy` is the same variable as the header's, so
        // a CGI program there takes neither.
        (
            &[("HTTP_PROXY", "evil:1"), ("REQUEST_METHOD", "GET")],
            "http://a.x/",
            "direct",
        ),
        (
            &[
                ("HTTP_PROXY", "evil:1"),
                ("http_proxy", "ok:1"),
                ("REQUEST_METHOD", "GET"),
            ],
            "http://a.x/",
            if cfg!(windows) {
                "direct"
            } else {
                "http://ok:1"
            },
        ),
        (
            &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
            "https://b.a.x/",
            "direct",
        ),
        (
            &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
            "https://10.1.1.1/",
            "direct",
        ),
        (
            &[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.x,10.0.0.0/8")],
            "https://c.x/",
            "http://p:1",
        ),
        (&[("HTTP_PROXY", "p:1")], "http://127.0.0.1/", "direct"),
        // What cannot be read must not turn into a direct connection.
        (
            &[("HTTPS_PROXY", "u:p%@p"), ("ALL_PROXY", "q:1")],
            "https://a.x/",
            BAD,
        ),
        (&[("HTTPS_PROXY", "gopher://p:1")], "https://a.x/", BAD),
        (&[("HTTPS_PROXY", "http://p:bad")], "https://a.x/", BAD),
        (
            &[("HTTPS_PROXY", "http://p:bad"), ("ALL_PROXY", "q:1")],
            "https://a.x/",
            BAD,
        ),
        (&[("HTTPS_PROXY", "http://p:bad")], "http://a.x/", "direct"),
    ] {
        assert_eq!(env(vars, url), expected, "{vars:?} {url}");
    }
    let windows = [("Http_Proxy".into(), "p:1".into())];
    assert_eq!(
        environment(&windows, true)
            .proxies
            .http
            .expect_proxy()
            .host(),
        "p"
    );
    assert!(environment(&windows, false).proxies.is_empty());
}
#[test]
fn environment_validation_and_loopback_defaults() {
    let malformed = Resolver::builder()
        .environment([("HTTPS_PROXY", "bogus://proxy"), ("ALL_PROXY", "proxy:bad")])
        .settings(SettingsSource::Disabled)
        .build();
    assert_eq!(
        malformed
            .invalid_environment_variables()
            .collect::<Vec<_>>(),
        [
            ProxyVariable::new("HTTPS_PROXY"),
            ProxyVariable::new("ALL_PROXY")
        ]
    );

    let explicit = Resolver::explicit(&ProxyConfig {
        all: "proxy:80".into(),
        ..ProxyConfig::default()
    })
    .unwrap();
    for host in [
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "[::1]",
        "external.example",
    ] {
        let url = format!("http://{host}/");
        assert_eq!(
            env(&[("ALL_PROXY", "proxy:80")], &url),
            if host == "external.example" {
                "http://proxy:80"
            } else {
                "direct"
            }
        );
        assert_eq!(
            show(explicit.lookup(&Target::parse(&url).unwrap())),
            "http://proxy:80"
        );
    }
}

#[test]
fn a_short_deadline_is_only_shared_with_the_current_readers() {
    for error in [
        Error::LookupCapacity,
        Error::SettingsThread(std::io::ErrorKind::WouldBlock.into()),
        Error::Io(std::io::ErrorKind::OutOfMemory.into()),
        Error::ProxyTlsSetup(std::io::ErrorKind::NotFound.into()),
        Error::PacLookup {
            discovery: crate::PacDiscovery::Inline,
            cause: crate::PacFailureCause::Evaluate(crate::ScriptFailure::WorkerCapacity).into(),
        },
    ] {
        let nested = Error::SystemRead(error.into());
        for budget in [Budget::Shortened, Budget::Whole] {
            assert_eq!(cache_settings_error(&nested, budget), Retention::Retry);
        }
    }
    let late = Error::MacOsSettings(crate::NativeSettingsFailure::Deadline);
    assert_eq!(
        cache_settings_error(&late, Budget::Shortened),
        Retention::Retry
    );
    assert_eq!(cache_settings_error(&late, Budget::Whole), Retention::Keep);
    let start = || crate::WorkerFailure::Start(std::io::Error::other("thread"));
    for here in [
        Error::KdeSettings {
            root: None,
            cause: crate::FileFailure::Worker(start()),
        },
        Error::MacOsSettings(crate::NativeSettingsFailure::Worker(start())),
    ] {
        assert_eq!(cache_settings_error(&here, Budget::Whole), Retention::Retry);
    }
}

#[test]
fn a_busy_reader_does_not_poison_the_settings_cache() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let resolver = Resolver::builder()
        .environment([("", ""); 0])
        .settings(SettingsSource::reader(move |_| {
            if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                let full = crate::WorkerFailure::Capacity;
                return Err(Error::KdeSettings {
                    root: None,
                    cause: crate::FileFailure::Worker(full),
                });
            }
            Ok(None)
        }))
        .build();
    assert!(resolver.settings().is_err());
    assert!(resolver.settings().is_ok());
}

/// Reads that hang take all places. From then on a lookup fails without beginning anything
/// or waiting for them, however many there are, and nothing of that is remembered.
#[cfg(unix)]
#[test]
fn lookups_do_not_pile_up_behind_readers_that_hang() {
    use crate::{FileFailure as Failure, WorkerFailure, work::aside::aside};
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    };
    const PLACES: usize = 3;
    static READERS: async_lock::Semaphore = async_lock::Semaphore::new(PLACES);
    let clock = straumr_test_support::HandClock::new();
    let begun = Arc::new(AtomicUsize::new(0));
    let (release, hold) = mpsc::channel::<()>();
    let hold = Arc::new(Mutex::new(hold));
    let build = || {
        let (time, begun, hold) = (Arc::clone(&clock), Arc::clone(&begun), Arc::clone(&hold));
        Resolver::builder()
            .environment([("", ""); 0])
            .clock(clock.handle())
            .settings(SettingsSource::reader(move |end| {
                let (time, begun, hold) =
                    (Arc::clone(&time), Arc::clone(&begun), Arc::clone(&hold));
                let read = aside(end, &READERS, move |_slot| {
                    if begun.fetch_add(1, SeqCst) < PLACES {
                        time.advance(crate::tuning::LOOKUP_TIMEOUT);
                        // The rest is let go at the end of the test.
                        let _released = hold.lock().unwrap().recv();
                    }
                });
                match read {
                    Ok(()) => Ok(None),
                    Err(why) => Err(Error::KdeSettings {
                        root: None,
                        cause: why.into(),
                    }),
                }
            }))
            .build()
    };
    let resolvers = [build(), build()];
    let target = Target::parse("http://far.x/").unwrap();
    let failure = |resolver: &Resolver| match resolver.lookup(&target) {
        Err(Error::SystemRead(why)) => why,
        other => panic!("{other:?}"),
    };
    for hung in 1..=PLACES {
        for _ in 0..5 {
            let why = failure(&resolvers[0]);
            assert!(matches!(
                *why,
                Error::KdeSettings {
                    cause: Failure::Deadline,
                    ..
                }
            ));
            assert_eq!(begun.load(SeqCst), hung);
        }
        clock.advance(crate::tuning::SETTINGS_FAILURE_TTL);
    }
    // The clock stands still, so none of these has waited for its time to run out.
    std::thread::scope(|scope| {
        for resolver in resolvers.iter().cycle().take(40) {
            scope.spawn(|| {
                let why = failure(resolver);
                let Error::KdeSettings {
                    cause: Failure::Worker(why),
                    ..
                } = &*why
                else {
                    panic!("{why:?}");
                };
                assert!(matches!(why, WorkerFailure::Capacity));
            });
        }
    });
    assert_eq!(begun.load(SeqCst), PLACES);
    // One place is enough for everybody.
    release.send(()).unwrap();
    straumr_test_support::eventually("a free place", || READERS.try_acquire().is_some());
    for resolver in &resolvers {
        assert_eq!(resolver.lookup(&target).unwrap(), [Route::Direct]);
    }
    assert_eq!(begun.load(SeqCst), PLACES + resolvers.len());
}

#[test]
fn system_read_failure_is_shared_and_expires() {
    let clock = straumr_test_support::HandClock::new();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let (ready, wait) = std::sync::mpsc::sync_channel(0);
    let (release, proceed) = std::sync::mpsc::sync_channel(0);
    let proceed = Mutex::new(proceed);
    let own = clock.handle();
    let resolver = Resolver::builder()
        .environment([("", ""); 0])
        .clock(Arc::clone(&own))
        .settings(SettingsSource::reader(move |end| {
            assert!(Arc::ptr_eq(end.clock(), &own));
            let result = if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                ready.send(()).unwrap();
                proceed.lock().unwrap().recv().unwrap();
                Err(Error::Invalid(crate::InvalidInput::ProxyHost))
            } else {
                Ok(None)
            };
            assert_eq!(end.left(), crate::tuning::LOOKUP_TIMEOUT);
            result
        }))
        .build();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| resolver.settings());
        wait.recv().unwrap();
        let second = scope.spawn(|| resolver.settings());
        release.send(()).unwrap();
        let Err(Error::SystemRead(first)) = first.join().unwrap() else {
            panic!("first read should fail")
        };
        let Err(Error::SystemRead(second)) = second.join().unwrap() else {
            panic!("second read should fail")
        };
        assert!(Arc::ptr_eq(&first, &second));
    });
    clock.advance(crate::tuning::SETTINGS_FAILURE_TTL);
    assert!(resolver.settings().unwrap().is_none());
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// Everyone who joined a read gets its result, also when nothing is kept.
/// A route that needs no read is given meanwhile, on the same resolver.
#[test]
fn a_read_is_shared_and_only_what_needs_it_waits() {
    use futures_lite::future::poll_once;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let hold = Mutex::new(hold);
    let resolver = Resolver::builder()
        .environment([("NO_PROXY", "near.example")])
        .refresh(Duration::ZERO)
        .settings(SettingsSource::reader(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hold.lock().unwrap().recv().unwrap();
            Ok(None)
        }))
        .build();
    let target = |host| Target::parse(&format!("http://{host}/")).unwrap();
    let (far, near) = (target("far.example"), target("near.example"));
    block_on(async {
        let mut waiting: Vec<_> = (0..20)
            .map(|_| Box::pin(resolver.lookup_async(&far)))
            .collect();
        for lookup in &mut waiting {
            assert!(poll_once(lookup).await.is_none());
        }
        let direct = poll_once(resolver.lookup_async(&near)).await.unwrap();
        assert_eq!(show(direct), "direct");
        release.send(()).unwrap();
        for lookup in waiting {
            assert_eq!(show(lookup.await), "direct");
        }
    });
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// The settings that name a script arrive after the caller has gone. They
/// are kept, and the script is not asked for that caller.
#[cfg(feature = "pac")]
#[test]
fn an_abandoned_read_does_not_go_on_to_the_script() {
    use futures_lite::future::poll_once;
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let hold = Mutex::new(hold);
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let resolver = Resolver::builder()
        .environment([("", ""); 0])
        .settings(SettingsSource::reader(move |_| {
            entered_tx.send(()).unwrap();
            hold.lock().unwrap().recv().unwrap();
            let mut s = SystemSettings::new(Origin::Application);
            s.pac = Some(PacSource::Text(
                "var n = 0; function FindProxyForURL(u, h) { return 'PROXY p:' + ++n; }".into(),
            ));
            Ok(Some(s))
        }))
        .build();
    let target = Target::parse("http://far.example/").unwrap();
    block_on(async {
        let mut lookups: Vec<_> = (0..5)
            .map(|_| Box::pin(resolver.lookup_async(&target)))
            .collect();
        for lookup in &mut lookups {
            assert!(poll_once(lookup).await.is_none());
        }
        entered.recv().unwrap();
        drop(lookups);
        release.send(()).unwrap();
        assert_eq!(show(resolver.lookup_async(&target).await), "http://p:1");
    });
    assert!(entered.try_recv().is_err(), "the settings were read again");
}

/// What is said of the engine holds when it is asked.
#[cfg(feature = "http-connector")]
#[test]
fn an_engine_is_missing_only_where_there_is_none() {
    let target = Target::parse("http://a.x/").unwrap();
    let routes = Resolver::pac_url("file:///no/such.pac").lookup(&target);
    let missing = matches!(routes, Err(Error::MissingEngine));
    assert_eq!(
        missing,
        !cfg!(any(windows, target_os = "macos", feature = "pac"))
    );
}

/// Paths are told apart only where a script could be asked about them.
#[cfg(feature = "http-connector")]
#[test]
fn only_a_script_makes_the_route_depend_on_the_path() {
    let build = |change: &dyn Fn(ResolverBuilder) -> ResolverBuilder| {
        change(Resolver::builder().environment([("NO_PROXY", "near.x")])).build()
    };
    let given = |change: &dyn Fn(&mut SystemSettings)| {
        let mut s = SystemSettings::new(Origin::Application);
        s.proxies.http = ProxySlot::from(Proxy::parse("p").unwrap());
        change(&mut s);
        build(&|b| b.settings(s.clone()))
    };
    let explicit = ProxyConfig {
        all: "p:1".into(),
        ..ProxyConfig::default()
    };
    // Whether a script can be asked, and whether `NO_PROXY` and loopback
    // come before it.
    for (case, resolver, script, bypass) in [
        ("direct", Resolver::direct(), false, false),
        (
            "explicit",
            Resolver::explicit(&explicit).unwrap(),
            false,
            false,
        ),
        (
            "no system",
            build(&|b| b.settings(SettingsSource::Disabled)),
            false,
            false,
        ),
        (
            "variables",
            Resolver::builder()
                .environment([("HTTP_PROXY", "p:1")])
                .build(),
            false,
            false,
        ),
        ("manual", given(&|_| ()), false, false),
        ("system", build(&|b| b), true, true),
        // Whatever it says now, it can name a script the next time.
        (
            "reader",
            build(&|b| b.settings(SettingsSource::reader(|_| Ok(None)))),
            true,
            true,
        ),
        ("discovery", given(&|s| s.auto_detect = true), true, true),
        (
            "named",
            given(&|s| s.pac = Some(PacSource::Location("http://w/p".into()))),
            true,
            true,
        ),
        ("url", Resolver::pac_url("http://w/p"), true, false),
        (
            "text",
            Resolver::pac_script(""),
            cfg!(any(target_os = "macos", feature = "pac")),
            false,
        ),
        (
            "unreadable",
            given(&|s| s.pac = Some(PacSource::Unreadable)),
            false,
            true,
        ),
    ] {
        let ask = |url| resolver.path_dependent(&url::Url::parse(url).unwrap());
        let script = script && cfg!(any(windows, target_os = "macos", feature = "pac"));
        // An engine is given the path of these two.
        assert_eq!(ask("HTTP://far.x/a"), script, "{case}");
        assert_eq!(ask("ws://far.x/a"), script, "{case}");
        for url in ["http://near.x/a", "http://localhost/a", "http://[::1]/a"] {
            assert_eq!(ask(url), script && !bypass, "{case} {url}");
        }
        for url in ["https://far.x/a", "wss://far.x/a", "imap://far.x:143/a"] {
            assert!(!ask(url), "{case} {url}");
        }
    }
}

#[test]
fn explicit_config() {
    let config = ProxyConfig {
        https: "http://u:p@p:1".into(),
        no_proxy: "in.x,10.0.0.0/33".into(),
        ..Default::default()
    };
    assert!(!format!("{config:?}").contains('@'));
    let r = Resolver::explicit(&config).unwrap();
    assert_eq!(
        r.skipped_bypass_entries()
            .iter()
            .map(crate::SkippedBypass::text)
            .collect::<Vec<_>>(),
        ["10.0.0.0/33"]
    );
    let go = |r: &Resolver, u| show(r.lookup(&Target::parse(u).unwrap()));
    assert_eq!(go(&r, "https://a.x/"), "http://p:1");
    assert_eq!(go(&r, "https://b.in.x/"), "direct");
    assert_eq!(go(&r, "http://a.x/"), "direct");
    assert_eq!(go(&r, "https://127.0.0.1/"), "http://p:1");
    let none = Resolver::explicit(&ProxyConfig::default()).unwrap();
    assert_eq!(go(&none, "https://a.x/"), "direct");
    let bad = ProxyConfig {
        http: "nope://p".into(),
        ..Default::default()
    };
    let error = Resolver::explicit(&bad).unwrap_err();
    assert_eq!(error.field, RouteSlot::Http);
    let source = std::error::Error::source(&error).unwrap().to_string();
    assert!(!error.to_string().contains(&source));
    assert!(!error.to_string().contains("nope"));
    assert_eq!(r.skipped_bypass_source(), Some(ProxyBypassList::Config));
    assert_eq!(none.skipped_bypass_source(), None);
}
#[test]
fn unreadable_environment_slot_identifies_the_selected_variable() {
    let vars = [
        ("REQUEST_METHOD".into(), "GET".into()),
        ("HTTP_PROXY".into(), "ignored".into()),
        ("http_proxy".into(), "bad:port".into()),
    ];
    let selected = |slot: ProxySlot| {
        let ProxySlot::Invalid(crate::SlotFailure::Variable(p)) = slot else {
            panic!()
        };
        p.variable
    };
    let mixed = [("Https_Proxy".into(), "bad:port".into())];
    assert_eq!(
        selected(environment(&mixed, true).proxies.https).name(),
        "Https_Proxy"
    );
    let selected = selected(environment(&vars, false).proxies.http);
    assert_eq!(selected.name(), "http_proxy");
    assert_eq!(format!("{selected:?}"), "ProxyVariable(http_proxy)");
    let env = Resolver::builder()
        .environment([("HTTP_PROXY", "bad:port"), ("ALL_PROXY", "fallback:81")])
        .build();
    for scheme in ["http", "ws"] {
        let target = Target::new(scheme, "a.x", 81).unwrap();
        assert!(matches!(
            env.lookup(&target),
            Err(Error::InvalidEnvironment(key)) if key.variable.name() == "HTTP_PROXY"
        ));
    }
    for scheme in ["https", "wss", "imap"] {
        let target = Target::new(scheme, "a.x", 81).unwrap();
        assert_eq!(show(env.lookup(&target)), "http://fallback:81");
    }
}

#[test]
fn unreadable_system_slot_identifies_the_settings_source() {
    let mut settings = SystemSettings::new(Origin::Application);
    settings.proxies.http = ProxySlot::Invalid(crate::SlotFailure::Malformed);
    settings.proxies.fallback = ProxySlot::from(Proxy::parse("fallback:81").unwrap());
    let system = Resolver::builder()
        .environment([("", ""); 0])
        .settings(settings)
        .build();
    for scheme in ["http", "ws"] {
        let target = Target::new(scheme, "a.x", 81).unwrap();
        assert!(matches!(
            system.lookup(&target),
            Err(Error::InvalidSystemSettings(crate::SystemProblem {
                origin: Origin::Application,
                ..
            }))
        ));
    }
    for scheme in ["https", "wss", "imap"] {
        let target = Target::new(scheme, "a.x", 81).unwrap();
        assert_eq!(show(system.lookup(&target)), "http://fallback:81");
    }
}

#[test]
fn proxy_login_keys_ignore_a_single_dns_root_label() {
    let dotted = Proxy::parse("http://SYS.:80").unwrap();
    let plain = Proxy::parse("http://sys:80").unwrap();
    assert_eq!(dotted.host(), plain.host());
    let routes = Resolver::builder()
        .environment([("ALL_PROXY", "http://sys.:80")])
        .login(Proxy::parse("http://u:p@sys:80").unwrap())
        .unwrap()
        .build()
        .lookup(&Target::parse("https://example.test/").unwrap())
        .unwrap();
    assert!(matches!(&routes[0], Route::Proxy(p) if p.has_credentials()));
}

#[test]
fn system_settings_come_after_the_environment() {
    let mut s = SystemSettings::new(Origin::Application);
    s.proxies.https = ProxySlot::from(Proxy::parse("http://sys:1").unwrap());
    let build = |vars: &[(&str, &str)]| {
        Resolver::builder()
            .environment(vars.iter().copied())
            .settings(s.clone())
            .login(Proxy::parse("http://u:p@sys:1").unwrap())
            .unwrap()
            .login(Proxy::parse("https://u:p@p:1").unwrap())
            .unwrap()
            .build()
    };
    let target = Target::parse("https://a.x/").unwrap();
    let routes = build(&[]).lookup(&target).unwrap();
    assert!(matches!(&routes[0], Route::Proxy(p) if p.has_credentials()));
    // NO_PROXY covers the system's proxies too.
    let r = build(&[("NO_PROXY", "a.x,10.0.0.0/33")]);
    assert_eq!(
        r.skipped_bypass_entries()
            .iter()
            .map(crate::SkippedBypass::text)
            .collect::<Vec<_>>(),
        ["10.0.0.0/33"]
    );
    assert_eq!(
        r.skipped_bypass_source(),
        Some(ProxyBypassList::Environment)
    );
    assert_eq!(show(r.lookup(&target)), "direct");
    // Any proxy variable makes the environment decide alone.
    let r = build(&[("HTTP_PROXY", "p:1")]);
    assert_eq!(show(r.lookup(&target)), "direct");
    let r = build(&[("ALL_PROXY", "p:1")]);
    let routes = r.lookup(&target).unwrap();
    assert!(matches!(&routes[0], Route::Proxy(p) if !p.has_credentials()));
}
/// Only a search that found nothing goes on to the named script, the manual
/// proxies and a direct route. One that failed reaches none of them,
/// whatever is to happen when the named script cannot be reached.
#[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
#[test]
fn a_failed_discovery_has_no_successor() {
    use crate::{PacDiscovery, PacFailureCause, WpadFailure};
    const TEXT: &str = "function FindProxyForURL(u, h) { return 'PROXY named:1'; }";
    let target = Target::parse("https://a.x/").unwrap();
    for policy in [PacFailure::NextSource, PacFailure::Error] {
        for (named, manual, next) in [
            (true, true, "http://named:1"),
            (false, true, "http://manual:1"),
            (false, false, "direct"),
        ] {
            let mut s = SystemSettings::new(Origin::Application);
            s.auto_detect = true;
            s.pac = named.then(|| PacSource::Text(TEXT.into()));
            if manual {
                s.proxies.https = ProxySlot::from(Proxy::parse("manual:1").unwrap());
            }
            for failed in [false, true] {
                let failure = failed.then(|| {
                    let why = crate::SettingsProgramFailure::InvalidUtf8;
                    PacFailureCause::Discovery(WpadFailure::Lease(why))
                });
                let resolver = Resolver::builder()
                    .environment([("", ""); 0])
                    .settings(s.clone())
                    .pac_failure(policy)
                    .build();
                resolver.0.engine.as_ref().unwrap().searched(failure);
                let routes = resolver.lookup(&target);
                if failed {
                    assert!(matches!(
                        routes,
                        Err(Error::PacLookup { discovery: PacDiscovery::Wpad(None), cause })
                            if matches!(
                                *cause,
                                PacFailureCause::Discovery(WpadFailure::Lease(_))
                            )
                    ));
                } else {
                    assert_eq!(show(routes), next);
                }
            }
        }
    }
}
#[cfg(all(unix, not(target_os = "macos"), not(feature = "pac")))]
#[test]
fn a_script_without_an_engine() {
    let mut s = SystemSettings::new(Origin::Application);
    s.auto_detect = true;
    let target = Target::parse("https://a.x/").unwrap();
    let ask = |s: &SystemSettings| {
        Resolver::builder()
            .environment([("", ""); 0])
            .settings(s.clone())
            .build()
            .lookup(&target)
    };
    assert_eq!(show(ask(&s)), "direct");
    s.pac = Some(PacSource::Location("http://pac.x/p".into()));
    assert!(matches!(ask(&s), Err(Error::MissingEngine)));
}

#[test]
fn direct_routes_need_no_pac_engine() {
    assert!(Resolver::direct().0.engine.is_none());
}

/// The same selection used to dispatch a lookup determines which knobs can
/// affect it. Exercise platforms absent from this binary too.
#[test]
fn script_backends_and_the_options_they_use() {
    use Backend::{CfNetwork, Missing, Portable, WinHttp};
    use ScriptKind::{Detect, Location, Text};
    for (apple, windows, pac, expected) in [
        (false, false, false, [Missing; 3]),
        (false, false, true, [Portable; 3]),
        (false, true, false, [Missing, WinHttp, WinHttp]),
        (false, true, true, [Portable, WinHttp, WinHttp]),
        (true, false, false, [CfNetwork; 3]),
        (true, false, true, [CfNetwork; 3]),
    ] {
        for (kind, want) in [Text, Location, Detect].into_iter().zip(expected) {
            let backend = kind.select(apple, windows, pac);
            assert!(backend == want);
            for web in [false, true] {
                for system in [false, true] {
                    let mut plan = Scripts::default();
                    plan.add_backend(kind, web, system, backend);
                    assert_eq!(plan.runs, want != Missing);
                    assert_eq!(plan.missing, want == Missing);
                    assert_eq!(plan.portable, want == Portable);
                    assert_eq!(plan.web, want == Portable && web);
                    assert_eq!(plan.helpers, want == Portable && kind == Detect);
                    assert_eq!(plan.auto_logon, want == WinHttp);
                    assert_eq!(
                        plan.fallback,
                        system
                            && kind == Location
                            && (matches!(want, CfNetwork | WinHttp) || want == Portable && web)
                    );
                }
            }
        }
    }
}
