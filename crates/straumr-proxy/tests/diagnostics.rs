//! One process-wide observer. Each operation has one terminal event at its own layer.
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
use straumr_base::ids::{ClientConnection, ClientPurpose};
use straumr_diagnostics::set_observer;
use straumr_http::model::{HttpDialStage, HttpFailure};
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::model::{
    ProxyBypassList, ProxyLookupFailure as Cause, ProxyOriginTlsFailure, ProxyRoute,
    ProxyRouteFailure, ProxyScheme, ProxySettingsFailure, ProxySettingsNews, ProxySettingsOrigin,
};
use straumr_proxy::telemetry::Event;
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route, Target};
use straumr_test_events::process_events;
use straumr_test_host::Peer;
use straumr_test_proxy::serve;
use straumr_test_tls::head_so_far;
use straumr_test_wait::patience;
use straumr_tls::model::{TlsCause, TlsFailure};

// The observer stands for an application logger, which may make a synchronous lookup from an
// event. That is the one thing it may have straumr do.
#[cfg(all(unix, not(target_os = "macos")))]
mod reentry {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use straumr_test_wait::{patience, watched};

    static NEXT: Mutex<Option<Resolver>> = Mutex::new(None);
    static DIRECT: AtomicBool = AtomicBool::new(false);
    static ANSWERED: AtomicBool = AtomicBool::new(false);

    pub fn observe(event: &straumr_diagnostics::Event) {
        #[cfg(feature = "pac")]
        if matches!(event.get(), Some(Event::ProxyPacWorkerQuarantined { .. })) {
            ask_the_script();
        }
        if matches!(
            event.get(),
            Some(
                Event::ProxyHelperMissing { .. }
                    | Event::ProxyHelperFailed { .. }
                    | Event::ProxyPacShortage { loading: true, .. }
            )
        ) || matches!(
            event.get(),
            Some(straumr_http::telemetry::Event::HttpRedirect { .. })
        ) || matches!(
            event.get(),
            Some(straumr_host::telemetry::Event::ThreadStartFailed {
                role: straumr_host::ThreadRole::Aside,
                ..
            })
        ) {
            let resolver = NEXT.lock().unwrap().take();
            if let Some(resolver) = resolver {
                let answer = resolver.lookup(&Target::parse("https://logger.test").unwrap());
                DIRECT.store(matches!(answer.as_deref(), Ok([Route::Direct])), SeqCst);
                ANSWERED.store(true, SeqCst);
            }
        }
    }

    /// Without a guard of its own, for a process that has no thread to give. The logger gets
    /// an answer too, whatever that is.
    #[cfg(feature = "pac")]
    pub fn ask(resolver: &Resolver, target: &Target) -> Option<Vec<Route>> {
        *NEXT.lock().unwrap() = Some(resolver.clone());
        let routes = resolver.lookup(target).ok();
        assert!(ANSWERED.swap(false, SeqCst), "the logger was not told");
        routes
    }

    #[cfg(feature = "pac")]
    static SCRIPT: Mutex<Option<std::sync::Arc<straumr_proxy::PacScript>>> = Mutex::new(None);

    /// A script that keeps silent. Whoever is told that it is set aside asks it again.
    #[cfg(feature = "pac")]
    pub fn check_a_silent_script(target: &Target) {
        use straumr_proxy::{LookupError as Error, PacScript, PacScriptTuning, ScriptFailure};
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let hold = Mutex::new(hold);
        let script = PacScript::with_runtime(
            "function FindProxyForURL() { Date.now(); return 'DIRECT'; }",
            straumr_base::time::Timeout::After(Duration::from_secs(1)),
            straumr_base::Shared::new(Arc::new(straumr_http::SystemClock)),
            {
                let mut tuning = PacScriptTuning::default();
                tuning.inputs = straumr_proxy::PacInputs::default().dates(
                    move || {
                        let _released = hold.lock().unwrap().recv();
                        0
                    },
                    |_| 0,
                );
                tuning
            },
        );
        let script = Arc::new(script.unwrap());
        *SCRIPT.lock().unwrap() = Some(Arc::clone(&script));
        let target = target.clone();
        let answer = watched(patience(), move || script.find_proxy(&target));
        assert!(matches!(
            answer,
            Err(Error::Script(ScriptFailure::NoAnswer))
        ));
        assert!(SET_ASIDE.swap(false, SeqCst), "the logger got no answer");
        drop(release);
    }
    #[cfg(feature = "pac")]
    static SET_ASIDE: AtomicBool = AtomicBool::new(false);
    #[cfg(feature = "pac")]
    fn ask_the_script() {
        use straumr_proxy::{LookupError as Error, ScriptFailure};
        let script = SCRIPT.lock().unwrap().take();
        if let Some(script) = script {
            let answer = script.find_proxy(&Target::parse("https://logger.test").unwrap());
            let set_aside = matches!(answer, Err(Error::Script(ScriptFailure::Quarantined)));
            SET_ASIDE.store(set_aside, SeqCst);
        }
    }

    pub fn check(resolver: Resolver, target: &Target) {
        *NEXT.lock().unwrap() = Some(resolver.clone());
        let target = target.clone();
        let routes = watched(patience(), move || resolver.lookup(&target)).unwrap();
        assert_eq!(routes, [Route::Direct]);
        assert!(DIRECT.swap(false, SeqCst));
    }
}

straumr_test_wait::isolated_test!(
    failures_before_and_after_route_attempts,
    run_failures_before_and_after_route_attempts
);

fn run_failures_before_and_after_route_attempts() {
    let _capture = process_events::responding(
        |event| {
            matches!(
                event.get(),
                Some(
                    Event::ProxyLookupFailed { .. }
                        | Event::ProxyHelperFailed { .. }
                        | Event::ProxyHelperMissing { .. }
                        | Event::ProxyPacShortage { .. }
                        | Event::ProxyRouteFailed { .. }
                        | Event::ProxyForward407 { .. }
                        | Event::ProxyOriginTlsFailed { .. }
                        | Event::ProxyAnsweredAgain { .. }
                        | Event::ProxyBypassEntrySkipped { .. }
                        | Event::ProxyFailedOver { .. }
                        | Event::ProxyMarkedDown { .. }
                        | Event::ProxySettingsRead { .. }
                        | Event::ProxySettingsReadFailed { .. }
                        | Event::ProxySilentForTarget { .. }
                )
            ) || matches!(
                event.get(),
                Some(straumr_http::telemetry::Event::HttpDialFailed { .. })
            )
        },
        |_event| {
            #[cfg(all(unix, not(target_os = "macos")))]
            reentry::observe(&_event);
        },
    );
    let one = |expected| assert_eq!(process_events::drain(), [expected]);
    // Of the only one that is told of.
    let connection = || process_events::snapshot()[0].client_connection().unwrap();
    let target = Target::parse("https://example.test").unwrap();
    let r = Resolver::builder()
        .environment([("HTTPS_PROXY", "secret:bad")])
        .build();
    assert!(ProxyConnector::new(r).connect_blocking(&target).is_err());
    one(Event::ProxyLookupFailed {
        connection: Some(connection()),
        cause: Cause::InvalidEnvironment,
    });
    assert!(
        ProxyConnector::new(Resolver::direct())
            .with_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
            .connect_blocking(&target)
            .is_err()
    );
    one(Event::ProxyLookupFailed {
        connection: Some(connection()),
        cause: Cause::Timeout(straumr_proxy::TimeLimit::Connector),
    });
    let client = |connector| {
        BlockingClient::try_new(Config {
            connector: straumr_base::Shared::new(Arc::new(connector)),
            ..Config::default()
        })
        .unwrap()
    };
    let failed_read = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(straumr_proxy::SettingsSource::reader(|_| {
            Err(straumr_proxy::LookupError::Io(
                std::io::ErrorKind::UnexpectedEof.into(),
            ))
        }))
        .build();
    let routes = ProxyConnector::new(failed_read);
    for first in [true, false] {
        assert!(routes.connect_blocking(&target).is_err());
        if first {
            let told = process_events::take_one();
            let failed = Event::ProxySettingsReadFailed {
                origin: ProxySettingsOrigin::Application,
                cause: ProxySettingsFailure::Io(std::io::ErrorKind::UnexpectedEof.into()),
            };
            assert_eq!(told, failed);
        }
        one(Event::ProxyLookupFailed {
            connection: Some(connection()),
            cause: Cause::SettingsRead,
        });
    }
    let all = || {
        process_events::drain()
            .iter()
            .map(|e| e.get::<Event>().unwrap())
            .collect()
    };
    settings_that_change(&target, all);
    entries_that_cannot_be_read(all);
    proxies_that_come_and_go(all);
    #[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
    {
        let failed_script = Resolver::pac_script("function FindProxyForURL() { throw 'private'; }");
        assert!(
            ProxyConnector::new(failed_script)
                .connect_blocking(&target)
                .is_err()
        );
        one(Event::ProxyLookupFailed {
            connection: Some(connection()),
            cause: Cause::PacEvaluation,
        });
    }
    #[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
    shortages_of_a_script(&target, all);
    #[cfg(all(unix, not(target_os = "macos")))]
    helpers_without_an_answer(&target, all);
    let policy = straumr_dial::TlsPolicy::custom(|_, _| Err(std::io::Error::other("private")));
    let c = client(HttpConnector::new(
        ProxyConnector::new(Resolver::direct()).with_origin_tls(policy),
    ));
    assert!(
        c.send(Request::get("https://localhost/").build().unwrap())
            .is_err()
    );
    // Nothing was tried, so the pool tells of its dial and the connector of nothing.
    let connection_number = connection();
    assert_eq!(
        process_events::drain(),
        [straumr_http::telemetry::Event::HttpDialFailed {
            connection: connection_number,
            stage: Some(HttpDialStage::Tls),
            cause: HttpFailure::TlsSetup,
        }]
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || ends_behind_the_hello(&listener));
    let c = client(HttpConnector::new(ProxyConnector::new(Resolver::direct())));
    assert!(
        c.send(Request::get(&format!("https://{origin}/")).build().unwrap())
            .is_err_and(|error| error.connection() == Some(connection()))
    );
    let connection_number = connection();
    let cause = TlsCause::Tls(TlsFailure::Truncated);
    let told = [
        straumr_diagnostics::Event::new(Event::ProxyOriginTlsFailed {
            route: ProxyRoute {
                connection: connection_number,
                position: straumr_proxy::model::RoutePosition::new(0, 1).unwrap(),
                proxy: None,
            },
            cause: ProxyOriginTlsFailure::Failed(cause),
        }),
        straumr_diagnostics::Event::new(straumr_http::telemetry::Event::HttpDialFailed {
            connection: connection_number,
            stage: Some(HttpDialStage::Tls),
            cause: HttpFailure::OriginTls(cause),
        }),
    ];
    assert_eq!(process_events::drain(), told);
    drop(c);
    straumr_test_wait::joined("server", patience(), server);
    // What the dialler said gets through the connector's own error too.
    let gone = straumr_test_host::ClosedPort::new().address();
    let proxy = Proxy::parse(&format!("http://{gone}")).unwrap();
    let routes = Resolver::routes(vec![Route::Proxy(proxy)]);
    let c = client(HttpConnector::new(ProxyConnector::new(routes)));
    let sent = c.send(Request::get("http://example.invalid/").build().unwrap());
    let error = sent.err().unwrap();
    let number = error.connection().unwrap();
    let refused = std::io::ErrorKind::ConnectionRefused;
    let HttpFailure::Unreachable(code) = error.diagnostic() else {
        panic!("{error:?}")
    };
    assert_eq!(code.kind, refused);
    assert!(code.raw.is_some());
    let told = process_events::drain();
    let failed = straumr_http::telemetry::Event::HttpDialFailed {
        connection: number,
        stage: Some(HttpDialStage::Dial),
        cause: HttpFailure::Unreachable(code),
    };
    assert_eq!(
        told.last().and_then(straumr_diagnostics::Event::get),
        Some(failed)
    );
    assert!(told.iter().any(|event| matches!(
        event.downcast_ref(),
        Some(Event::ProxyRouteFailed { route, cause: ProxyRouteFailure::ProxyUnreachable(kind) })
            if route.connection == number && *kind == code
    )));
    let proxy = serve(|mut peer| {
        head_so_far(&mut peer);
        peer.write_all(b"HTTP/1.1 407 Login\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let proxy = proxy.address();
    for (login, rejected) in [("", false), ("u:p@", true)] {
        let p = Proxy::parse(&format!("http://{login}{proxy}")).unwrap();
        let routes = ProxyConnector::new(Resolver::routes(vec![Route::Proxy(p.clone())]));
        let c = client(
            HttpConnector::new(routes.clone())
                .forward_http()
                .refusals_as_responses(),
        );
        let response = c
            .send(Request::get("http://example.invalid/").build().unwrap())
            .unwrap();
        assert_eq!(response.status, 407);
        one(Event::ProxyForward407 {
            route: ProxyRoute {
                connection: connection(),
                position: straumr_proxy::model::RoutePosition::new(0, 1).unwrap(),
                proxy: Some(ProxyScheme::Http),
            },
            dispatch: straumr_proxy::model::ForwardDispatch::Sent(if rejected {
                straumr_proxy::model::ForwardLogin::Refused
            } else {
                straumr_proxy::model::ForwardLogin::Anonymous
            }),
        });
        assert_eq!(routes.refusal_count(), usize::from(rejected));
        assert_eq!(routes.clone().clear_refusal(&p), rejected);
        assert_eq!(routes.refusal_count(), 0);
    }
}

/// It reads all that comes, since the system answers with a reset if anything is left. The client
/// would find that in place of the end, if it was slow enough.
fn ends_behind_the_hello(listener: &std::net::TcpListener) {
    let mut peer = Peer::accept_within(listener, patience());
    let mut start = [0; 5];
    peer.read_exact(&mut start).unwrap();
    assert_eq!(start[..2], [22, 3], "no handshake");
    let length = usize::from(u16::from_be_bytes([start[3], start[4]]));
    peer.read_exact(&mut vec![0; length]).unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    // However the client goes, but it has to.
    if let Err(error) = std::io::copy(&mut peer, &mut std::io::sink()) {
        assert_ne!(error.kind(), std::io::ErrorKind::WouldBlock, "it stays");
    }
}

/// A reader is asked for every lookup here. It is told what is new.
fn settings_that_change(target: &Target, events: impl Fn() -> Vec<Event>) {
    use ProxySettingsNews::{Changed, First, Recovered};
    use straumr_proxy::{
        Bypass, Dialect, FileFailure, LookupError as Error, Origin, ProxySlot, SystemSettings,
    };
    type Reading = Result<Option<SystemSettings>, Error>;
    let next: Arc<Mutex<Option<Reading>>> = Arc::default();
    let reading = Arc::clone(&next);
    let resolver = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .refresh(straumr_base::time::Timeout::After(Duration::ZERO))
        .settings(straumr_proxy::SettingsSource::reader(move |_| {
            reading.lock().unwrap().take().unwrap()
        }))
        .build();
    let after = |reading: Reading| {
        *next.lock().unwrap() = Some(reading);
        drop(resolver.lookup(target));
        events()
    };
    let gnome = |proxy: &str, list: &str| {
        let mut s = straumr_proxy::SystemRules::new(Origin::Gnome);
        s.proxies.https = ProxySlot::from(Proxy::parse(proxy).unwrap());
        s.bypass = Bypass::parse(list, Dialect::GSettings);
        Ok(Some(s.into()))
    };
    let read = |news, some: bool| Event::ProxySettingsRead {
        news,
        state: if some {
            straumr_proxy::model::ProxySettingsState::Configured {
                origin: ProxySettingsOrigin::Gnome,
                detect: false,
                script: false,
                proxies: true,
            }
        } else {
            straumr_proxy::model::ProxySettingsState::Absent
        },
    };
    let skipped = |index| Event::ProxyBypassEntrySkipped {
        list: ProxyBypassList::System(ProxySettingsOrigin::Gnome),
        reversed: false,
        index: straumr_proxy::model::BypassIndex::new(index),
    };
    let kde = |kind: std::io::ErrorKind| {
        Err(Error::KdeSettings {
            root: None,
            cause: FileFailure::Open(kind.into()),
        })
    };
    let failed = |kind: std::io::ErrorKind| Event::ProxySettingsReadFailed {
        origin: ProxySettingsOrigin::Kde,
        cause: ProxySettingsFailure::Io(kind.into()),
    };
    let (denied, gone) = (
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::NotFound,
    );
    assert_eq!(after(Ok(None)), [read(First, false)]);
    assert_eq!(after(Ok(None)), []);
    // Only another list of what cannot be read is told of.
    let bad = "a.x,[bad,h:port";
    assert_eq!(
        after(gnome("p:1", bad)),
        [read(Changed, true), skipped(1), skipped(2)]
    );
    assert_eq!(after(gnome("p:1", bad)), []);
    assert_eq!(after(gnome("p:2", bad)), [read(Changed, true)]);
    assert_eq!(after(kde(denied)), [failed(denied)]);
    assert_eq!(after(kde(denied)), []);
    assert_eq!(after(kde(gone)), [failed(gone)]);
    assert_eq!(after(kde(denied)), []);
    assert_eq!(after(gnome("p:2", bad)), [read(Recovered, true)]);
    assert_eq!(after(kde(gone)), [failed(gone)]);
    assert_eq!(after(gnome("p:1", bad)), [read(Changed, true)]);
    // One that was mended and is broken again is told of again.
    assert_eq!(after(gnome("p:1", "a.x")), [read(Changed, true)]);
    assert_eq!(
        after(gnome("p:1", "[bad")),
        [read(Changed, true), skipped(0)]
    );
    assert_eq!(after(Ok(None)), [read(Changed, false)]);
    let system = std::io::Error::from_raw_os_error(2);
    let code = straumr_base::IoCode::from(&system);
    assert_eq!(
        after(Err(Error::KdeSettings {
            root: None,
            cause: FileFailure::Open(system.into()),
        })),
        [Event::ProxySettingsReadFailed {
            origin: ProxySettingsOrigin::Kde,
            cause: ProxySettingsFailure::Io(code),
        }]
    );
    assert_eq!(after(kde(code.kind)), []);
}

/// Where a list is used, and not where it is parsed.
fn entries_that_cannot_be_read(events: impl Fn() -> Vec<Event>) {
    use straumr_proxy::{Bypass, Dialect, Origin, ProxyConfig};
    let skipped = |list, reversed| Event::ProxyBypassEntrySkipped {
        list,
        reversed,
        index: straumr_proxy::model::BypassIndex::new(1),
    };
    let mut settings = straumr_proxy::SystemRules::new(Origin::Kde);
    settings.bypass = Bypass::parse("a.x,[bad", Dialect::KdeReversed);
    assert_eq!(events(), []);
    let system = Resolver::builder()
        .environment([("NO_PROXY", "a.x,[bad")])
        .settings(settings.clone())
        .build();
    assert_eq!(
        events(),
        [
            skipped(ProxyBypassList::Environment, false),
            skipped(ProxyBypassList::System(ProxySettingsOrigin::Kde), true),
        ]
    );
    drop(system.lookup(&Target::parse("https://b.x").unwrap()));
    // The variable decides alone.
    let _ = Resolver::builder()
        .environment([("HTTP_PROXY", "p:1")])
        .settings(settings)
        .build();
    assert_eq!(events(), []);
    let config = ProxyConfig {
        no_proxy: "a.x,[bad".into(),
        ..ProxyConfig::default()
    };
    Resolver::explicit(&config).unwrap();
    assert_eq!(events(), [skipped(ProxyBypassList::Config, false)]);
}

/// In place of any other, for a comparison.
static ONE: std::sync::LazyLock<ClientConnection> = std::sync::LazyLock::new(|| ClientConnection {
    id: straumr_base::ids::ConnectionId::next(),
    purpose: ClientPurpose::Application,
});

/// All are about the same connection, for which [`ONE`] stands afterwards.
fn of_one_connection(mut events: Vec<Event>) -> Vec<Event> {
    let of = events
        .first()
        .map(|event| event.client_connection().unwrap());
    for event in &mut events {
        assert_eq!(event.client_connection(), of);
        let (Event::ProxyAnsweredAgain { route }
        | Event::ProxyFailedOver { route, .. }
        | Event::ProxyMarkedDown { route, .. }
        | Event::ProxyRouteFailed { route, .. }
        | Event::ProxySilentForTarget { route, .. }) = event
        else {
            panic!("{event:?}");
        };
        let connection = std::mem::replace(&mut route.connection, *ONE);
        if let Event::ProxySilentForTarget { opened_by, .. } = event {
            assert_eq!(
                std::mem::replace(&mut opened_by.connection, *ONE),
                connection
            );
        }
    }
    events
}

/// Two proxies, of which the first is not there, then silent for a target, then back.
fn proxies_that_come_and_go(events: impl Fn() -> Vec<Event>) {
    use futures_lite::future::{block_on, poll_once};
    use std::sync::atomic::{AtomicU8, Ordering::SeqCst};
    use straumr_dial::socket::DialError;
    use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, NetworkStream};
    use straumr_test_support::HandClock;
    const OPEN: u8 = 0;
    const GONE: u8 = 1;
    const MUTE: u8 = 2;
    const UNREACHED: u8 = 3;
    /// Is there when all but a second has gone by.
    const SLOW: u8 = 4;
    const SECOND: Duration = Duration::from_secs(1);
    struct Peer {
        mute: bool,
        reply: futures_lite::io::Cursor<&'static [u8]>,
    }
    impl futures_lite::AsyncRead for Peer {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.mute {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.reply).poll_read(cx, buf)
        }
    }
    impl futures_lite::AsyncWrite for Peer {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    /// What each does, and how often one was dialled.
    struct Net(Arc<[AtomicU8; 3]>);
    impl Network for Net {
        fn lookup(&self, _: Lookup) -> Looking {
            Looking::local(async { Ok(Found::ByName) })
        }
        fn connect(&self, ask: Dial) -> Dialling {
            let does = self.0[usize::from(ask.host() == "b.test")].load(SeqCst);
            self.0[2].fetch_add(1, SeqCst);
            ask.clone()
                .trying(straumr_dial::socket::Coverage::All, async move {
                    match does {
                        GONE => Err(DialError::Unreachable(
                            std::io::ErrorKind::ConnectionRefused.into(),
                        )),
                        UNREACHED => std::future::pending().await,
                        SLOW => {
                            std::future::poll_fn(|_| match ask.cutoff().left() > SECOND.into() {
                                true => std::task::Poll::Pending,
                                false => std::task::Poll::Ready(()),
                            })
                            .await;
                            Ok(NetworkStream::new(Peer {
                                mute: false,
                                reply: futures_lite::io::Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n"),
                            }))
                        }
                        does => Ok(NetworkStream::new(Peer {
                            mute: does == MUTE,
                            reply: futures_lite::io::Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n"),
                        })),
                    }
                })
        }
    }
    let does = Arc::new([GONE, OPEN, 0].map(AtomicU8::new));
    let clock = HandClock::new();
    let routes = ["http://a.test", "http://b.test"].map(|p| Route::Proxy(Proxy::parse(p).unwrap()));
    let ten = ProxyConnector::new_with_clock(Resolver::routes(routes.to_vec()), clock.handle())
        .with_network(Arc::new(Net(Arc::clone(&does))))
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)));
    let two = ten
        .clone()
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(2)));
    // Half of the time is that of the first one.
    let connect = |connector: &ProxyConnector, waits: Option<u64>| {
        let target = Target::new("x", "o.test", 25).unwrap();
        let mut connect = Box::pin(connector.connect(&target));
        if let Some(seconds) = waits {
            assert!(block_on(poll_once(&mut connect)).is_none());
            clock.advance(Duration::from_secs(seconds));
        }
        assert!(block_on(poll_once(&mut connect)).unwrap().is_ok());
        of_one_connection(events())
    };
    let route = |index| ProxyRoute {
        connection: *ONE,
        position: straumr_proxy::model::RoutePosition::new(index, 2).unwrap(),
        proxy: Some(ProxyScheme::Http),
    };
    let (first, second) = (route(0), route(1));
    let failed = |cause| Event::ProxyRouteFailed {
        route: first,
        cause,
    };
    let down = |cause, added_up| Event::ProxyMarkedDown {
        route: first,
        cause,
        added_up,
    };
    let over = Event::ProxyFailedOver {
        route: second,
        failed: 1,
    };
    let again = Event::ProxyAnsweredAgain { route: first };
    let refused = ProxyRouteFailure::ProxyUnreachable(std::io::ErrorKind::ConnectionRefused.into());
    let timeout = ProxyRouteFailure::Timeout(straumr_proxy::TimeLimit::ConnectorShare);
    assert_eq!(
        connect(&ten, None),
        [down(refused, false), failed(refused), over]
    );
    // It is passed over, which was told.
    assert_eq!(connect(&ten, None), []);
    // The time is over, and it is there again.
    clock.advance(Duration::from_secs(300));
    does[0].store(OPEN, SeqCst);
    assert_eq!(connect(&ten, None), [again]);
    assert_eq!(connect(&ten, None), []);
    // Two short waits.
    does[0].store(UNREACHED, SeqCst);
    assert_eq!(connect(&two, Some(1)), [failed(timeout), over]);
    assert_eq!(
        connect(&two, Some(1)),
        [down(timeout, true), failed(timeout), over]
    );
    // It is connected and says nothing. The other one goes first after that.
    does[0].store(MUTE, SeqCst);
    let silent = Event::ProxySilentForTarget {
        route: first,
        opened_by: second,
    };
    assert_eq!(
        connect(&ten, Some(5)),
        [again, failed(timeout), silent, over]
    );
    assert_eq!(connect(&ten, None), []);
    // The first of the list is asked second.
    does[0].store(OPEN, SeqCst);
    does[1].store(GONE, SeqCst);
    let (route, cause) = (second, refused);
    assert_eq!(
        connect(&ten, None),
        [
            Event::ProxyMarkedDown {
                route,
                cause,
                added_up: false,
            },
            Event::ProxyRouteFailed { route, cause },
            Event::ProxyFailedOver {
                route: first,
                failed: 1,
            },
        ]
    );
    // It needs more than its part of the time, and gets there while the other one is asked.
    does[0].store(SLOW, SeqCst);
    does[1].store(UNREACHED, SeqCst);
    let target = Target::new("x", "o.test", 25).unwrap();
    let mut slow = Box::pin(ten.connect(&target));
    let dialled = does[2].load(SeqCst);
    for wait in [5, 4] {
        assert!(block_on(poll_once(&mut slow)).is_none());
        clock.advance(SECOND * wait);
    }
    let tunnel = block_on(poll_once(&mut slow)).unwrap().unwrap();
    assert!(tunnel.earlier().is_empty());
    assert_eq!(does[2].load(SeqCst), dialled + 2);
    assert_eq!(events(), []);
}

/// A script that catches what it is refused gives routes, and one that does not fails. Both
/// are told of, each load and each question by itself.
#[cfg(all(feature = "pac", not(any(windows, target_os = "macos"))))]
fn shortages_of_a_script(target: &Target, events: impl Fn() -> Vec<Event>) {
    use straumr_proxy::model::ProxyPacShortage::WorkLimit;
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
    reentry::check(script("tried();", ""), target);
    assert_eq!(events(), [short(true)]);
    reentry::check_a_silent_script(target);
    // The client that fetches a script tells of a redirect before the script is there.
    let server = serve(|mut peer| {
        let reply = match head_so_far(&mut peer).starts_with(b"GET /moved ") {
            true => "HTTP/1.1 302 Found\r\nLocation: /script\r\nContent-Length: 0\r\n\r\n",
            false => {
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n\
                 function FindProxyForURL() { return 'DIRECT'; }"
            }
        };
        peer.write_all(reply.as_bytes()).unwrap();
    });
    let server = server.address();
    let moved = Resolver::pac_url(&format!("http://{server}/moved"));
    reentry::check(moved, target);
    assert_eq!(events(), []);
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

#[cfg(all(unix, not(target_os = "macos")))]
fn normalize_helpers(mut events: Vec<Event>) -> Vec<Event> {
    let mut seen = std::collections::HashSet::new();
    for event in &mut events {
        if let Event::ProxyHelperFailed { pid, .. } = event {
            assert_ne!(pid.0, 0);
            *pid = straumr_host::process::ProcessId(1);
        }
        if let Event::ProxyHelperMissing { helper } | Event::ProxyHelperFailed { helper, .. } =
            event
        {
            assert!(seen.insert(helper.number));
            helper.number = *HELPER_NUMBER;
        }
    }
    events
}

/// The settings are read as if the programs had nothing to say, and only this tells.
#[cfg(all(unix, not(target_os = "macos")))]
fn helpers_without_an_answer(target: &Target, events: impl Fn() -> Vec<Event>) {
    use straumr_proxy::model::ProxyHelperQuery::{GnomeSettings, NetworkManagerSettings};
    use straumr_test_base::program::{
        Action::{Exit, Out, RequireLast},
        install,
    };
    let scratch = straumr_test_base::Scratch::new("helpers");
    let gsettings = scratch.path().join("gsettings");
    let nmcli = scratch.path().join("nmcli");
    let events = || normalize_helpers(events());
    let read = || {
        let path = scratch.path().to_str().unwrap();
        let resolver = Resolver::builder()
            .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
            .helper_environment([("PATH", path)])
            .unwrap()
            .lookup_timeout(straumr_base::time::Timeout::After(Duration::from_secs(20)))
            .build();
        reentry::check(resolver, target);
        let mut events = events();
        // Once for each resolver, after what the programs have to do with.
        let read = Event::ProxySettingsRead {
            news: ProxySettingsNews::First,
            state: straumr_proxy::model::ProxySettingsState::Absent,
        };
        assert_eq!(events.pop(), Some(read));
        events
    };
    let failed = |query: straumr_proxy::model::ProxyHelperQuery, code| Event::ProxyHelperFailed {
        exit: query.exit(Some(code)),
        helper: straumr_proxy::model::HelperInvocation {
            query,
            number: *HELPER_NUMBER,
        },
        pid: straumr_host::process::ProcessId(1),
        code,
    };
    let missing = |query| Event::ProxyHelperMissing {
        helper: straumr_proxy::model::HelperInvocation {
            query,
            number: *HELPER_NUMBER,
        },
    };
    assert_eq!(
        read(),
        [missing(GnomeSettings), missing(NetworkManagerSettings)]
    );
    let resolver = Resolver::builder()
        .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
        .helper_environment([("PATH", scratch.path().to_str().unwrap())])
        .unwrap()
        .refresh(straumr_base::time::Timeout::After(Duration::ZERO))
        .build();
    assert!(matches!(
        resolver.settings().unwrap(),
        straumr_proxy::SettingsSnapshot::Absent
    ));
    assert_eq!(events().len(), 3);
    assert!(matches!(
        resolver.settings().unwrap(),
        straumr_proxy::SettingsSnapshot::Absent
    ));
    assert_eq!(
        events(),
        [missing(GnomeSettings), missing(NetworkManagerSettings)]
    );
    install(&gsettings, &[Exit(1)]);
    install(&nmcli, &[Exit(8)]);
    assert_eq!(
        read(),
        [failed(GnomeSettings, 1), failed(NetworkManagerSettings, 8)]
    );
    // It is asked again after the first time, which nobody has to know.
    install(&gsettings, &[Exit(0)]);
    install(&nmcli, &[RequireLast("--active", 10), Out(b"gone\n")]);
    assert!(resolver.settings().is_err());
    let told = events();
    assert!(told.contains(&failed(NetworkManagerSettings, 10)));
    assert!(matches!(
        told.last(),
        Some(Event::ProxySettingsReadFailed { .. })
    ));
}

/// Runs the test again in a process of its own with these variables. True in that one.
fn alone(test: &str, variables: &[(&str, &str)]) -> Option<straumr_test_wait::child::Entered> {
    let case = straumr_test_wait::child::Case::new(test, "alone");
    if let Some(entered) = case.enter() {
        return Some(entered);
    }
    let mut cmd = case.command();
    cmd.environment([], variables);
    cmd.run();
    None
}

/// The system has no thread for what can hang, and a logger that is told of it asks for the
/// same settings or the same script. It is told by the thread that reads, or by that of the
/// script while the caller holds its turn.
#[cfg(all(feature = "pac", unix, not(target_os = "macos")))]
#[test]
fn a_logger_can_ask_for_what_was_refused_a_thread() {
    use straumr_proxy::model::ProxyPacShortage::NameThread;
    const TEST: &str = "a_logger_can_ask_for_what_was_refused_a_thread";
    // No thread can have a stack of this size. That of a script has a size of its own.
    let stack = (1_u64 << 62).to_string();
    let Some(entered) = alone(TEST, &[("RUST_MIN_STACK", &stack)]) else {
        return;
    };
    let _capture = process_events::responding(
        |event| {
            // The one that keeps the time is refused as well, now and then.
            event != straumr_host::telemetry::Event::TimerFallback
                && !matches!(event.get(), Some(straumr_host::telemetry::Event::ThreadStartFailed { role, .. }) if role != straumr_host::ThreadRole::Aside)
        },
        |event| reentry::observe(&event),
    );
    let events = process_events::drain;
    let refusals = |events: &[straumr_diagnostics::Event]| {
        let refused = |event: &&straumr_diagnostics::Event| {
            matches!(
                event.get(),
                Some(straumr_host::telemetry::Event::ThreadStartFailed { .. })
            )
        };
        events.iter().filter(refused).count()
    };
    let target = Target::parse("https://example.test").unwrap();

    let desktop = Resolver::builder()
        .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
        .build();
    let file = Resolver::pac_url("file:///nonexistent/straumr.pac");
    for resolver in [desktop, file] {
        assert!(reentry::ask(&resolver, &target).is_none());
        // It is not kept, so that of the logger is another one.
        assert_eq!(refusals(&events()), 2);
    }

    let script = Resolver::pac_script(
        "function FindProxyForURL() {
           try { dnsResolve('name.test'); } catch (e) {} return 'DIRECT'; }",
    );
    assert_eq!(reentry::ask(&script, &target).unwrap(), [Route::Direct]);
    let told = events();
    let short = Event::ProxyPacShortage {
        loading: false,
        cause: NameThread,
    };
    assert_eq!((told.len(), refusals(&told)), (4, 2), "{told:?}");
    // The logger has its question in the middle of the report on the first.
    assert_eq!(told[2..], [short; 2]);

    // An HTTP client hears that it was this host, also of a name that the script did without.
    let desktop = Resolver::builder()
        .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
        .build();
    let file = Resolver::pac_url("file:///nonexistent/straumr.pac");
    let script = Resolver::pac_script(
        "function FindProxyForURL() { dnsResolve('name.test'); return 'DIRECT'; }",
    );
    for resolver in [desktop, file, script] {
        let config = Config {
            connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(
                ProxyConnector::new(resolver),
            ))),
            ..Config::default()
        };
        let client = BlockingClient::try_new(config).unwrap();
        let request = Request::get("http://example.test/").build().unwrap();
        let error = client.send(request).err().unwrap();
        let lookup = straumr_http::LocalKind::ProxyLookup;
        assert_eq!(error.kind(), straumr_http::ErrorKind::Local(lookup));
        let warned = process_events::drain().into_iter().any(|event| {
            let failed = matches!(
                event.get(),
                Some(Event::ProxyLookupFailed {
                    cause: Cause::Host,
                    ..
                })
            );
            failed && event.level() == straumr_diagnostics::Level::Warn
        });
        assert!(warned);
    }
    entered.complete();
}

/// `SystemSettings::read` tells its events itself, but not in the middle of a read that
/// others wait for. In a process of its own, since it goes by the environment.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn a_reader_of_the_application_can_read_the_system() {
    use straumr_proxy::model::ProxyHelperQuery::{GnomeSettings, NetworkManagerSettings};
    use straumr_proxy::{SettingsSource, SystemSettings};
    const TEST: &str = "a_reader_of_the_application_can_read_the_system";
    // There is no helper in it.
    let scratch = straumr_test_base::Scratch::new("reader");
    let path = scratch.path().to_str().unwrap();
    let Some(entered) = alone(TEST, &[("PATH", path), ("XDG_CURRENT_DESKTOP", "GNOME")]) else {
        return;
    };
    let _capture = process_events::responding(|_| true, |e| reentry::observe(&e));
    let resolver = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(SettingsSource::reader(SystemSettings::read))
        .build();
    reentry::check(resolver, &Target::parse("https://example.test").unwrap());
    let missing = |query| Event::ProxyHelperMissing {
        helper: straumr_proxy::model::HelperInvocation {
            query,
            number: *HELPER_NUMBER,
        },
    };
    let read = Event::ProxySettingsRead {
        news: ProxySettingsNews::First,
        state: straumr_proxy::model::ProxySettingsState::Absent,
    };
    let expected = [
        missing(GnomeSettings),
        missing(NetworkManagerSettings),
        read,
    ];
    assert_eq!(
        normalize_helpers(
            process_events::take()
                .iter()
                .map(|e| e.get().unwrap())
                .collect()
        ),
        expected
    );
    entered.complete();
}

/// The environment has an entry that cannot be read, and the logger that is told of it goes by the
/// connector that is being made.
#[test]
fn a_logger_can_use_the_shared_connector_that_it_hears_of() {
    const TEST: &str = "a_logger_can_use_the_shared_connector_that_it_hears_of";
    const PROXY: &str = "http://proxy.test:3128";
    let Some(entered) = alone(TEST, &[("HTTPS_PROXY", PROXY), ("NO_PROXY", "a.test,[bad")]) else {
        return;
    };
    let target = Target::parse("https://logger.test").unwrap();
    let (events, told) = std::sync::mpsc::channel();
    let asked = target.clone();
    set_observer(move |event| {
        let answer = ProxyConnector::shared().resolver().lookup(&asked);
        events
            .send((event.get::<Event>().unwrap(), answer.unwrap()))
            .unwrap();
    })
    .unwrap();
    let routes = ProxyConnector::shared().resolver().lookup(&target).unwrap();
    assert_eq!(routes, [Route::Proxy(Proxy::parse(PROXY).unwrap())]);
    let skipped = Event::ProxyBypassEntrySkipped {
        list: ProxyBypassList::Environment,
        reversed: false,
        index: straumr_proxy::model::BypassIndex::new(1),
    };
    assert_eq!(told.try_iter().collect::<Vec<_>>(), [(skipped, routes)]);
    entered.complete();
}

/// The system reaps the children of such an application by itself. A helper has said all
/// then, and nobody can say whether it failed, which is not taken for settings.
// Others number their signals differently.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_helper_that_somebody_else_reaped_gives_no_settings() {
    use straumr_proxy::{LookupError as Error, SettingsHelper, SettingsProgramFailure};
    const TEST: &str = "a_helper_that_somebody_else_reaped_gives_no_settings";
    const SIGCHLD: std::ffi::c_int = 17;
    const SIG_IGN: usize = 1;
    unsafe extern "C" {
        fn signal(signal: std::ffi::c_int, handler: usize) -> usize;
    }
    let Some(entered) = alone(TEST, &[]) else {
        return;
    };
    let scratch = straumr_test_base::Scratch::new("reaped");
    let program = scratch.path().join("gsettings");
    straumr_test_base::program::install(
        program,
        &[straumr_test_base::program::Action::Out(
            b"org.gnome.system.proxy mode 'none'\n",
        )],
    );
    let read = || {
        Resolver::builder()
            .environment([("XDG_CURRENT_DESKTOP", "GNOME")])
            .helper_environment([("PATH", scratch.path().to_str().unwrap())])
            .unwrap()
            .lookup_timeout(straumr_base::time::Timeout::After(Duration::from_secs(20)))
            .build()
            .settings()
    };
    assert!(read().is_ok());
    // SAFETY: this ignores a signal, and no handler is installed.
    unsafe { signal(SIGCHLD, SIG_IGN) };
    let error = read().unwrap_err();
    let Error::SystemRead(inner) = &error else {
        panic!("{error:?}");
    };
    assert!(matches!(
        &**inner,
        Error::SettingsProgram {
            program: SettingsHelper::Gsettings,
            cause: SettingsProgramFailure::Reaped(_),
        }
    ));
    assert!(inner.to_string().contains("SIGCHLD"), "{inner}");
    entered.complete();
}

/// All scripts of a program share the places for their threads, however each was made. In a
/// process of its own, since it takes all of them.
#[cfg(all(feature = "pac", unix, not(target_os = "macos")))]
#[test]
fn the_scripts_of_a_process_share_their_places() {
    use straumr_proxy::{
        LookupError as Error, PacScript, PacScriptTuning, ScriptFailure, WorkerFailure,
    };
    const TEST: &str = "the_scripts_of_a_process_share_their_places";
    let Some(entered) = alone(TEST, &[]) else {
        return;
    };
    let text = "function FindProxyForURL() { return 'DIRECT'; }";
    let time = Duration::from_secs(20);
    let load = |n: usize| match n % 2 {
        0 => PacScript::new(text, straumr_base::time::Timeout::After(time)),
        _ => {
            let clock = Arc::new(straumr_http::SystemClock);
            PacScript::with_runtime(
                text,
                straumr_base::time::Timeout::After(time),
                straumr_base::Shared::new(clock),
                PacScriptTuning::default(),
            )
        }
    };
    let scripts: Vec<_> = (0..64).map(|n| load(n).unwrap()).collect();
    for n in 0..2 {
        assert!(matches!(
            load(n),
            Err(Error::Script(ScriptFailure::Worker(
                WorkerFailure::Capacity
            )))
        ));
    }
    drop(scripts);
    entered.complete();
}

#[cfg(all(unix, not(target_os = "macos")))]
static HELPER_NUMBER: std::sync::LazyLock<straumr_base::ids::HelperId> =
    std::sync::LazyLock::new(straumr_base::ids::HelperId::next);
