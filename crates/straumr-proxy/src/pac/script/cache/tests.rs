use super::super::*;
use super::*;
use crate::pac::script::{
    functions::FUNCTIONS,
    names::{NAMES, resolve},
    program::load,
};
use crate::{FileFailure, PacFetchFailure as Fetch, matching::glob_within};
use futures_lite::future::{block_on, poll_once};
use std::net::IpAddr;
use std::sync::{Mutex, mpsc};
use std::thread;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;
use straumr_base::time::Timeout;
use straumr_diagnostics::gather;
use straumr_test_support::{HandClock, Server};

// Runs the search corpus against the same controlled origins as the cache.
#[path = "../load/discovery_tests.rs"]
mod discovery;
mod execution;

#[test]
fn dns_releases_the_cache_before_calling_the_clock() {
    // It stands still, so the lookup has its answer however late its thread gets to run.
    let clock = HandClock::asked(|_| {
        NAMES.with(|names| assert!(names.try_borrow_mut().is_ok()));
    })
    .handle();
    let found = IpAddr::from([192, 0, 2, 1]);
    RUNTIME.set(Runtime {
        clock: Arc::clone(&clock),
        resolver: Arc::new(move |host| {
            assert_eq!(host, "office");
            Ok(vec![found])
        }),
        ..Runtime::default()
    });
    arm(Cutoff::after(clock, SCRIPT_TIME), false);
    assert_eq!(resolve("office").unwrap(), [found]);
}

#[test]
fn discovery_clock_is_called_outside_the_script_cache_lock() {
    let place = Arc::new(std::sync::OnceLock::<std::sync::Weak<Cache>>::new());
    let looks = Arc::clone(&place);
    let clock = HandClock::asked(move |_| {
        if let Some(cache) = looks.get().and_then(std::sync::Weak::upgrade) {
            assert!(cache.entries.try_lock().is_some());
        }
    });
    let cache = Arc::new(Cache::new(
        clock.handle(),
        crate::PacTuning::default(),
        HelperEnvironment::process(),
        TlsPolicy::default(),
        NetworkChanges::default(),
    ));
    place.set(Arc::downgrade(&cache)).unwrap();
    let _entry = cache.entry(&Source::Detect).unwrap();
}

/// It can be of a TLS policy of the application, and ask for a script as it goes.
#[test]
fn a_foreign_error_is_dropped_without_the_lock() {
    use std::sync::{OnceLock, Weak, mpsc};
    struct Foreign(Arc<OnceLock<Weak<Cache>>>, mpsc::Sender<bool>);
    impl std::fmt::Display for Foreign {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("foreign")
        }
    }
    impl std::error::Error for Foreign {}
    impl std::fmt::Debug for Foreign {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Foreign")
        }
    }
    impl Drop for Foreign {
        fn drop(&mut self) {
            let cache = self.0.get().and_then(Weak::upgrade).unwrap();
            let free = cache.entries.try_lock().is_some();
            self.1.send(free).unwrap();
        }
    }
    let clock = HandClock::new();
    let cache = Arc::new(cache(clock.handle()));
    let place = Arc::new(OnceLock::new());
    place.set(Arc::downgrade(&cache)).unwrap();
    let (told, dropped) = mpsc::channel();
    let failure = || {
        let foreign = Foreign(Arc::clone(&place), told.clone());
        let error = std::io::Error::other(foreign);
        Loaded::failed(Cause::Discovery(crate::WpadFailure::Hostname(error)))
    };
    let fill = |source: &Source, loaded| {
        let entry = cache.entry(source).unwrap();
        let mut time = Allowance::new(clock.handle(), SCRIPT_TIME);
        let discovery = source.discovery();
        let load = move |_: &Cutoff| Judged {
            generation: Default::default(),
            discovery,
            loaded,
        };
        block_on(cache.join(&entry, &Runner::Caller, &mut time, load)).unwrap();
    };
    // By its age.
    fill(&Source::Detect, failure());
    assert!(dropped.try_recv().is_err());
    clock.advance(
        crate::PacTuning::default()
            .failure_ttl
            .expect("finite test budget"),
    );
    let other = |i: usize| {
        Source::Location(crate::ScriptLocation::from(
            format!("http://{i}.test/").as_str(),
        ))
    };
    drop(cache.entry(&other(0)).unwrap());
    assert_eq!(dropped.try_recv(), Ok(true));
    // For want of room.
    fill(&Source::Detect, failure());
    clock.advance(Duration::from_millis(1));
    for i in 0..limits::CACHED_SCRIPTS {
        fill(&other(i), Loaded::Absent);
    }
    assert_eq!(dropped.try_recv(), Ok(true));
}

#[test]
fn script_cache_distinguishes_sources_and_bounds_entries() {
    let cache = cache(Arc::new(straumr_host::SystemClock));
    let target = Target::parse("https://example.test/").unwrap();
    let timeout = SCRIPT_TIME;
    let ask = |source: &Source| {
        let mut time = Allowance::new(Arc::clone(&cache.runtime.clock), timeout);
        block_on(cache.evaluate(source, &target, &Runner::Caller, &mut time))
    };
    // Malformed locations are refused before admission. Prime the cache
    // with a failed load for each checked key, without touching the network.
    let url = |i| format!("http://pac.test/{i}");
    for i in 0..2 * limits::CACHED_SCRIPTS {
        let key = Source::Location(url(i).as_str().into());
        let mut time = Allowance::new(Arc::clone(&cache.runtime.clock), timeout);
        let entry = cache.entry(&key).unwrap();
        block_on(
            cache.join(&entry, &Runner::Caller, &mut time, move |_: &Cutoff| {
                Judged {
                    generation: Default::default(),
                    discovery: crate::PacDiscovery::Named,
                    loaded: Loaded::failed(Cause::Fetch(Fetch::Location)),
                }
            }),
        )
        .unwrap();
        assert!(
            matches!(ask(&key),Err(Error::PacLookup{cause,..}) if matches!(*cause,Cause::Fetch(Fetch::Location)))
        );
    }
    assert_eq!(cache.entries.lock().len(), limits::CACHED_SCRIPTS);
    let text = Source::Text(url(2 * limits::CACHED_SCRIPTS - 1).as_str().into());
    assert!(matches!(
        ask(&text),
        Err(Error::PacLookup { cause, .. })
            if matches!(*cause, Cause::Evaluate(ScriptFailure::DoesNotLoad { .. }))
    ));
}

/// Callers that give up before a place is free leave no entry that keeps
/// other scripts out.
#[test]
fn abandoned_loads_do_not_fill_the_cache() {
    let clock: Arc<dyn straumr_base::time::Clock> = Arc::new(straumr_host::SystemClock);
    let cache = cache(Arc::clone(&clock));
    let target = Target::parse("https://example.test/").unwrap();
    let none = Runner::with_places(0);
    let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
    let text = |i| {
        Source::Text(
            format!("function FindProxyForURL(u, h) {{ return 'DIRECT'; }} // {i}")
                .as_str()
                .into(),
        )
    };
    block_on(async {
        for i in 0..=limits::CACHED_SCRIPTS {
            let (source, mut time) = (text(i), time());
            let ask = cache.evaluate(&source, &target, &none, &mut time);
            assert!(poll_once(ask).await.is_none());
        }
        let source = text(limits::CACHED_SCRIPTS + 1);
        let pool = Runner::apart();
        let answer = cache.evaluate(&source, &target, &pool, &mut time()).await;
        assert!(matches!(answer.unwrap(), Pac::Routes(_)));
    });
}

/// A caller that gives up while another one has the script is not asked
/// for afterwards. The script counts its calls.
#[test]
fn an_abandoned_caller_leaves_the_queue() {
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let script = PacScript::new(text, Timeout::After(Duration::from_secs(5))).unwrap();
    let clock: Arc<dyn straumr_base::time::Clock> = Arc::new(straumr_host::SystemClock);
    let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
    let target = Target::parse("https://example.test/").unwrap();
    let pool = Runner::apart();
    block_on(async {
        let turn = Runner::Caller.claim_turn(&script.shared.worker).await;
        for _ in 0..3 {
            let mut time = time();
            assert!(
                poll_once(script.shared.find_on(&target, &pool, &mut time))
                    .await
                    .is_none()
            );
        }
        drop(turn);
        let answer = script.shared.find_on(&target, &pool, &mut time()).await;
        assert_eq!(answer.unwrap(), "1");
    });
}

/// The same behind a caller that has the script on its own thread, held
/// there by its clock.
#[test]
fn an_abandoned_caller_leaves_the_queue_behind_a_synchronous_one() {
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let limit = Duration::from_secs(5);
    let script = PacScript::new(text, Timeout::After(limit)).unwrap();
    let clock: Arc<dyn straumr_base::time::Clock> = Arc::new(straumr_host::SystemClock);
    let time = || Allowance::new(Arc::clone(&clock), limit);
    let target = Target::parse("https://example.test/").unwrap();
    let pool = Runner::apart();
    let (entered_tx, entered) = mpsc::channel();
    let (release, hold) = mpsc::channel();
    let once = Mutex::new(Some((entered_tx, hold)));
    let held = HandClock::asked(move |_| {
        let first = once.lock().unwrap().take();
        if let Some((entered, release)) = first {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
    });
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut time = Allowance::new(held.handle(), limit);
            block_on(script.shared.find_on(&target, &Runner::Caller, &mut time))
        });
        entered.recv().unwrap();
        block_on(async {
            let mut own = time();
            let ask = script.shared.find_on(&target, &pool, &mut own);
            assert!(poll_once(ask).await.is_none());
            release.send(()).unwrap();
            assert_eq!(first.join().unwrap().unwrap(), "1");
            let answer = script.shared.find_on(&target, &pool, &mut time()).await;
            assert_eq!(answer.unwrap(), "2");
        });
    });
}

#[test]
fn file_size_is_checked_before_latin1_decoding() {
    let scratch = straumr_test_support::Scratch::new("pac-latin1");
    let path = scratch.path().join("proxy.pac");
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().as_str().into());
    let timeout = SCRIPT_TIME;
    let runtime = Runtime::default();
    let target = Target::parse("http://a.x/").unwrap();
    let mut bytes = b"function FindProxyForURL(u, h) { return 'DIRECT'; } //".to_vec();
    bytes.resize(limits::SCRIPT_BYTES, 0xe9);
    std::fs::write(&path, &bytes).unwrap();
    let Loaded::Script(script) = load_from(
        &source,
        &Cutoff::after(Arc::clone(&runtime.clock), timeout),
        &runtime,
    ) else {
        panic!("a Latin-1 PAC file at the byte limit should load");
    };
    let mut allowance = Allowance::new(Arc::clone(&runtime.clock), timeout);
    assert_eq!(
        block_on(script.find_on(&target, &Runner::Caller, &mut allowance)).unwrap(),
        "DIRECT"
    );

    bytes.push(0xe9);
    std::fs::write(&path, &bytes).unwrap();
    let loaded = load_from(
        &source,
        &Cutoff::after(Arc::clone(&runtime.clock), timeout),
        &runtime,
    );
    assert_eq!(verdict(&loaded), "Fetch(File(TooLong))");
    // What the system says of a file is there, and the path is not.
    std::fs::remove_file(&path).unwrap();
    let loaded = load_from(
        &source,
        &Cutoff::after(Arc::clone(&runtime.clock), timeout),
        &runtime,
    );
    let Loaded::Failed(why) = loaded else {
        panic!("a script without a file");
    };
    assert!(matches!(
        &*why,
        Cause::Fetch(Fetch::File(FileFailure::Open(error)))
            if error.kind() == std::io::ErrorKind::NotFound
    ));
    assert!(!format!("{why:?} {why}").contains("proxy.pac"));
}

/// Nothing interrupts the opening of a pipe that nobody writes to.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_in_time_is_left_behind() {
    let scratch = straumr_test_support::Scratch::new("pac-pipe");
    let path = scratch.path().join("proxy.pac");
    assert!(
        straumr_test_support::HostTool::Mkfifo
            .command()
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().as_str().into());
    let time = Duration::from_secs(2);
    let loaded = straumr_test_support::expire_fifo(&path, time, |clock| {
        let runtime = Runtime::configured(clock.handle(), Default::default());
        load_from(&source, &Cutoff::after(clock.handle(), time), &runtime)
    });
    assert_eq!(verdict(&loaded), "Fetch(File(Deadline))");
}

/// The time runs out behind each of the first readings of the clock in turn,
/// as when the thread is held up there. The request begins among them. What
/// a server does after that is no answer: one taken for unreachable would
/// send everyone past the proxy for a while.
#[test]
fn a_fetch_held_up_past_its_end_is_out_of_time() {
    use std::io::{BufRead, BufReader, Write};
    let server = crate::testing::serve(|peer| {
        let mut peer = BufReader::new(peer);
        let body = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        // Empty if the client gave up before it asked.
        let head: Vec<_> = (&mut peer)
            .lines()
            .map_while(std::result::Result::ok)
            .take_while(|line| !line.is_empty())
            .collect();
        if !head
            .first()
            .is_some_and(|l| l.starts_with("GET /proxy.pac "))
        {
            return;
        }
        let _sent = write!(
            peer.get_mut(),
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
    });
    let address = server.address();
    let load = |path: &str, at| {
        let runtime = Runtime {
            clock: crate::testing::Late::after(at),
            ..Runtime::default()
        };
        let budget = Cutoff::after(Arc::clone(&runtime.clock), Duration::from_secs(5));
        load_from(
            &Source::Location(crate::ScriptLocation::from(
                format!("http://{address}/{path}").as_str(),
            )),
            &budget,
            &runtime,
        )
    };
    assert!(matches!(load("proxy.pac", usize::MAX), Loaded::Script(_)));
    assert!(matches!(load("closes", usize::MAX), Loaded::Unreachable(_)));
    for path in ["proxy.pac", "closes"] {
        for at in 1..=8 {
            // Never as something that is remembered beyond a lookup in a hurry.
            let Loaded::Failed(why) = load(path, at) else {
                panic!("{path} held at {at}");
            };
            assert!(matches!(*why, Cause::Fetch(_)), "{path} held at {at}");
            assert_eq!(why.says(), Says::Time, "{path} held at {at}: {why:?}");
        }
    }
}

const PAC: &str = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
fn plain(status: &str, fields: &str, body: &str) -> Vec<u8> {
    let length = body.len();
    format!("HTTP/1.1 {status}\r\n{fields}Content-Length: {length}\r\n\r\n{body}").into()
}
/// Gives each path its reply and closes, or keeps quiet at `/silent`.
fn answering(replies: Vec<(String, Vec<u8>)>) -> Server {
    answering_and(replies, || {})
}
/// `silent` runs once `/silent` was asked for.
fn answering_and(replies: Vec<(String, Vec<u8>)>, silent: impl Fn() + Send + 'static) -> Server {
    use std::io::{BufRead, BufReader, Write};
    let mut quiet = Vec::new();
    crate::testing::serve(move |peer| {
        let mut peer = BufReader::new(peer);
        let head: Vec<_> = (&mut peer)
            .lines()
            .map_while(std::result::Result::ok)
            .take_while(|line| !line.is_empty())
            .collect();
        let path = head
            .first()
            .and_then(|line| line.split(' ').nth(1))
            .unwrap_or_default();
        if path == "/silent" {
            quiet.push(peer);
            silent();
        } else if let Some((_, reply)) = replies.iter().find(|(p, _)| p == path) {
            drop(peer.get_mut().write_all(reply));
        }
    })
}
pub(super) fn verdict(loaded: &Loaded) -> String {
    match loaded {
        Loaded::Script(_) => "script".into(),
        Loaded::Absent => "absent".into(),
        Loaded::Unreachable(_) => "unreachable".into(),
        Loaded::Failed(why) => shown(why),
    }
}
/// The reason and its number, without what else an error has to say.
fn shown(why: &Cause) -> String {
    match why {
        Cause::Fetch(Fetch::Http(error)) => {
            let after = if error.redirected() {
                " after a redirect"
            } else {
                ""
            };
            format!("Http({:?}){after}", error.kind())
        }
        Cause::Fetch(Fetch::Status(status)) => format!("Status({})", status.as_u16()),
        Cause::Fetch(Fetch::Redirect { status, refusal }) => {
            format!("Redirect({}, {refusal:?})", status.as_u16())
        }
        Cause::Evaluate(ScriptFailure::DoesNotLoad { .. }) => "Evaluate(DoesNotLoad)".into(),
        why => format!("{why:?}"),
    }
}
fn load_from(source: &Source, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    let (helpers, tls) = (HelperEnvironment::process(), TlsPolicy::default());
    load_source(source, budget, runtime, &helpers, &tls).loaded
}

fn cache(clock: Arc<dyn straumr_base::time::Clock>) -> Cache {
    Cache::new(
        clock,
        crate::PacTuning::default(),
        HelperEnvironment::process(),
        TlsPolicy::default(),
        NetworkChanges::default(),
    )
}
fn within(time: Duration) -> (Cutoff, Runtime) {
    let runtime = Runtime::default();
    (Cutoff::after(Arc::clone(&runtime.clock), time), runtime)
}
const SCRIPT_TIME: Duration = Duration::from_secs(20);

/// A lookup that had spent part of its time elsewhere says little about how
/// long a server takes, so only those who shared it get its failure.
#[test]
fn a_failure_in_a_hurry_is_not_kept() {
    use crate::{WorkerFailure as Worker, model::ProxyPacShortage as Shortage};
    let server = answering(vec![("/script".into(), plain("200 OK", "", PAC))]);
    let clock = HandClock::new();
    let cache = cache(clock.handle());
    let target = Target::parse("https://example.test/").unwrap();
    let source = Source::Location(crate::ScriptLocation::from(
        format!("http://{}/script", server.address()).as_str(),
    ));
    for (budget, kept) in [(Budget::Shortened, false), (Budget::Whole, true)] {
        let entry = cache.entry(&source).unwrap();
        let mut time = Allowance::new(clock.handle(), SCRIPT_TIME);
        if budget == Budget::Shortened {
            spend_a_second(&clock, &mut time);
        }
        assert_eq!(time.available(), budget);
        let discovery = source.discovery();
        let load = move |_: &Cutoff| Judged {
            generation: Default::default(),
            discovery,
            loaded: Loaded::failed(Cause::Fetch(Fetch::Deadline)),
        };
        block_on(cache.join(&entry, &Runner::Caller, &mut time, load)).unwrap();
        drop(entry);
        let mut time = Allowance::new(clock.handle(), SCRIPT_TIME);
        assert_eq!(time.available(), Budget::Whole);
        let ask = cache.evaluate(&source, &target, &Runner::Caller, &mut time);
        assert_eq!(block_on(ask).is_err(), kept);
        cache.entries.lock().clear();
    }
    use crate::{SettingsProgramFailure as Program, WpadFailure};
    use std::io::{Error as Io, ErrorKind as Kind};
    use straumr_dial::{ConnectError as Connection, ConnectReason};
    use straumr_http::{Error as Http, Reason};
    let http = |error| Cause::Fetch(Fetch::Http(error));
    let domain = |cause| Cause::Discovery(WpadFailure::Domain { file: None, cause });
    let lease = |why| Cause::Discovery(WpadFailure::Lease(why));
    let file = |why| Cause::Fetch(Fetch::File(why));
    use straumr_dial::socket::{DialError, InvalidAddress};
    use straumr_tls::{
        model::TlsWorkerFailure as TlsWorker,
        tls::{Error as Tls, VerifierUnavailable},
    };
    let handshake = |error: Tls| {
        let peer = straumr_dial::TlsPeer::Origin;
        http(Connection::from_tls(peer, Io::other(error)).into())
    };
    let dialled = |error| {
        let end = straumr_base::time::Deadline::Never;
        let stage = straumr_dial::ConnectorStage::Dial;
        http(Connection::from_dial(stage, error, end).into())
    };
    let io = || Io::from(Kind::PermissionDenied);
    let short = || Io::from(Kind::OutOfMemory);
    for (why, says) in [
        (lease(Program::Deadline), Says::Time),
        (domain(FileFailure::Deadline), Says::Time),
        (file(FileFailure::Deadline), Says::Time),
        (
            http(Http::new(Reason::TotalTimeout { waiting: None })),
            Says::Time,
        ),
        // A local limit says nothing about the source, even on a full budget.
        (file(FileFailure::Worker(Worker::Capacity)), Says::Full),
        (domain(FileFailure::Worker(Worker::Capacity)), Says::Full),
        (lease(Program::Worker(Worker::Capacity)), Says::Full),
        (domain(FileFailure::Worker(Worker::Start(io()))), Says::Host),
        (lease(Program::Worker(Worker::Start(io()))), Says::Host),
        (file(FileFailure::Worker(Worker::Start(io()))), Says::Host),
        (file(FileFailure::Worker(Worker::Stopped)), Says::Host),
        (
            Cause::Evaluate(ScriptFailure::Worker(Worker::Capacity)),
            Says::Full,
        ),
        (Cause::Evaluate(ScriptFailure::Engine), Says::Host),
        (Cause::Evaluate(ScriptFailure::ExecutionLimit), Says::Source),
        (
            Cause::Evaluate(ScriptFailure::Worker(Worker::Start(io()))),
            Says::Host,
        ),
        (
            Cause::Evaluate(ScriptFailure::Worker(Worker::Stopped)),
            Says::Host,
        ),
        (
            Cause::Native(crate::NativePacFailure::WinHttpStart(8)),
            Says::Host,
        ),
        (
            Cause::Native(crate::NativePacFailure::WinHttpCallbackLost),
            Says::Host,
        ),
        (
            Cause::Native(crate::NativePacFailure::CfNetworkCallbackLost),
            Says::Host,
        ),
        // Nor does a host that is out of something, or a TLS policy that cannot be used.
        (file(FileFailure::Open(short())), Says::Host),
        (domain(FileFailure::Read(short())), Says::Host),
        (Cause::Discovery(WpadFailure::Hostname(short())), Says::Host),
        (lease(Program::Spawn(short())), Says::Host),
        (lease(Program::ReadOutput(short())), Says::Host),
        (lease(Program::Wait(short())), Says::Host),
        (lease(Program::Worker(Worker::Stopped)), Says::Host),
        (
            http(Connection::setup(straumr_dial::TlsSetupError::TlsDisabled).into()),
            Says::Here,
        ),
        (
            http(Connection::new(ConnectReason::Socket).into()),
            Says::Host,
        ),
        // What loads its roots got no thread. The kind is that of a wrong policy.
        (
            http(Connection::setup(straumr_dial::TlsSetupError::Worker(io())).into()),
            Says::Host,
        ),
        // Nor do the threads of a handshake, whose failure has the kind of its peer.
        (handshake(Tls::Worker(TlsWorker::Lost)), Says::Host),
        (
            handshake(Tls::Worker(TlsWorker::Start {
                kind: Kind::QuotaExceeded,
                code: None,
            })),
            Says::Host,
        ),
        (handshake(Tls::Worker(TlsWorker::SignerWaits)), Says::Full),
        (
            handshake(Tls::VerifierUnavailable(VerifierUnavailable::new(
                straumr_tls::VerifierLimit::AtOnce,
            ))),
            Says::Full,
        ),
        (
            http(Http::new(Reason::PoolFull(
                straumr_http::PoolLimit::Origins,
            ))),
            Says::Full,
        ),
        // What a verifier of the application lacked is not known.
        (
            handshake(Tls::VerifierUnavailable(VerifierUnavailable::new(io()))),
            Says::Source,
        ),
        (dialled(DialError::Local(io())), Says::Host),
        (
            dialled(DialError::Invalid(InvalidAddress::TooMany)),
            Says::Host,
        ),
        (
            dialled(DialError::Invalid(InvalidAddress::Missing)),
            Says::Here,
        ),
        (
            dialled(DialError::UnknownName(Kind::TimedOut.into())),
            Says::Here,
        ),
        (dialled(DialError::NoRoute(io())), Says::Here),
        (dialled(DialError::Silent(io())), Says::Time),
        (
            http(
                Connection::from_tls(
                    straumr_dial::TlsPeer::Origin,
                    Io::other(straumr_tls::tls::Error::Certificate(
                        straumr_pki::CertificateReason::Expired.into(),
                    )),
                )
                .into(),
            ),
            Says::Source,
        ),
        (lease(Program::ReadOutput(io())), Says::Source),
        (Cause::Evaluate(ScriptFailure::Inconclusive), Says::Here),
        (
            Cause::Evaluate(ScriptFailure::Shortage(Shortage::WorkLimit)),
            Says::Here,
        ),
        (
            Cause::Evaluate(ScriptFailure::Shortage(Shortage::NameThread)),
            Says::Host,
        ),
        (
            Cause::Evaluate(ScriptFailure::Shortage(Shortage::NameLookup)),
            Says::Host,
        ),
        (
            Cause::Evaluate(ScriptFailure::Shortage(Shortage::NameCapacity)),
            Says::Full,
        ),
        // What is no matter of time is kept in any case.
        (
            Cause::Evaluate(ScriptFailure::DoesNotLoad { at: None }),
            Says::Source,
        ),
        (http(Http::new(Reason::Truncated)), Says::Source),
        (lease(Program::Spawn(io())), Says::Source),
        (Cause::Discovery(WpadFailure::Hostname(io())), Says::Source),
        (domain(FileFailure::Open(io())), Says::Source),
    ] {
        assert_eq!(why.says(), says, "{why:?}");
        let failed = Loaded::failed(why);
        let kept = |budget: Budget| {
            let said = failed.says().unwrap();
            budget.keeps(said, Timeout::Off) == Timeout::Off
        };
        assert_eq!(kept(Budget::Shortened), says == Says::Source);
        assert_eq!(
            kept(Budget::Whole),
            matches!(says, Says::Source | Says::Time)
        );
    }
}
/// The client has judged that it was the time. What it found out of TLS by then is evidence.
#[test]
fn a_timeout_with_the_failure_of_a_worker_behind_it_is_one() {
    use straumr_dial::{Connect, ConnectError as Connection, Connector, TlsPeer};
    use straumr_tls::{model::TlsWorkerFailure as TlsWorker, tls::Error as Tls};
    struct Late(Arc<HandClock>, TlsWorker);
    impl Connector for Late {
        fn connect(&self, _: straumr_dial::Target) -> Connect<'_> {
            Box::pin(async {
                self.0.advance(SCRIPT_TIME);
                let error = std::io::Error::other(Tls::Worker(self.1));
                Err(Connection::from_tls(TlsPeer::Origin, error))
            })
        }
    }
    for worker in [TlsWorker::Lost, TlsWorker::SignerWaits] {
        let clock = HandClock::new();
        let client = straumr_http::BlockingClient::try_new(straumr_http::Config {
            connector: Arc::new(Late(Arc::clone(&clock), worker)),
            clock: Some(clock.handle()),
            total_timeout: Timeout::After(SCRIPT_TIME),
            ..straumr_http::Config::default()
        })
        .unwrap();
        let request = straumr_http::Request::get("https://pac.test/").unwrap();
        let error = client.send(request).err().unwrap();
        assert_eq!(error.kind(), straumr_http::ErrorKind::TotalTimeout);
        assert!(matches!(error.tls(), Some((_, Tls::Worker(_)))));
        assert_eq!(Cause::Fetch(Fetch::Http(error)).says(), Says::Time);
    }
}
/// As the read of the settings does it.
fn spend_a_second(clock: &Arc<HandClock>, time: &mut Allowance) {
    let other = Arc::new(Flight::default());
    let pass = Arc::clone(clock);
    let work = move |_: &Cutoff| pass.advance(Duration::from_secs(1));
    block_on(other.join(&Runner::Caller, time, work)).unwrap();
}

/// A caller that had spent most of its time starts the load, and one with all of its
/// own joins it. Both are told the same, and the next one asks again. The other way
/// round it is kept.
#[test]
fn a_shared_load_is_judged_by_the_time_of_who_began_it() {
    let clock = HandClock::new();
    let target = Target::parse("https://example.test/").unwrap();
    for (first_whole, kept) in [(false, false), (true, true)] {
        let cache = Arc::new(cache(clock.handle()));
        let (asked_tx, asked) = mpsc::channel::<()>();
        let (go, wait) = mpsc::channel::<()>();
        let advance = Arc::clone(&clock);
        // It is asked, says nothing, and the time ends.
        let server = answering_and(Vec::new(), move || {
            asked_tx.send(()).unwrap();
            wait.recv().unwrap();
            advance.advance(SCRIPT_TIME);
        });
        let source = Source::Location(crate::ScriptLocation::from(
            format!("http://{}/silent", server.address()).as_str(),
        ));
        let ask = |whole: bool| {
            let (cache, source, target) = (Arc::clone(&cache), source.clone(), target.clone());
            let mut time = Allowance::new(clock.handle(), SCRIPT_TIME);
            if !whole {
                spend_a_second(&clock, &mut time);
            }
            thread::spawn(move || {
                let pool = Runner::apart();
                let asked = cache.evaluate(&source, &target, &pool, &mut time);
                block_on(asked).map(|_| ()).unwrap_err()
            })
        };
        let first = ask(first_whole);
        asked.recv().unwrap();
        let entry = cache.entries.lock().values().next().map(Arc::clone);
        let entry = entry.unwrap();
        let before = Arc::strong_count(&entry);
        let second = ask(!first_whole);
        straumr_test_support::eventually("the second to ask", || {
            Arc::strong_count(&entry) != before
        });
        go.send(()).unwrap();
        let causes = [first, second].map(|asked| match asked.join().unwrap() {
            Error::PacLookup { cause, .. } => cause,
            other => panic!("{other:?}"),
        });
        assert!(Arc::ptr_eq(&causes[0], &causes[1]));
        assert_eq!(shown(&causes[0]), "Http(TotalTimeout)");
        drop(entry);
        let again = cache.entry(&source).unwrap();
        assert_eq!(again.done().is_some(), kept);
    }
}

/// The report of a quarantine finds the script and the places free, and comes also if
/// the caller has gone.
#[test]
fn whoever_is_told_of_a_quarantine_can_ask_again() {
    let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    // The script has the same clock, so its quarantine lasts for the whole test.
    let clock = HandClock::new();
    let tuning = crate::PacScriptTuning::default();
    let script =
        PacScript::with_runtime(text, Timeout::After(SCRIPT_TIME), clock.handle(), tuning).unwrap();
    let script = Arc::new(script);
    // A worker that hangs.
    let (hung, questions) = mpsc::channel();
    block_on(script.shared.worker.enter()).state = State::Running(hung);
    let target = Target::parse("http://a.x/").unwrap();
    let pool = Runner::with_places(1);
    let Runner::Apart(places) = &pool else {
        panic!("no places");
    };
    let budget = Cutoff::after(clock.handle(), SCRIPT_TIME);
    let (told_tx, told) = mpsc::channel();
    let _question = block_on(async {
        let claim = pool.claim_turn(&script.shared.worker).await;
        let (again, free) = (Arc::clone(&script), places.clone());
        let asked = target.clone();
        let mut lookup = Box::pin(claim.run_then(
            move |worker| worker.ask(&asked, &budget),
            move |asked| {
                assert!(matches!(asked, Err(Error::Script(ScriptFailure::NoAnswer))));
                let place = free.try_take().is_some();
                told_tx.send((place, again.find_proxy(&target))).unwrap();
            },
        ));
        assert!(poll_once(&mut lookup).await.is_none());
        // It is out, and stays without an answer. Before that the time would only be spent.
        let question = questions.recv().unwrap();
        drop(lookup);
        question
    });
    clock.advance(SCRIPT_TIME);
    let (place, answer) = told.recv_timeout(straumr_test_support::patience()).unwrap();
    assert!(place);
    assert!(matches!(
        answer,
        Err(Error::Script(ScriptFailure::Quarantined))
    ));
}

/// What it was that ended the thread says nothing about the next target. The script is not
/// set aside for it, and begins anew.
#[test]
fn a_panic_ends_one_question() {
    let broken = Arc::new(Mutex::new(false));
    let now = Arc::clone(&broken);
    let script = PacScript::with_date_sources(
        "var asked = 0;
         function FindProxyForURL(u, h) { if (h == 'bad.x') Date.now(); return 'n' + ++asked; }",
        Timeout::After(SCRIPT_TIME),
        Arc::new(straumr_host::SystemClock),
        crate::PacScriptTuning::default(),
        move || {
            let broken = *now.lock().unwrap();
            assert!(!broken, "a clock of a test");
            0
        },
        |_| 0,
    )
    .unwrap();
    let ask = |host: &str| {
        let target = Target::parse(&format!("http://{host}/")).unwrap();
        let (answer, events) = gather(|| script.find_proxy(&target));
        assert!(events.is_empty(), "no quarantine");
        answer
    };
    let is_gone = |answer| {
        matches!(
            answer,
            Err(Error::Script(ScriptFailure::Worker(
                crate::WorkerFailure::Stopped
            )))
        )
    };
    assert_eq!(ask("a.x").unwrap(), "n1");
    for _ in 0..2 {
        assert_eq!(ask("a.x").unwrap(), "n2");
        *broken.lock().unwrap() = true;
        assert!(is_gone(ask("bad.x")));
        *broken.lock().unwrap() = false;
        assert_eq!(ask("a.x").unwrap(), "n1");
    }
    let loads = PacScript::with_date_sources(
        "Date.now(); function FindProxyForURL() { return 'DIRECT'; }",
        Timeout::After(SCRIPT_TIME),
        Arc::new(straumr_host::SystemClock),
        crate::PacScriptTuning::default(),
        || panic!("a clock of a test"),
        |_| 0,
    );
    assert!(is_gone(loads.map(|_| String::new())));
    // One that ended before it got the question.
    block_on(script.shared.worker.enter()).state = State::Running(mpsc::channel().0);
    assert!(is_gone(ask("a.x")));
    assert_eq!(ask("a.x").unwrap(), "n1");
}

/// The thread is still at the question. Another one would wait behind it, and a logger that
/// asks on that very thread for ever.
#[test]
fn a_thread_that_was_left_with_a_question_gets_no_other() {
    let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    let script = PacScript::new(text, Timeout::After(SCRIPT_TIME)).unwrap();
    let (busy, questions) = mpsc::channel();
    block_on(script.shared.worker.enter()).state = State::Running(busy);
    let target = Target::parse("http://a.x/").unwrap();
    struct Broken;
    // own clock: whoever would sleep on it panics.
    impl straumr_base::time::Clock for Broken {
        fn base(&self) -> straumr_base::time::TimeBase {
            straumr_base::time::TimeBase::System
        }
        fn now(&self) -> Instant {
            crate::testing::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            panic!("a clock of a test")
        }
    }
    let budget = Cutoff::after(Arc::new(Broken), SCRIPT_TIME);
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        block_on(script.shared.worker.enter()).ask(&target, &budget)
    }));
    assert!(asked.is_err());
    assert_eq!(questions.iter().count(), 1);
    assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
}

#[test]
fn a_network_change_detaches_pending_and_completed_loads() {
    let clock = HandClock::new();
    let mut cache = cache(clock.handle());
    cache.failure_ttl = Timeout::Off;
    cache.script_ttl = Timeout::Off;
    for source in [
        Source::Detect,
        Source::Location("http://proxy.test/script".into()),
    ] {
        let old = cache.entry(&source).unwrap();
        cache.network.advance();
        let fresh = cache.entry(&source).unwrap();
        assert!(!Arc::ptr_eq(&old, &fresh));
        for flight in [&fresh, &old] {
            let mut time = Allowance::new(clock.handle(), Timeout::Off);
            let discovery = source.discovery();
            block_on(
                cache.join(flight, &Runner::Caller, &mut time, move |_| Judged {
                    generation: Default::default(),
                    discovery,
                    loaded: Loaded::Absent,
                }),
            )
            .unwrap();
        }
        assert!(Arc::ptr_eq(&fresh, &cache.entry(&source).unwrap()));
        cache.network.advance();
        assert!(!Arc::ptr_eq(&fresh, &cache.entry(&source).unwrap()));
    }
}

/// A script has a thread, and its cache may never be asked again. One that was made for another
/// TLS policy has the same network.
#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn a_network_change_ends_the_scripts_of_every_policy_at_once() {
    let resolver = crate::Resolver::pac_url("http://pac.test/");
    let other = resolver.with_pac_tls(TlsPolicy::default());
    let engines = [&resolver, &other].map(|r| r.engine().unwrap());
    assert!(!Arc::ptr_eq(engines[0], engines[1]));
    let fill = || {
        engines.map(|engine| {
            engine.searched(None);
            engine.scripts().entries.lock().len()
        })
    };
    for changes in [&resolver, &other] {
        assert_eq!(fill(), [1, 1]);
        changes.network_changed();
        assert!(
            engines
                .iter()
                .all(|e| e.scripts().entries.lock().is_empty())
        );
    }
    // What is of this network stays.
    assert_eq!(fill(), [1, 1]);
    for engine in engines {
        engine.retire();
    }
    assert!(
        engines
            .iter()
            .all(|e| e.scripts().entries.lock().len() == 1)
    );
}

/// The entry is gone by then, and with it all that is known of the load but by this thread.
#[test]
fn a_load_does_not_begin_itself_on_another_network() {
    let clock = HandClock::new();
    let cache = Arc::new(cache(clock.handle()));
    let entry = cache.entry(&Source::Detect).unwrap();
    let own = Arc::clone(&cache);
    let time = Allowance::new(clock.handle(), SCRIPT_TIME);
    let mut nested = time.clone();
    let absent = || Judged {
        generation: Default::default(),
        discovery: crate::PacDiscovery::Wpad(None),
        loaded: Loaded::Absent,
    };
    let load = move |_: &Cutoff| {
        own.network.advance();
        own.retire();
        let again = own.entry(&Source::Detect).unwrap();
        let refused = own.join(&again, &Runner::Caller, &mut nested, move |_| absent());
        assert!(matches!(block_on(refused), Err(NotRun::NoPlace)));
        // Another script is another matter.
        let other = own
            .entry(&Source::Location("http://other.test/".into()))
            .unwrap();
        let loads = own.join(&other, &Runner::Caller, &mut nested, move |_| absent());
        assert!(block_on(loads).is_ok());
        absent()
    };
    assert!(block_on(cache.join(&entry, &Runner::Caller, &mut time.clone(), load)).is_ok());
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn portable_runtime_inputs_survive_cache_replacement() {
    let mut tuning = crate::PacTuning {
        script_ttl: Timeout::Off,
        ..Default::default()
    };
    tuning.script.dns_ttl = Timeout::Off;
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tuning.script.inputs = crate::PacInputs::default()
        .dates(|| 946684800000, |_| 0)
        .dns(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(vec!["192.0.2.7".parse().unwrap()])
        })
        .probe(|peer| Ok(peer.is_ipv4().then_some("192.0.2.9".parse().unwrap())));
    let resolver=crate::Resolver::builder().pac_tuning(tuning).pac_script(
        "function FindProxyForURL(u,h){ if (new Date().getUTCFullYear()===2000 && dnsResolve(h)==='192.0.2.7' && myIpAddress()==='192.0.2.9') return 'DIRECT'; throw 1; }"
    );
    let target = Target::parse("http://private.test").unwrap();
    // The names are of the network too.
    for networks in 1..=2 {
        for _ in 0..2 {
            assert_eq!(resolver.lookup(&target).unwrap(), [crate::Route::Direct]);
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), networks);
        }
        resolver.network_changed();
    }
}

#[test]
fn standalone_script_rejects_discovery_callbacks_before_loading() {
    let mut tuning = crate::PacScriptTuning::default();
    tuning.inputs = tuning.inputs.hostname(|_| panic!("unexpected discovery"));
    let result = PacScript::with_runtime(
        "",
        Timeout::After(SCRIPT_TIME),
        HandClock::new().handle(),
        tuning,
    );
    assert!(matches!(
        result,
        Err(Error::Script(ScriptFailure::DiscoveryInputs))
    ));
}
