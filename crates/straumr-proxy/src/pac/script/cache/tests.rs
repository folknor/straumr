use super::super::{load, testing::*};
use super::*;
use crate::error::{FileFailure, PacFailureCause as Cause, PacFetchFailure as Fetch, Says};
use crate::work::Budget;
use crate::{WpadCandidate, pac::wpad::Candidate};
use futures_lite::future::{block_on, poll_once};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_test_support::HandClock;
fn cache(clock: straumr_base::Shared<dyn straumr_base::time::Clock>) -> Cache {
    Cache::new(
        clock,
        crate::PacTuning::default(),
        HelperEnvironment::process(),
        TlsPolicy::default(),
        NetworkChanges::default(),
    )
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
        Loaded::failed(Cause::Discovery(crate::WpadFailure::Hostname(error.into())))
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
    let cache = cache(straumr_base::Shared::new(Arc::new(
        straumr_host::SystemClock,
    )));
    let target = Target::parse("https://example.test/").unwrap();
    let timeout = SCRIPT_TIME;
    let ask = |source: &Source| {
        let mut time = Allowance::new(cache.runtime.clock.clone(), timeout);
        block_on(cache.evaluate(source, &target, &Runner::Caller, &mut time))
    };
    // Malformed locations are refused before admission. Prime the cache
    // with a failed load for each checked key, without touching the network.
    let url = |i| format!("http://pac.test/{i}");
    for i in 0..2 * limits::CACHED_SCRIPTS {
        let key = Source::Location(url(i).as_str().into());
        let mut time = Allowance::new(cache.runtime.clock.clone(), timeout);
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
    let clock: straumr_base::Shared<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::SystemClock).into();
    let cache = cache(clock.clone());
    let target = Target::parse("https://example.test/").unwrap();
    let none = Runner::with_places(0);
    let time = || Allowance::new(clock.clone(), Duration::from_secs(5));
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

/// A script that discovery found is told apart by its place, also when it is loaded
/// already and only its answer fails.
#[test]
fn a_failed_answer_names_the_candidate_that_gave_the_script() {
    let server = answering(vec![(
        "/script".into(),
        plain("200 OK", "", "function FindProxyForURL() { throw 1; }"),
    )]);
    let url = format!("http://{}/script", server.address());
    let clock: straumr_base::Shared<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::SystemClock).into();
    let cache = cache(clock.clone());
    let target = Target::parse("https://example.test/").unwrap();
    let at = WpadCandidate::Guess {
        index: crate::model::CandidateIndex::new(2),
    };
    let runtime = cache.runtime.clone();
    let load = move |budget: &Cutoff| {
        load::discovery::search(
            [Ok(Candidate::fixture(at, url))],
            budget,
            &runtime,
            &TlsPolicy::default(),
        )
    };
    let mut time = Allowance::new(clock.clone(), SCRIPT_TIME);
    let entry = cache.entry(&Source::Detect).unwrap();
    block_on(entry.join(&Runner::Caller, &mut time, load)).unwrap();
    for _ in 0..2 {
        let mut time = Allowance::new(clock.clone(), SCRIPT_TIME);
        let ask = cache.evaluate(&Source::Detect, &target, &Runner::Caller, &mut time);
        let Err(error) = block_on(ask) else {
            panic!("the script throws");
        };
        assert!(matches!(
            &error,
            Error::PacLookup { discovery: crate::PacDiscovery::Wpad(Some(found)), cause }
                if *found == at && matches!(**cause, Cause::Evaluate(ScriptFailure::Threw { .. }))
        ));
        assert!(error.to_string().contains("index 2"), "{error}");
    }
}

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
        let retired = std::mem::take(&mut *cache.entries.lock());
        drop(retired);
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
        (
            domain(FileFailure::Worker(Worker::Start(io().into()))),
            Says::Host,
        ),
        (
            lease(Program::Worker(Worker::Start(io().into()))),
            Says::Host,
        ),
        (
            file(FileFailure::Worker(Worker::Start(io().into()))),
            Says::Host,
        ),
        (file(FileFailure::Worker(Worker::Stopped)), Says::Host),
        (
            Cause::Evaluate(ScriptFailure::Worker(Worker::Capacity)),
            Says::Full,
        ),
        (Cause::Evaluate(ScriptFailure::Engine), Says::Host),
        (Cause::Evaluate(ScriptFailure::ExecutionLimit), Says::Source),
        (
            Cause::Evaluate(ScriptFailure::Worker(Worker::Start(io().into()))),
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
        (file(FileFailure::Open(short().into())), Says::Host),
        (domain(FileFailure::Read(short().into())), Says::Host),
        (
            Cause::Discovery(WpadFailure::Hostname(short().into())),
            Says::Host,
        ),
        (lease(Program::Spawn(short().into())), Says::Host),
        (lease(Program::ReadOutput(short().into())), Says::Host),
        (lease(Program::Wait(short().into())), Says::Host),
        (lease(Program::Worker(Worker::Stopped)), Says::Host),
        (
            http(Connection::setup(straumr_dial::TlsSetupError::TlsDisabled).into()),
            Says::Here,
        ),
        (
            http(Connection::new(ConnectReason::Socket).into()),
            Says::Host,
        ),
        // What loads its roots got no thread.
        (
            http(Connection::setup(straumr_dial::TlsSetupError::Worker(io().into())).into()),
            Says::Host,
        ),
        // The same goes for the threads of a handshake.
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
        // A verifier that could not check is local even without evidence of a limit.
        (
            handshake(Tls::VerifierUnavailable(VerifierUnavailable::new(io()))),
            Says::Host,
        ),
        (handshake(Tls::NoVerificationTime), Says::Host),
        (dialled(DialError::Local(io().into())), Says::Host),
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
        (dialled(DialError::NoRoute(io().into())), Says::Here),
        (dialled(DialError::Silent(io().into())), Says::Time),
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
        (lease(Program::ReadOutput(io().into())), Says::Source),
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
        (lease(Program::Spawn(io().into())), Says::Source),
        (
            Cause::Discovery(WpadFailure::Hostname(io().into())),
            Says::Source,
        ),
        (domain(FileFailure::Open(io().into())), Says::Source),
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
        straumr_test_wait::eventually("the second to ask", || Arc::strong_count(&entry) != before);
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
