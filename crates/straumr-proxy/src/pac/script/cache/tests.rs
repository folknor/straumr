use super::super::*;
use super::*;
use crate::{FileFailure, PacFetchFailure as Fetch, pac::wpad::Candidate};
use futures_lite::future::{block_on, poll_once};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

fn run(body: &str, url: &str) -> Result<String> {
    let text = format!("function FindProxyForURL(url, host) {{ {body} }}");
    PacScript::new(&text, Duration::from_secs(5))?.find_proxy(&Target::parse(url)?)
}
#[test]
fn script_dates_use_the_same_sources_on_load_calls_and_restart() {
    // Friday, 31 December 2021 at 17:59:59 UTC. Local time is Saturday.
    let now = Arc::new(Mutex::new(1_640_973_599_000_i64));
    let wall = Arc::clone(&now);
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let script = PacScript::with_date_sources(
        "var loaded = Date.now();
         function FindProxyForURL() {
           return [loaded, new Date().getTime(), timeRange(9,17,'GMT'),
                   timeRange(23,1), timeRange(23,0,1,0),
                   weekdayRange('FRI','GMT'), weekdayRange('SAT'),
                   dateRange('DEC','GMT'), dateRange('JAN'), dateRange('DEC','JAN'),
                   new Date().getTimezoneOffset(), new Date(1640973600000).getTimezoneOffset()].join(' ');
         }",
        LONG,
        Arc::clone(&clock),
        crate::PacScriptTuning::default(),
        move || *wall.lock().unwrap(),
        |seconds| {
            if seconds < 1_640_973_600 {
                23_400
            } else {
                25_200
            }
        },
    )
    .unwrap();
    let target = Target::parse("http://a.x/").unwrap();
    assert_eq!(
        script.find_proxy(&target).unwrap(),
        "1640973599000 1640973599000 true false true true true true true true -390 -420"
    );
    *now.lock().unwrap() += 1000;
    assert_eq!(
        script.find_proxy(&target).unwrap(),
        "1640973599000 1640973600000 false false true true true true true true -420 -420"
    );
    block_on(script.worker.enter()).state = State::Stuck(Cutoff::after(clock, Duration::ZERO));
    assert_eq!(
        script.find_proxy(&target).unwrap(),
        "1640973600000 1640973600000 false false true true true true true true -420 -420"
    );
}

#[test]
fn dns_releases_the_cache_before_calling_the_clock() {
    /// It stands still, so the lookup has its answer however late its thread gets to run.
    struct Checking(Instant);
    impl straumr_http::Clock for Checking {
        fn now(&self) -> Instant {
            NAMES.with(|names| assert!(names.try_borrow_mut().is_ok()));
            self.0
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(Checking(crate::testing::monotonic_now()));
    let found = IpAddr::from([192, 0, 2, 1]);
    RUNTIME.set(Runtime {
        clock: Arc::clone(&clock),
        resolver: Arc::new(move |host| {
            assert_eq!(host, "office");
            Ok(vec![found])
        }),
        ..Runtime::default()
    });
    arm(Cutoff::after(clock, LONG), false);
    assert_eq!(resolve("office").unwrap(), [found]);
}

#[test]
fn discovery_clock_is_called_outside_the_script_cache_lock() {
    #[derive(Default)]
    struct Checking(std::sync::OnceLock<std::sync::Weak<Cache>>);
    impl straumr_http::Clock for Checking {
        fn now(&self) -> Instant {
            if let Some(cache) = self.0.get().and_then(std::sync::Weak::upgrade) {
                assert!(cache.entries.try_lock().is_some());
            }
            crate::testing::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let clock = Arc::new(Checking::default());
    let cache = Arc::new(Cache::new(
        Arc::<Checking>::clone(&clock),
        crate::PacTuning::default(),
        HelperEnvironment::default(),
        TlsPolicy::default(),
    ));
    clock.0.set(Arc::downgrade(&cache)).unwrap();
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
    let clock = straumr_test_support::HandClock::new();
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
        let mut time = Allowance::new(clock.handle(), LONG);
        let load = move |_: &Cutoff| Judged {
            candidate: None,
            loaded,
        };
        block_on(entry.join(&Runner::Caller, &mut time, load));
    };
    // By its age.
    fill(&Source::Detect, failure());
    assert!(dropped.try_recv().is_err());
    clock.advance(crate::PacTuning::default().failure_ttl);
    let other = |i: usize| Source::Location(format!("http://{i}.test/"));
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
    let cache = cache(Arc::new(straumr_http::SystemClock));
    let target = Target::parse("https://example.test/").unwrap();
    let timeout = LONG;
    let ask = |source: &Source| {
        let mut time = Allowance::new(Arc::clone(&cache.runtime.clock), timeout);
        block_on(cache.evaluate(source, &target, &Runner::Caller, &mut time))
    };
    for i in 0..2 * limits::CACHED_SCRIPTS {
        let location = Source::Location(format!("invalid URL {i}"));
        assert!(matches!(
            ask(&location),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, Cause::Fetch(Fetch::Location))
        ));
    }
    assert_eq!(cache.entries.lock().len(), limits::CACHED_SCRIPTS);
    let text = Source::Text(format!("invalid URL {}", 2 * limits::CACHED_SCRIPTS - 1));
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
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let cache = cache(Arc::clone(&clock));
    let target = Target::parse("https://example.test/").unwrap();
    let none = Runner::with_places(0);
    let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
    let text = |i| {
        Source::Text(format!(
            "function FindProxyForURL(u, h) {{ return 'DIRECT'; }} // {i}"
        ))
    };
    block_on(async {
        for i in 0..=limits::CACHED_SCRIPTS {
            let (source, mut time) = (text(i), time());
            let ask = cache.evaluate(&source, &target, &none, &mut time);
            assert!(poll_once(ask).await.is_none());
        }
        let source = text(limits::CACHED_SCRIPTS + 1);
        let pool = Runner::pool();
        let answer = cache.evaluate(&source, &target, &pool, &mut time()).await;
        assert!(matches!(answer.unwrap(), Pac::Routes(_)));
    });
}

/// A caller that gives up while another one has the script is not asked
/// for afterwards. The script counts its calls.
#[test]
fn an_abandoned_caller_leaves_the_queue() {
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let script = PacScript::new(text, Duration::from_secs(5)).unwrap();
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
    let target = Target::parse("https://example.test/").unwrap();
    let pool = Runner::pool();
    block_on(async {
        let turn = Runner::Caller.claim_turn(&script.worker).await;
        for _ in 0..3 {
            let mut time = time();
            assert!(
                poll_once(script.find_on(&target, &pool, &mut time))
                    .await
                    .is_none()
            );
        }
        drop(turn);
        let answer = script.find_on(&target, &pool, &mut time()).await;
        assert_eq!(answer.unwrap(), "1");
    });
}

/// The same behind a caller that has the script on its own thread, held
/// there by its clock.
#[test]
fn an_abandoned_caller_leaves_the_queue_behind_a_synchronous_one() {
    struct Held(Mutex<Option<(Sender<()>, Receiver<()>)>>);
    impl straumr_http::Clock for Held {
        fn now(&self) -> Instant {
            if let Some((entered, release)) = self.0.lock().unwrap().take() {
                entered.send(()).unwrap();
                release.recv().unwrap();
            }
            crate::testing::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let limit = Duration::from_secs(5);
    let script = PacScript::new(text, limit).unwrap();
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let time = || Allowance::new(Arc::clone(&clock), limit);
    let target = Target::parse("https://example.test/").unwrap();
    let pool = Runner::pool();
    let (entered_tx, entered) = mpsc::channel();
    let (release, hold) = mpsc::channel();
    let held = Arc::new(Held(Mutex::new(Some((entered_tx, hold)))));
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            let mut time = Allowance::new(held, limit);
            block_on(script.find_on(&target, &Runner::Caller, &mut time))
        });
        entered.recv().unwrap();
        block_on(async {
            let mut own = time();
            let ask = script.find_on(&target, &pool, &mut own);
            assert!(poll_once(ask).await.is_none());
            release.send(()).unwrap();
            assert_eq!(first.join().unwrap().unwrap(), "1");
            let answer = script.find_on(&target, &pool, &mut time()).await;
            assert_eq!(answer.unwrap(), "2");
        });
    });
}

#[test]
fn functions() {
    for (expression, expected) in [
        ("url + ' ' + host", "https://a.b.x/ a.b.x"),
        ("dnsDomainIs(host, '.B.x')", "true"),
        ("dnsDomainIs(host, '.c.x')", "false"),
        ("shExpMatch(host, '*.b.?')", "true"),
        ("shExpMatch(url, 'http:*')", "false"),
        ("isPlainHostName('intranet')", "true"),
        ("isPlainHostName(host)", "false"),
        ("localHostOrDomainIs('www', 'www.x')", "true"),
        ("localHostOrDomainIs('www.y', 'www.x')", "false"),
        ("dnsDomainLevels(host)", "2"),
        ("isInNet('10.1.2.3', '10.1.0.0', '255.255.0.0')", "true"),
        ("isInNet('10.2.2.3', '10.1.0.0', '255.255.0.0')", "false"),
        ("isInNet('10.1.2.3', 'x', '255.0.0.0')", "false"),
        ("isInNetEx('2001:db8::5', '2001:db8::/32')", "true"),
        ("isInNetEx('10.1.2.3', '11.0.0.0/8')", "false"),
        (
            "sortIpAddressList('10.0.0.9; 10.0.0.10;::1')",
            "::1;10.0.0.9;10.0.0.10",
        ),
        ("convert_addr('1.2.3.4')", "16909060"),
        // Signed int32, and a group that is not a number is 0.
        ("convert_addr('255.255.255.255')", "-1"),
        ("convert_addr('1.x.3.4')", "16777988"),
        ("convert_addr('0x10.0.0.1')", "268435457"),
        ("localHostOrDomainIs('www.x', 'www.x.y')", "true"),
        ("localHostOrDomainIs('ww', 'www.x')", "false"),
        ("localHostOrDomainIs('WWW', 'www.x')", "true"),
        ("isValidIpAddress('010.001.002.003')", "true"),
        ("isValidIpAddress('256.1.2.3')", "false"),
        ("isValidIpAddress('1.2.3')", "false"),
        ("isValidIpAddress('1.2.3.4.5')", "false"),
        ("isValidIpAddress('::1')", "false"),
        ("isInNet('010.1.2.3', '10.1.0.0', '255.255.0.0')", "true"),
        // `?` is one character, not one byte, and nothing else is special.
        ("shExpMatch('bücher.de', 'b?cher.de')", "true"),
        ("shExpMatch('bü', 'b??')", "false"),
        ("shExpMatch('vpn7.corp', 'vpn[0-9].corp')", "false"),
        ("shExpMatch('a.corp', 'a.corp|b.corp')", "false"),
        ("shExpMatch('foo5.jpg', '*o?.jpg')", "true"),
        ("shExpMatch('foo.jpg', '.jpg')", "false"),
        ("dnsResolve('192.0.2.7')", "192.0.2.7"),
        ("isResolvable('192.0.2.7')", "true"),
        ("myIpAddress().split('.').length", "4"),
        ("weekdayRange('SUN', 'SAT')", "true"),
        ("weekdayRange('XXX')", "false"),
        ("timeRange(0, 23)", "true"),
        ("dateRange('JAN', 'DEC', 'GMT')", "true"),
        ("dateRange(1999)", "false"),
    ] {
        let answer = run(
            &format!("return '' + ({expression});"),
            "https://a.b.x/secret?q",
        );
        assert_eq!(answer.unwrap(), expected, "{expression}");
    }
    assert_eq!(run("return '';", "http://a.x/").unwrap(), "");
    for bad in [
        "",
        "return null;",
        "return 5;",
        "throw url;",
        "return missing;",
        "return f(",
    ] {
        assert!(run(bad, "http://a.x/").is_err(), "{bad}");
    }
    assert!(PacScript::new("var x = 1;", Duration::from_secs(5)).is_err());
    assert!(
        PacScript::new(
            &" ".repeat(limits::SCRIPT_BYTES + 1),
            Duration::from_secs(5)
        )
        .is_err()
    );
}
#[test]
fn file_size_is_checked_before_latin1_decoding() {
    let scratch = straumr_test_support::Scratch::new("pac-latin1");
    let path = scratch.path().join("proxy.pac");
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().into());
    let timeout = LONG;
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
    assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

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
        straumr_test_support::require_peer("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let source = Source::Location(url::Url::from_file_path(&path).unwrap().into());
    // Lets go of whoever still waits for a writer. For reading as well, or
    // it would wait for a reader itself.
    let (done, wait) = mpsc::channel::<()>();
    let writer = thread::spawn(move || {
        let _released = wait.recv_timeout(Duration::from_secs(10));
        let both = std::fs::File::options().read(true).write(true).open(path);
        drop(both.unwrap());
    });
    let (budget, runtime) = within(Duration::from_millis(50));
    let loaded = load_from(&source, &budget, &runtime);
    assert_eq!(verdict(&loaded), "Fetch(File(Deadline))");
    drop(done);
    writer.join().unwrap();
}

/// The time runs out behind each of the first readings of the clock in turn,
/// as when the thread is held up there. The request begins among them. What
/// a server does after that is no answer: one taken for unreachable would
/// send everyone past the proxy for a while.
#[test]
fn a_fetch_held_up_past_its_end_is_out_of_time() {
    use std::io::{BufRead, BufReader, Write};
    struct Held {
        start: Instant,
        reads: Mutex<usize>,
        at: usize,
    }
    impl straumr_http::Clock for Held {
        fn now(&self) -> Instant {
            let mut reads = self.reads.lock().unwrap();
            *reads += 1;
            let held = if *reads > self.at { 10 } else { 0 };
            self.start + Duration::from_secs(held)
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let server = crate::testing::Server::new(|peer| {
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
        let clock = Arc::new(Held {
            start: crate::testing::monotonic_now(),
            reads: Mutex::default(),
            at,
        });
        let runtime = Runtime {
            clock,
            ..Runtime::default()
        };
        let budget = Cutoff::after(Arc::clone(&runtime.clock), Duration::from_secs(5));
        load_from(
            &Source::Location(format!("http://{address}/{path}")),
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
fn answering(replies: Vec<(String, Vec<u8>)>) -> crate::testing::Server {
    answering_and(replies, || {})
}
/// `silent` runs once `/silent` was asked for.
fn answering_and(
    replies: Vec<(String, Vec<u8>)>,
    silent: impl Fn() + Send + 'static,
) -> crate::testing::Server {
    use std::io::{BufRead, BufReader, Write};
    let mut quiet = Vec::new();
    crate::testing::Server::new(move |peer| {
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
        Loaded::Hurried(why) => format!("hurried {}", shown(why)),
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
    let (helpers, tls) = (HelperEnvironment::default(), TlsPolicy::default());
    load_source(source, budget, runtime, &helpers, &tls).loaded
}
fn search(
    candidates: impl IntoIterator<Item = crate::pac::wpad::Found>,
    budget: &Cutoff,
    runtime: &Runtime,
) -> Judged {
    fetch::search(candidates, budget, runtime, &TlsPolicy::default())
}
fn cache(clock: Arc<dyn straumr_http::Clock>) -> Cache {
    Cache::new(
        clock,
        crate::PacTuning::default(),
        HelperEnvironment::default(),
        TlsPolicy::default(),
    )
}
fn lease(url: String) -> Candidate {
    Candidate {
        at: WpadCandidate::Lease { index: 0 },
        url,
    }
}
fn guess(url: String) -> Candidate {
    Candidate {
        at: WpadCandidate::Guess { index: 0 },
        url,
    }
}
fn within(time: Duration) -> (Cutoff, Runtime) {
    let runtime = Runtime::default();
    (Cutoff::after(Arc::clone(&runtime.clock), time), runtime)
}
const LONG: Duration = Duration::from_secs(20);

/// What a server says is judged by who named the address. A guess may meet
/// a server that has nothing to do with it, and only one that says so, or
/// that gives something else than a script, lets the search go on.
#[test]
fn an_answer_is_judged_by_who_named_the_address() {
    const TRUNCATED: &str = "Http(Truncated)";
    const CODING: &str = "Fetch(ContentCoding)";
    const BROKEN: &str = "Evaluate(DoesNotLoad)";
    const LIMIT: &str = "Evaluate(Limit)";
    const PAC_TYPE: &str = "Content-Type: Application/x-ns-proxy-autoconfig; a=b\r\n";
    const GZIP: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 43, 205, 75, 46, 201, 204, 207, 83, 112, 203, 204,
        75, 9, 40, 202, 175, 168, 116, 203, 47, 10, 13, 242, 209, 40, 213, 81, 200, 208, 84, 168,
        86, 40, 74, 45, 41, 45, 202, 83, 80, 119, 241, 12, 114, 117, 14, 81, 183, 86, 168, 5, 0,
        115, 161, 240, 85, 51, 0, 0, 0,
    ];
    let dead = straumr_test_support::ClosedPort::new();
    let ok = |body: &str| plain("200 OK", "", body);
    let to = |place: &str| plain("302 Found", &format!("Location: {place}\r\n"), "");
    let gzipped = [
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ",
        GZIP.len().to_string().as_bytes(),
        b"\r\n\r\n",
        GZIP,
    ]
    .concat();
    let mut cases = vec![
        ("script", ok(PAC), "script", "script"),
        // It never spells the name, and works.
        (
            "computed",
            ok("this['FindProxyFor' + 'URL'] = function () { return 'DIRECT'; }"),
            "script",
            "script",
        ),
        ("gzip", gzipped, "script", "script"),
        (
            "identity",
            plain("200 OK", "Content-Encoding: identity\r\n", PAC),
            "script",
            "script",
        ),
        (
            "unknown-coding",
            plain("200 OK", "Content-Encoding: x\r\n", "x"),
            CODING,
            CODING,
        ),
        // Not a script, though the second parses and throws.
        ("page", ok("<html>welcome</html>"), "absent", BROKEN),
        ("word", ok("OK"), "absent", BROKEN),
        ("nothing", ok(""), "absent", BROKEN),
        // A script, and broken.
        ("syntax", ok("function FindProxyForURL( {"), BROKEN, BROKEN),
        ("throws", ok(&format!("{PAC} throw 1;")), BROKEN, BROKEN),
        ("declared", plain("200 OK", PAC_TYPE, "x"), BROKEN, BROKEN),
        (
            "declared-second",
            plain("200 OK", &format!("Content-Type: a/b\r\n{PAC_TYPE}"), "x"),
            BROKEN,
            BROKEN,
        ),
        // Stopped by a limit of this side, so nobody knows what it was.
        (
            "deep",
            ok("function f() { f(); } f();"),
            "Evaluate(ExecutionLimit)",
            "Evaluate(ExecutionLimit)",
        ),
        (
            "glob",
            ok("shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*');"),
            LIMIT,
            LIMIT,
        ),
        (
            "caught",
            ok(
                "try { shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*'); }
                catch (e) {} throw 1;",
            ),
            LIMIT,
            LIMIT,
        ),
        ("closes", Vec::new(), "unreachable", "unreachable"),
        (
            "half-a-head",
            b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(),
            TRUNCATED,
            TRUNCATED,
        ),
        (
            "half-a-body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx".to_vec(),
            TRUNCATED,
            TRUNCATED,
        ),
        (
            "too-long",
            ok(&" ".repeat(limits::SCRIPT_BYTES + 1)),
            "Fetch(TooLong)",
            "Fetch(TooLong)",
        ),
        ("not-http", b"SSH-2.0-x\r\n".to_vec(), TRUNCATED, TRUNCATED),
        ("to-script", to("/script"), "script", "script"),
        ("to-page", to("/page"), "absent", BROKEN),
        ("to-404", to("/404"), "absent", "Status(404)"),
        ("to-503", to("/503"), "Status(503)", "Status(503)"),
        (
            "to-closes",
            to("/closes"),
            "Http(Truncated) after a redirect",
            "Http(Truncated) after a redirect",
        ),
        (
            "to-dead",
            to(&format!("http://{}/", dead.address())),
            "Http(Connect) after a redirect",
            "Http(Connect) after a redirect",
        ),
        (
            "to-itself",
            to("/to-itself"),
            "Redirect(302, TooManyRedirects)",
            "Redirect(302, TooManyRedirects)",
        ),
        (
            "to-nowhere",
            to("/%zz"),
            "Redirect(302, InvalidLocation)",
            "Redirect(302, InvalidLocation)",
        ),
    ];
    const STATUSES: [&str; 14] = [
        "404", "410", "421", "204", "206", "302", "400", "401", "403", "407", "408", "429", "500",
        "503",
    ];
    let refused = STATUSES.map(|status| format!("Status({status})"));
    for (i, status) in STATUSES.into_iter().enumerate() {
        let refused = refused[i].as_str();
        let guess = if i < 3 { "absent" } else { refused };
        // A script in the body of a refusal is not taken.
        let reply = match status {
            "204" => b"HTTP/1.1 204 X\r\n\r\n".to_vec(),
            _ => plain(&format!("{status} X"), "", PAC),
        };
        cases.push((status, reply, guess, refused));
    }
    let server = answering(
        cases
            .iter()
            .map(|(path, reply, ..)| (format!("/{path}"), reply.clone()))
            .collect(),
    );
    for (path, _, guessed, leased) in &cases {
        let url = format!("http://{}/{path}", server.address());
        for (candidate, expected) in [(guess(url.clone()), guessed), (lease(url.clone()), leased)] {
            let (budget, runtime) = within(LONG);
            let at = candidate.at;
            let judged = search([Ok(candidate)], &budget, &runtime);
            // What is not there is passed over, however that is known.
            let expected = match *expected {
                "unreachable" => "absent",
                expected => expected,
            };
            assert_eq!(verdict(&judged.loaded), expected, "{path}, {at:?}");
            let decided = (expected != "absent").then_some(at);
            assert_eq!(judged.candidate, decided, "{path}");
        }
        // A script that somebody named is judged as a leased one.
        let (budget, runtime) = within(LONG);
        let loaded = load_from(&Source::Location(url), &budget, &runtime);
        assert_eq!(verdict(&loaded), *leased, "{path}");
    }
}

/// A lookup that had spent part of its time elsewhere says little about how
/// long a server takes, so only those who shared it get its failure.
#[test]
fn a_failure_in_a_hurry_is_not_kept() {
    use crate::WorkerFailure as Worker;
    struct Manual(Mutex<Instant>);
    impl straumr_http::Clock for Manual {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let server = answering(vec![("/script".into(), plain("200 OK", "", PAC))]);
    let clock = Arc::new(Manual(Mutex::new(crate::testing::monotonic_now())));
    let cache = cache(Arc::<Manual>::clone(&clock));
    let target = Target::parse("https://example.test/").unwrap();
    let source = Source::Location(format!("http://{}/script", server.address()));
    for (whole, kept) in [(false, false), (true, true)] {
        let entry = cache.entry(&source).unwrap();
        let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
        let load = move |_: &Cutoff| Judged {
            candidate: None,
            loaded: Loaded::failed(Cause::Fetch(Fetch::Deadline)).on(whole),
        };
        block_on(entry.join(&Runner::Caller, &mut time, load));
        drop(entry);
        let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
        assert!(time.is_whole());
        let ask = cache.evaluate(&source, &target, &Runner::Caller, &mut time);
        assert_eq!(block_on(ask).is_err(), kept);
        cache.entries.lock().clear();
    }
    use crate::{SettingsProgramFailure as Program, WpadFailure};
    use std::io::{Error as Io, ErrorKind as Kind};
    let http = |kind| Cause::Fetch(Fetch::Http(straumr_http::Error::new(kind)));
    let domain = |cause| Cause::Discovery(WpadFailure::Domain { file: None, cause });
    let lease = |why| Cause::Discovery(WpadFailure::Lease(why));
    let file = |why| Cause::Fetch(Fetch::File(why));
    let io = || Io::from(Kind::PermissionDenied);
    let short = || Io::from(Kind::OutOfMemory);
    for (why, says) in [
        (lease(Program::Deadline), Says::Time),
        (domain(FileFailure::Deadline), Says::Time),
        (file(FileFailure::Deadline), Says::Time),
        (http(straumr_http::ErrorKind::TotalTimeout), Says::Time),
        // A local limit says nothing about the source, even on a full budget.
        (file(FileFailure::Worker(Worker::Capacity)), Says::Here),
        (domain(FileFailure::Worker(Worker::Capacity)), Says::Here),
        (lease(Program::Worker(Worker::Capacity)), Says::Here),
        (domain(FileFailure::Worker(Worker::Start(io()))), Says::Here),
        (lease(Program::Worker(Worker::Start(io()))), Says::Here),
        (file(FileFailure::Worker(Worker::Start(io()))), Says::Here),
        (file(FileFailure::Worker(Worker::Stopped)), Says::Here),
        (Cause::Evaluate(ScriptFailure::WorkerCapacity), Says::Here),
        (
            Cause::Evaluate(ScriptFailure::WorkerStart(io())),
            Says::Here,
        ),
        // Nor does a host that is out of something, or a TLS policy that cannot be used.
        (file(FileFailure::Open(short())), Says::Here),
        (domain(FileFailure::Read(short())), Says::Here),
        (lease(Program::Spawn(short())), Says::Here),
        (lease(Program::ReadOutput(Some(short()))), Says::Here),
        (lease(Program::ReadOutput(None)), Says::Here),
        (http(straumr_http::ErrorKind::TlsSetup), Says::Here),
        (
            http(straumr_http::ErrorKind::Local(
                straumr_http::LocalKind::Socket,
            )),
            Says::Here,
        ),
        (
            http(straumr_http::ErrorKind::OriginCertificate),
            Says::Source,
        ),
        (lease(Program::ReadOutput(Some(io()))), Says::Source),
        (Cause::Evaluate(ScriptFailure::Limit), Says::Here),
        // What is no matter of time is kept in any case.
        (
            Cause::Evaluate(ScriptFailure::DoesNotLoad { at: None }),
            Says::Source,
        ),
        (http(straumr_http::ErrorKind::Truncated), Says::Source),
        (lease(Program::Spawn(io())), Says::Source),
        (Cause::Discovery(WpadFailure::Hostname(io())), Says::Source),
        (domain(FileFailure::Open(io())), Says::Source),
    ] {
        assert_eq!(why.says(), says, "{why:?}");
        let (hurried, whole) = (Loaded::failed(why).on(false), says != Says::Here);
        assert_eq!(matches!(hurried, Loaded::Failed(_)), says == Says::Source);
        if let Loaded::Failed(why) | Loaded::Hurried(why) = hurried {
            assert_eq!(
                matches!(Loaded::Failed(why).on(true), Loaded::Failed(_)),
                whole
            );
        }
    }
}

/// A caller that had spent most of its time starts the load, and one with all of its
/// own joins it. Both are told the same, and the next one asks again. The other way
/// round it is kept.
#[test]
fn a_shared_load_is_judged_by_the_time_of_who_began_it() {
    let clock = straumr_test_support::HandClock::new();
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
            advance.advance(LONG);
        });
        let source = Source::Location(format!("http://{}/silent", server.address()));
        let spent = |time: &mut Allowance| {
            // As the read of the settings does it.
            let other = Arc::new(Flight::default());
            let pass = Arc::clone(&clock);
            let work = move |_: &Cutoff| pass.advance(Duration::from_secs(1));
            block_on(other.join(&Runner::Caller, time, work));
        };
        let ask = |whole: bool| {
            let (cache, source, target) = (Arc::clone(&cache), source.clone(), target.clone());
            let mut time = Allowance::new(clock.handle(), LONG);
            if !whole {
                spent(&mut time);
            }
            thread::spawn(move || {
                let pool = Runner::pool();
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
        while Arc::strong_count(&entry) == before {
            thread::yield_now();
        }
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

/// A script that discovery found is told apart by its place, also when it is loaded
/// already and only its answer fails.
#[test]
fn a_failed_answer_names_the_candidate_that_gave_the_script() {
    let server = answering(vec![(
        "/script".into(),
        plain("200 OK", "", "function FindProxyForURL() { throw 1; }"),
    )]);
    let url = format!("http://{}/script", server.address());
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let cache = cache(Arc::clone(&clock));
    let target = Target::parse("https://example.test/").unwrap();
    let at = WpadCandidate::Guess { index: 2 };
    let runtime = cache.runtime.clone();
    let load = move |budget: &Cutoff| search([Ok(Candidate { at, url })], budget, &runtime);
    let mut time = Allowance::new(Arc::clone(&clock), LONG);
    let entry = cache.entry(&Source::Detect).unwrap();
    block_on(entry.join(&Runner::Caller, &mut time, load));
    for _ in 0..2 {
        let mut time = Allowance::new(Arc::clone(&clock), LONG);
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

/// The report of a quarantine finds the script and the places free, and comes also if
/// the caller has gone.
#[test]
fn whoever_is_told_of_a_quarantine_can_ask_again() {
    let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    // The script has the same clock, so its quarantine lasts for the whole test.
    let clock = straumr_test_support::HandClock::new();
    let tuning = crate::PacScriptTuning::default();
    let script = PacScript::with_runtime(text, LONG, clock.handle(), tuning).unwrap();
    let script = Arc::new(script);
    // A worker that hangs.
    let (hung, questions) = mpsc::channel();
    block_on(script.worker.enter()).state = State::Running(hung);
    let target = Target::parse("http://a.x/").unwrap();
    let pool = Runner::with_places(1);
    let Runner::Pool(places) = &pool else {
        panic!("no pool");
    };
    let mut time = Allowance::new(clock.handle(), LONG);
    let (told_tx, told) = mpsc::channel();
    let _question = block_on(async {
        let claim = pool.claim_turn(&script.worker).await;
        let (again, free) = (Arc::clone(&script), places.clone());
        let asked = target.clone();
        let mut lookup = Box::pin(claim.run_then(
            &mut time,
            move |worker, budget| worker.ask(&asked, budget),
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
    clock.advance(LONG);
    let (place, answer) = told.recv_timeout(Duration::from_secs(10)).unwrap();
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
        LONG,
        Arc::new(straumr_http::SystemClock),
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
        assert_eq!(events, [], "no quarantine");
        answer
    };
    let is_gone = |answer| matches!(answer, Err(Error::Script(ScriptFailure::Engine)));
    assert_eq!(ask("a.x").unwrap(), "n1");
    for _ in 0..2 {
        assert_eq!(ask("a.x").unwrap(), "n2");
        *broken.lock().unwrap() = true;
        assert!(is_gone(ask("bad.x")));
        *broken.lock().unwrap() = false;
        assert_eq!(ask("a.x").unwrap(), "n1");
    }
    // One that ended before it got the question.
    block_on(script.worker.enter()).state = State::Running(mpsc::channel().0);
    assert!(is_gone(ask("a.x")));
    assert_eq!(ask("a.x").unwrap(), "n1");
}

/// The thread is still at the question. Another one would wait behind it, and a logger that
/// asks on that very thread for ever.
#[test]
fn a_thread_that_was_left_with_a_question_gets_no_other() {
    let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    let script = PacScript::new(text, LONG).unwrap();
    let (busy, questions) = mpsc::channel();
    block_on(script.worker.enter()).state = State::Running(busy);
    let target = Target::parse("http://a.x/").unwrap();
    struct Broken;
    impl straumr_http::Clock for Broken {
        fn now(&self) -> Instant {
            crate::testing::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            panic!("a clock of a test")
        }
    }
    let budget = Cutoff::after(Arc::new(Broken), LONG);
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        block_on(script.worker.enter()).ask(&target, &budget)
    }));
    assert!(asked.is_err());
    assert_eq!(questions.iter().count(), 1);
    assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
}

/// The search ends at the first candidate that is not known to be absent,
/// and never gets to a script behind it.
#[test]
fn the_first_candidate_that_is_not_absent_decides() {
    let failing = || {
        Err(crate::WpadFailure::Lease(
            crate::SettingsProgramFailure::InvalidUtf8,
        ))
    };
    const FAILED: &str = "Discovery(Lease(InvalidUtf8))";
    let server = answering(vec![
        ("/script".into(), plain("200 OK", "", PAC)),
        ("/404".into(), plain("404 X", "", "")),
        ("/503".into(), plain("503 X", "", "")),
    ]);
    let at = |path: &str| format!("http://{}/{path}", server.address());
    let guess = |path| Ok(self::guess(at(path)));
    let lease = |url: &str| Ok(self::lease(url.into()));
    let port = server.address().port();
    for (candidates, expected) in [
        (vec![], "absent"),
        (vec![guess("404"), guess("closes")], "absent"),
        (
            vec![guess("404"), guess("closes"), guess("script")],
            "script",
        ),
        (vec![guess("503"), guess("script")], "Status(503)"),
        (vec![lease(&at("404")), guess("script")], "Status(404)"),
        (vec![lease(&at("closes")), guess("script")], "script"),
        (vec![failing(), guess("script")], FAILED),
        (vec![guess("script"), failing()], "script"),
        (vec![guess("404"), failing()], FAILED),
        (
            vec![lease("file:///etc/hosts"), guess("script")],
            "Fetch(Location)",
        ),
        (
            vec![lease("http:/x/p.pac"), guess("script")],
            "Fetch(Location)",
        ),
        (
            vec![lease(&format!("http:///127.0.0.1:{port}/script"))],
            "Fetch(Location)",
        ),
        (vec![lease(&at("script").replace("http", "HTTP"))], "script"),
    ] {
        let (budget, runtime) = within(LONG);
        let (judged, mut events) = gather(|| search(candidates, &budget, &runtime));
        // The HTTP client has its own to tell of the same.
        events.retain(|event| matches!(event, Event::ProxyWpadCandidateFailed));
        assert_eq!(verdict(&judged.loaded), expected);
        if matches!(expected, "absent" | "script") {
            assert!(events.is_empty());
        } else {
            assert_eq!(events, [Event::ProxyWpadCandidateFailed]);
        }
    }
}

/// A host that swallows what it is sent may have the script, so the search
/// ends in an error there, as for a script that is named.
#[test]
fn silence_is_not_absence() {
    let clock = straumr_test_support::HandClock::new();
    let runtime = Runtime {
        clock: clock.handle(),
        ..Runtime::default()
    };
    let replies = vec![
        ("/script".into(), plain("200 OK", "", PAC)),
        (
            "/to-silent".into(),
            plain("302 Found", "Location: /silent\r\n", ""),
        ),
    ];
    // The time is up once the silent one was asked, and no sooner.
    let server = answering_and(replies, move || clock.advance(LONG));
    let at = |path| format!("http://{}/{path}", server.address());
    let within = || Cutoff::after(Arc::clone(&runtime.clock), LONG);
    let budget = within();
    let candidates = ["silent", "script"].map(|path| Ok(guess(at(path))));
    let judged = search(candidates, &budget, &runtime);
    assert_eq!(verdict(&judged.loaded), "Http(TotalTimeout)");
    // Also at the end of a redirect.
    {
        let candidates = [Ok(guess(at("to-silent")))];
        let judged = search(candidates, &within(), &runtime);
        assert_eq!(
            verdict(&judged.loaded),
            "Http(TotalTimeout) after a redirect"
        );
    }
    // Nor is it a verdict on an address that no time was left for.
    let next = [Ok(guess(at("script")))];
    assert_eq!(
        verdict(&search(next, &budget, &runtime).loaded),
        "Fetch(Deadline)"
    );
}

/// Every candidate was judged in time, and the time ends after that.
#[test]
fn time_that_ends_after_the_last_candidate_changes_nothing() {
    struct Manual(Mutex<Instant>);
    impl straumr_http::Clock for Manual {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let server = answering(vec![("/404".into(), plain("404 X", "", ""))]);
    let clock = Arc::new(Manual(Mutex::new(crate::testing::monotonic_now())));
    let runtime = Runtime {
        clock: Arc::<Manual>::clone(&clock),
        ..Runtime::default()
    };
    let budget = Cutoff::after(Arc::clone(&runtime.clock), LONG);
    let mut left = Some(format!("http://{}/404", server.address()));
    let candidates = std::iter::from_fn(|| {
        let next = left.take().map(|url| Ok(guess(url)));
        if next.is_none() {
            *clock.0.lock().unwrap() += LONG;
        }
        next
    });
    let judged = search(candidates, &budget, &runtime);
    assert_eq!(verdict(&judged.loaded), "absent");
    assert!(budget.expired());
}

#[test]
fn runaway_scripts_are_left_behind() {
    let target = Target::parse("http://a.x/").unwrap();
    let text = "function FindProxyForURL(u, h) { while (true) {} }";
    let script = PacScript::new(text, Duration::from_millis(200)).unwrap();
    let start = crate::testing::monotonic_now();
    assert!(script.find_proxy(&target).is_err());
    // The second call does not start another thread.
    assert!(script.find_proxy(&target).is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
    let deep = "function f() { return f(); } return f();";
    assert!(run(deep, "http://a.x/").is_err());
}
/// The calls before it can each take as long as it has.
#[test]
fn a_call_waits_for_its_turn_no_longer_than_its_time() {
    let target = Target::parse("http://a.x/").unwrap();
    let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    let mut script = PacScript::new(text, LONG).unwrap();
    let held = block_on(script.worker.enter());
    script.timeout = Duration::from_millis(20);
    assert!(matches!(
        script.find_proxy(&target),
        Err(Error::Script(ScriptFailure::BudgetSpent))
    ));
    drop(held);
    script.timeout = LONG;
    assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
}
#[test]
fn script_limits_can_be_off_or_huge() {
    let target = Target::parse("http://a.x/").unwrap();
    for long in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
        let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        let script = PacScript::new(text, long).unwrap();
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

        let tuning = crate::PacScriptTuning {
            quarantine: long,
            ..Default::default()
        };
        let clock = Arc::new(straumr_http::SystemClock);
        let timeout = Duration::from_secs(1);
        let script = PacScript::with_runtime(text, timeout, clock, tuning).unwrap();
        // A worker that hangs. A script that loops can reach its iteration
        // limit first, and that is an answer.
        let (hung, _questions) = mpsc::channel();
        block_on(script.worker.enter()).state = State::Running(hung);
        for expected in ["NoAnswer", "Quarantined"] {
            let Err(Error::Script(why)) = script.find_proxy(&target) else {
                panic!("a slow script answered");
            };
            assert_eq!(format!("{why:?}"), expected);
        }
    }
}
#[test]
fn discovery_full_dns_cache_still_resolves_new_names() {
    // Its time stands still: no answer gets old, and the lookup has all the time it takes.
    let clock = straumr_test_support::HandClock::new();
    let (now, found) = (clock.time(), IpAddr::from([192, 0, 2, 1]));
    RUNTIME.set(Runtime {
        clock: clock.handle(),
        resolver: Arc::new(move |host| {
            assert_eq!(host, "office");
            Ok(vec![found])
        }),
        ..Runtime::default()
    });
    arm(Cutoff::after(clock.handle(), LONG), false);
    NAMES.with_borrow_mut(|names| {
        for i in 0..limits::CACHED_NAMES {
            names.know(&format!("cached-{i}.test"), now, Vec::new());
        }
    });
    assert_eq!(resolve("office").unwrap(), [found]);
    NAMES.with_borrow(|names| {
        assert_eq!(names.len(), limits::CACHED_NAMES);
        assert_eq!(names.known("office"), Some([found].as_slice()));
    });
}

#[test]
fn host_function_budget() {
    let soon = Cutoff::after(Arc::new(straumr_http::SystemClock), Duration::from_secs(5));
    arm(soon, false);
    // Address literals and cached names cost no lookup.
    BUDGET.with_borrow_mut(|b| b.as_mut().unwrap().lookups = 0);
    assert_eq!(
        resolve("192.0.2.1").unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    let now = crate::testing::monotonic_now();
    NAMES.with_borrow_mut(|names| names.know("cached.x", now, Vec::new()));
    assert!(resolve("cached.x").unwrap().is_empty());
    // A spent budget throws before asking the resolver.
    assert!(resolve("never.asked.invalid").is_err());
    let soon = Cutoff::after(Arc::new(straumr_http::SystemClock), Duration::from_secs(5));
    arm(soon, false);
    let ok = spend(|b| glob_within("*", &"a".repeat(1000), &mut b.meter())).unwrap();
    assert!(ok);
    // The pattern's one byte: a lone star scans nothing.
    assert_eq!(
        BUDGET.with_borrow(|b| b.as_ref().unwrap().steps),
        limits::GLOB_STEPS - 1
    );
    // Past the deadline nothing is spent.
    let past = Cutoff::after(Arc::new(straumr_http::SystemClock), Duration::ZERO);
    arm(past, false);
    assert!(spend(|_| Some(())).is_err());
}
/// Also those that ask nobody, such as for a cached name, and before an
/// argument is made into text, which can run more of the script.
#[test]
fn no_host_function_begins_past_the_deadline() {
    // It stands still, so the cached name does not get old.
    let clock = straumr_test_support::HandClock::new().handle();
    let time = |time| Cutoff::after(Arc::clone(&clock), time);
    let long = Duration::from_secs(60);
    RUNTIME.set(Runtime {
        clock: Arc::clone(&clock),
        ..Runtime::default()
    });
    NAMES.with_borrow_mut(|names| {
        let list = vec![IpAddr::from([192, 0, 2, 1])];
        names.know("cached.x", clock.now(), list);
    });
    arm(time(long), false);
    let mut program = load(
        "var seen = 0; var arg = { toString: function () { seen++; return 'cached.x'; } };
         function FindProxyForURL(u, h) { return ''; }",
    )
    .unwrap();
    let context = &mut program.context;
    for (name, _, _) in FUNCTIONS {
        let call = format!("seen = 0; {name}(arg, '192.0.2.0', '255.255.255.0'); seen");
        arm(time(long), false);
        assert!(context.eval(Code::from_bytes(&call)).is_ok(), "{name}");
        arm(time(Duration::ZERO), false);
        assert!(context.eval(Code::from_bytes(&call)).is_err(), "{name}");
        let seen = context.eval(Code::from_bytes("seen")).unwrap();
        assert_eq!(seen.as_number(), Some(0.0), "{name}");
    }
    // Nor for the top level of a script.
    let text = "getClientVersion(); function FindProxyForURL(u, h) { return ''; }";
    assert!(load(text).is_err());
}
#[test]
fn a_pathological_glob_throws_promptly() {
    // A literal segment is a linear search: the exact answer, at once.
    let body = "var t = 'a'.repeat(7000000), p = '*' + 'a'.repeat(900000) + 'b*';
        return shExpMatch(t, p) ? 'PROXY a:1' : 'DIRECT';";
    let start = crate::testing::monotonic_now();
    assert_eq!(run(body, "http://a.x/").unwrap(), "DIRECT");
    // One with `?` is hours of work unbounded. Running out is an error,
    // never false, so padding a URL cannot turn a rule off.
    let body = "var t = 'a'.repeat(7000000), p = '*' + 'a'.repeat(900000) + '?b*';
        return shExpMatch(t, p) ? 'PROXY a:1' : 'DIRECT';";
    assert!(run(body, "http://a.x/").is_err());
    assert!(start.elapsed() < Duration::from_secs(4));
}
#[test]
fn a_loop_at_load_hits_a_cacheable_execution_limit() {
    arm(
        Cutoff::after(Arc::new(straumr_http::SystemClock), LONG),
        false,
    );
    let Err(why) = load("while (true) {}") else {
        panic!("loop loaded");
    };
    assert!(matches!(why, ScriptFailure::ExecutionLimit), "{why:?}");
    assert_eq!(Cause::Evaluate(why).says(), Says::Source);
}

#[test]
fn limits_are_per_call() {
    let text = "function FindProxyForURL(u, h) {
        for (var i = 0; i < 1000; i++) {} return 'DIRECT'; }";
    let script = PacScript::new(text, Duration::from_secs(5)).unwrap();
    let target = Target::parse("http://a.x/").unwrap();
    for _ in 0..200 {
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
    }
}
