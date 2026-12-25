use super::super::*;
use super::fetch::search;
use super::*;
use crate::pac::wpad::Candidate;
use futures_lite::future::{block_on, poll_once};
use std::thread;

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
    let mut script = PacScript::with_date_sources(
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
        crate::PacTuning::default(),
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
    script
        .worker
        .replace(Worker::Stuck(Cutoff::after(clock, Duration::ZERO)));
    assert_eq!(
        script.find_proxy(&target).unwrap(),
        "1640973600000 1640973600000 false false true true true true true true -420 -420"
    );
}

#[test]
fn worker_access_never_waits_for_a_second_lock() {
    let slot = slot::Slot::new(Worker::Running(mpsc::channel().0));
    let guard = slot.enter().unwrap();
    assert!(slot.enter().is_none());
    drop(guard);
    assert!(slot.enter().is_some());
}

#[test]
fn dns_releases_the_cache_before_calling_the_clock() {
    struct Checking;
    impl straumr_http::Clock for Checking {
        fn now(&self) -> Instant {
            NAMES.with(|names| assert!(names.try_borrow_mut().is_ok()));
            crate::tuning::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    RUNTIME.set(Runtime {
        clock: Arc::new(Checking),
        ..Runtime::default()
    });
    arm(Cutoff::after(Arc::new(straumr_http::SystemClock), LONG));
    assert!(
        resolve("localhost")
            .unwrap()
            .iter()
            .any(IpAddr::is_loopback)
    );
}

#[test]
fn discovery_clock_is_called_outside_the_script_cache_lock() {
    #[derive(Default)]
    struct Checking(std::sync::OnceLock<std::sync::Weak<Cache>>);
    impl straumr_http::Clock for Checking {
        fn now(&self) -> Instant {
            if let Some(cache) = self.0.get().and_then(std::sync::Weak::upgrade) {
                assert!(cache.entries.try_lock().is_ok());
            }
            crate::tuning::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let clock = Arc::new(Checking::default());
    let cache = Arc::new(Cache::new(
        Arc::<Checking>::clone(&clock),
        crate::PacTuning::default(),
    ));
    clock.0.set(Arc::downgrade(&cache)).unwrap();
    let _entry = cache.entry(&Source::Detect).unwrap();
}

#[test]
fn script_cache_distinguishes_sources_and_bounds_entries() {
    let cache = Cache::new(
        Arc::new(straumr_http::SystemClock),
        crate::PacTuning::default(),
    );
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
            Err(Error::PacLookup {
                cause: crate::PacFailureCause::Fetch(crate::PacFetchFailure::Location),
                ..
            })
        ));
    }
    assert_eq!(cache.entries.lock().unwrap().len(), limits::CACHED_SCRIPTS);
    let text = Source::Text(format!("invalid URL {}", 2 * limits::CACHED_SCRIPTS - 1));
    assert!(matches!(
        ask(&text),
        Err(Error::PacLookup {
            cause: crate::PacFailureCause::Evaluate(crate::ScriptFailure::DoesNotLoad),
            ..
        })
    ));
}

/// Callers that give up before a place is free leave no entry that keeps
/// other scripts out.
#[test]
fn abandoned_loads_do_not_fill_the_cache() {
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let cache = Cache::new(Arc::clone(&clock), crate::PacTuning::default());
    let target = Target::parse("https://example.test/").unwrap();
    let none = Runner::Pool(Arc::new(async_lock::Semaphore::new(0)));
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
    let script = Arc::new(PacScript::new(text, Duration::from_secs(5)).unwrap());
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
    let target = Target::parse("https://example.test/").unwrap();
    let pool = Runner::pool();
    block_on(async {
        let turn = Runner::Caller.claim_turn(&script.turn).await;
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
            crate::tuning::monotonic_now()
        }
        fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
            Box::pin(std::future::pending())
        }
    }
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let limit = Duration::from_secs(5);
    let script = Arc::new(PacScript::new(text, limit).unwrap());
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
        ("dnsResolve('name.invalid') === null", "true"),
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
    let Loaded::Script(script) = load_source(
        &source,
        &Cutoff::after(Arc::clone(&runtime.clock), timeout),
        &runtime,
    ) else {
        panic!("a Latin-1 PAC file at the byte limit should load");
    };
    assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

    bytes.push(0xe9);
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        load_source(
            &source,
            &Cutoff::after(Arc::clone(&runtime.clock), timeout),
            &runtime
        ),
        Loaded::Failed(crate::PacFailureCause::Fetch(
            crate::PacFetchFailure::TooLong
        ))
    ));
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
    let loaded = load_source(&source, &budget, &runtime);
    assert_eq!(verdict(&loaded), "Fetch(Deadline)");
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
            start: crate::tuning::monotonic_now(),
            reads: Mutex::default(),
            at,
        });
        let runtime = Runtime {
            dates: None,
            clock,
            tuning: crate::PacTuning::default(),
        };
        let budget = Cutoff::after(Arc::clone(&runtime.clock), Duration::from_secs(5));
        load_source(
            &Source::Location(format!("http://{address}/{path}")),
            &budget,
            &runtime,
        )
    };
    assert!(matches!(load("proxy.pac", usize::MAX), Loaded::Script(_)));
    assert!(matches!(load("closes", usize::MAX), Loaded::Unreachable));
    for path in ["proxy.pac", "closes"] {
        for at in 1..=8 {
            assert!(
                matches!(
                    load(path, at),
                    Loaded::Failed(crate::PacFailureCause::Fetch(_))
                ),
                "{path} held at {at}"
            );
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
        Loaded::Unreachable => "absent".into(),
        Loaded::Failed(why) => format!("{why:?}"),
        Loaded::Hurried(why) => format!("hurried {why:?}"),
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
    const REFUSED: &str = "Fetch(Refused)";
    const FAILED: &str = "Fetch(Failed)";
    const REDIRECT: &str = "Fetch(Redirect)";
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
            FAILED,
            FAILED,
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
        ("closes", Vec::new(), "absent", "absent"),
        (
            "half-a-head",
            b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(),
            FAILED,
            FAILED,
        ),
        (
            "half-a-body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx".to_vec(),
            FAILED,
            FAILED,
        ),
        (
            "too-long",
            ok(&" ".repeat(limits::SCRIPT_BYTES + 1)),
            "Fetch(TooLong)",
            "Fetch(TooLong)",
        ),
        ("not-http", b"SSH-2.0-x\r\n".to_vec(), FAILED, FAILED),
        ("to-script", to("/script"), "script", "script"),
        ("to-page", to("/page"), "absent", BROKEN),
        ("to-404", to("/404"), "absent", REFUSED),
        ("to-503", to("/503"), REFUSED, REFUSED),
        ("to-closes", to("/closes"), REDIRECT, REDIRECT),
        (
            "to-dead",
            to(&format!("http://{}/", dead.address())),
            REDIRECT,
            REDIRECT,
        ),
        ("to-itself", to("/to-itself"), REDIRECT, REDIRECT),
        ("to-nowhere", to("/%zz"), REDIRECT, REDIRECT),
    ];
    const STATUSES: [&str; 14] = [
        "404", "410", "421", "204", "206", "302", "400", "401", "403", "407", "408", "429", "500",
        "503",
    ];
    for (i, status) in STATUSES.into_iter().enumerate() {
        let guess = if i < 3 { "absent" } else { REFUSED };
        // A script in the body of a refusal is not taken.
        let reply = match status {
            "204" => b"HTTP/1.1 204 X\r\n\r\n".to_vec(),
            _ => plain(&format!("{status} X"), "", PAC),
        };
        cases.push((status, reply, guess, REFUSED));
    }
    let server = answering(
        cases
            .iter()
            .map(|(path, reply, ..)| (format!("/{path}"), reply.clone()))
            .collect(),
    );
    for (path, _, guess, lease) in &cases {
        let url = format!("http://{}/{path}", server.address());
        for (candidate, expected) in [
            (Candidate::Guess(url.clone()), guess),
            (Candidate::Lease(url.clone()), lease),
        ] {
            let (budget, runtime) = within(LONG);
            let loaded = search([Ok(candidate)], &budget, &runtime);
            assert_eq!(verdict(&loaded), *expected, "{path}, {guess} for a guess");
        }
        // A script that somebody named is judged as a leased one.
        let (budget, runtime) = within(LONG);
        let loaded = load_source(&Source::Location(url), &budget, &runtime);
        assert_eq!(verdict(&loaded), *lease, "{path}");
    }
}

/// A lookup that had spent part of its time elsewhere says little about how
/// long a server takes, so only those who shared it get its failure.
#[test]
fn a_failure_in_a_hurry_is_not_kept() {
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
    let clock = Arc::new(Manual(Mutex::new(crate::tuning::monotonic_now())));
    let cache = Cache::new(Arc::<Manual>::clone(&clock), crate::PacTuning::default());
    let target = Target::parse("https://example.test/").unwrap();
    let source = Source::Location(format!("http://{}/script", server.address()));
    let late = Cause::Fetch(crate::PacFetchFailure::Deadline);
    for (whole, kept) in [(false, false), (true, true)] {
        let entry = cache.entry(&source).unwrap();
        let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
        let load = move |_: &Cutoff| Loaded::Failed(late).on(whole);
        block_on(entry.join(&Runner::Caller, &mut time, load));
        drop(entry);
        let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
        assert!(time.is_whole());
        let ask = cache.evaluate(&source, &target, &Runner::Caller, &mut time);
        assert_eq!(block_on(ask).is_err(), kept);
        cache.entries.lock().unwrap().clear();
    }
    for why in [
        crate::WpadFailure::LeaseDeadline,
        crate::WpadFailure::DomainDeadline,
    ] {
        let late = || Loaded::Failed(Cause::Discovery(why));
        assert!(matches!(late().on(false), Loaded::Hurried(_)));
        assert!(matches!(late().on(true), Loaded::Failed(_)));
    }
    // A local limit says nothing about the source, even on a full budget.
    for why in [
        Cause::Fetch(crate::PacFetchFailure::ReaderCapacity),
        Cause::Discovery(crate::WpadFailure::ReaderCapacity),
        Cause::Discovery(crate::WpadFailure::ReaderStart),
        Cause::Fetch(crate::PacFetchFailure::ReaderStart),
        Cause::Evaluate(ScriptFailure::WorkerCapacity),
        Cause::Evaluate(ScriptFailure::WorkerStart),
        Cause::Evaluate(ScriptFailure::Limit),
    ] {
        assert!(matches!(Loaded::Failed(why).on(true), Loaded::Hurried(_)));
    }
    // What is no matter of time is kept in any case.
    let broken = Loaded::Failed(Cause::Evaluate(ScriptFailure::DoesNotLoad));
    assert!(matches!(broken.on(false), Loaded::Failed(_)));
}

#[test]
fn a_name_that_does_not_exist_is_no_fault_of_the_system() {
    let missing = ("name.invalid", 0).to_socket_addrs().unwrap_err();
    assert!(!lookup_broke(&missing), "{missing:?}");
    let code = if cfg!(windows) { 10024 } else { 24 };
    assert!(lookup_broke(&std::io::Error::from_raw_os_error(code)));
}

/// The search ends at the first candidate that is not known to be absent,
/// and never gets to a script behind it.
#[test]
fn the_first_candidate_that_is_not_absent_decides() {
    use crate::WpadFailure::{Domain, Lease};
    let server = answering(vec![
        ("/script".into(), plain("200 OK", "", PAC)),
        ("/404".into(), plain("404 X", "", "")),
        ("/503".into(), plain("503 X", "", "")),
    ]);
    let at = |path: &str| format!("http://{}/{path}", server.address());
    let guess = |path| Ok(Candidate::Guess(at(path)));
    let lease = |url: &str| Ok(Candidate::Lease(url.into()));
    let port = server.address().port();
    for (candidates, expected) in [
        (vec![], "absent"),
        (vec![guess("404"), guess("closes")], "absent"),
        (
            vec![guess("404"), guess("closes"), guess("script")],
            "script",
        ),
        (vec![guess("503"), guess("script")], "Fetch(Refused)"),
        (vec![lease(&at("404")), guess("script")], "Fetch(Refused)"),
        (vec![lease(&at("closes")), guess("script")], "script"),
        (vec![Err(Lease), guess("script")], "Discovery(Lease)"),
        (vec![guess("script"), Err(Domain)], "script"),
        (vec![guess("404"), Err(Domain)], "Discovery(Domain)"),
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
        assert_eq!(verdict(&search(candidates, &budget, &runtime)), expected);
    }
}

/// A host that swallows what it is sent may have the script, so the search
/// ends in an error there, as for a script that is named.
#[test]
fn silence_is_not_absence() {
    let clock = straumr_test_support::HandClock::new();
    let runtime = Runtime {
        dates: None,
        clock: clock.handle(),
        tuning: crate::PacTuning::default(),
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
    let candidates = ["silent", "script"].map(|path| Ok(Candidate::Guess(at(path))));
    let loaded = search(candidates, &budget, &runtime);
    assert_eq!(verdict(&loaded), "Fetch(Deadline)");
    // Also at the end of a redirect.
    {
        let candidates = [Ok(Candidate::Guess(at("to-silent")))];
        let loaded = search(candidates, &within(), &runtime);
        assert_eq!(verdict(&loaded), "Fetch(Deadline)");
    }
    // Nor is it a verdict on an address that no time was left for.
    let next = || [Ok(Candidate::Guess(at("script")))];
    assert_eq!(
        verdict(&search(next(), &budget, &runtime)),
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
    let clock = Arc::new(Manual(Mutex::new(crate::tuning::monotonic_now())));
    let runtime = Runtime {
        dates: None,
        clock: Arc::<Manual>::clone(&clock),
        tuning: crate::PacTuning::default(),
    };
    let budget = Cutoff::after(Arc::clone(&runtime.clock), LONG);
    let mut left = Some(format!("http://{}/404", server.address()));
    let candidates = std::iter::from_fn(|| {
        let next = left.take().map(|url| Ok(Candidate::Guess(url)));
        if next.is_none() {
            *clock.0.lock().unwrap() += LONG;
        }
        next
    });
    assert_eq!(verdict(&search(candidates, &budget, &runtime)), "absent");
    assert!(budget.expired());
}

#[test]
fn runaway_scripts_are_left_behind() {
    let target = Target::parse("http://a.x/").unwrap();
    let text = "function FindProxyForURL(u, h) { while (true) {} }";
    let script = PacScript::new(text, Duration::from_millis(200)).unwrap();
    let start = crate::tuning::monotonic_now();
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
    let held = block_on(Runner::Caller.claim_turn(&script.turn));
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

        let tuning = crate::PacTuning {
            quarantine: long,
            ..Default::default()
        };
        let clock = Arc::new(straumr_http::SystemClock);
        let timeout = Duration::from_secs(1);
        let mut script = PacScript::with_runtime(text, timeout, clock, tuning).unwrap();
        // A worker that hangs. A script that loops can reach its iteration
        // limit first, and that is an answer.
        let (hung, _questions) = mpsc::channel();
        script.worker.replace(Worker::Running(hung));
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
    let now = crate::tuning::monotonic_now();
    arm(Cutoff::after(Arc::new(straumr_http::SystemClock), LONG));
    NAMES.with_borrow_mut(|names| {
        for i in 0..limits::CACHED_NAMES {
            names.insert(format!("cached-{i}.test"), (now, Vec::new()));
        }
    });
    let resolved = resolve("localhost").unwrap();
    assert!(resolved.iter().any(IpAddr::is_loopback));
    NAMES.with_borrow(|names| {
        assert_eq!(names.len(), limits::CACHED_NAMES);
        assert_eq!(names["localhost"].1, resolved);
    });
}

#[test]
fn host_function_budget() {
    arm(Cutoff::after(
        Arc::new(straumr_http::SystemClock),
        Duration::from_secs(5),
    ));
    // Address literals and cached names cost no lookup.
    BUDGET.with_borrow_mut(|b| b.as_mut().unwrap().lookups = 0);
    assert_eq!(
        resolve("192.0.2.1").unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    NAMES.with_borrow_mut(|n| {
        n.insert(
            "cached.x".into(),
            (crate::tuning::monotonic_now(), Vec::new()),
        )
    });
    assert!(resolve("cached.x").unwrap().is_empty());
    // A spent budget throws before asking the resolver.
    assert!(resolve("never.asked.invalid").is_err());
    arm(Cutoff::after(
        Arc::new(straumr_http::SystemClock),
        Duration::from_secs(5),
    ));
    let ok = spend(|b| glob_within("*", &"a".repeat(1000), &mut b.meter())).unwrap();
    assert!(ok);
    // The pattern's one byte: a lone star scans nothing.
    assert_eq!(
        BUDGET.with_borrow(|b| b.as_ref().unwrap().steps),
        limits::GLOB_STEPS - 1
    );
    // Past the deadline nothing is spent.
    arm(Cutoff::after(
        Arc::new(straumr_http::SystemClock),
        Duration::ZERO,
    ));
    assert!(spend(|_| Some(())).is_err());
}
/// Also those that ask nobody, such as for a cached name, and before an
/// argument is made into text, which can run more of the script.
#[test]
fn no_host_function_begins_past_the_deadline() {
    let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
    let time = |time| Cutoff::after(Arc::clone(&clock), time);
    let long = Duration::from_secs(60);
    RUNTIME.set(Runtime {
        dates: None,
        clock: Arc::clone(&clock),
        tuning: crate::PacTuning::default(),
    });
    NAMES.with_borrow_mut(|names| {
        let list = vec![IpAddr::from([192, 0, 2, 1])];
        names.insert("cached.x".into(), (clock.now(), list))
    });
    arm(time(long));
    let mut context = load(
        "var seen = 0; var arg = { toString: function () { seen++; return 'cached.x'; } };
         function FindProxyForURL(u, h) { return ''; }",
    )
    .unwrap();
    for (name, _, _) in FUNCTIONS {
        let call = format!("seen = 0; {name}(arg, '192.0.2.0', '255.255.255.0'); seen");
        arm(time(long));
        assert!(context.eval(Code::from_bytes(&call)).is_ok(), "{name}");
        arm(time(Duration::ZERO));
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
    let start = crate::tuning::monotonic_now();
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
    arm(Cutoff::after(Arc::new(straumr_http::SystemClock), LONG));
    let Err(why) = load("while (true) {}") else {
        panic!("loop loaded");
    };
    assert_eq!(why, ScriptFailure::ExecutionLimit);
    assert!(Cause::Evaluate(why).is_about_source(false));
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
