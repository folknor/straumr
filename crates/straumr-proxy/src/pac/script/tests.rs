use super::worker::State;
use super::*;
use super::{
    functions::FUNCTIONS,
    names::{NAMES, resolve},
    program::load,
    testing::SCRIPT_TIME,
};
use crate::error::{PacFailureCause as Cause, Says};
use crate::matching::glob_within;
use futures_lite::future::block_on;
use std::net::IpAddr;
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_test_support::HandClock;
#[test]
fn dns_releases_the_cache_before_calling_the_clock() {
    // It stands still, so the lookup has its answer however late its thread gets to run.
    let clock = HandClock::asked(|_| {
        NAMES.with(|names| assert!(names.try_borrow_mut().is_ok()));
    })
    .handle();
    let found = IpAddr::from([192, 0, 2, 1]);
    RUNTIME.set(Runtime {
        clock: clock.clone(),
        tuning: crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dns(move |host| {
                assert_eq!(host, "office");
                Ok(vec![found])
            }),
            ..Default::default()
        },
        ..Runtime::default()
    });
    arm(Cutoff::after(clock, SCRIPT_TIME), false);
    assert_eq!(resolve("office").unwrap(), [found]);
}

fn run(body: &str, url: &str) -> Result<String> {
    let text = format!("function FindProxyForURL(url, host) {{ {body} }}");
    PacScript::new(&text, Timeout::After(Duration::from_secs(5)))?.find_proxy(&Target::parse(url)?)
}
#[test]
fn script_dates_use_the_same_sources_on_load_calls_and_restart() {
    // Friday, 31 December 2021 at 17:59:59 UTC. Local time is Saturday.
    let now = Arc::new(Mutex::new(1_640_973_599_000_i64));
    let wall = Arc::clone(&now);
    let clock: straumr_base::Shared<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::SystemClock).into();
    let tuning = crate::PacScriptTuning {
        inputs: crate::PacInputs::default().dates(
            move || *wall.lock().unwrap(),
            |seconds| {
                if seconds < 1_640_973_600 {
                    23_400
                } else {
                    25_200
                }
            },
        ),
        ..Default::default()
    };
    let script = PacScript::with_runtime(
        "var loaded = Date.now();
         function FindProxyForURL() {
           return [loaded, new Date().getTime(), timeRange(9,17,'GMT'),
                   timeRange(23,1), timeRange(23,0,1,0),
                   weekdayRange('FRI','GMT'), weekdayRange('SAT'),
                   dateRange('DEC','GMT'), dateRange('JAN'), dateRange('DEC','JAN'),
                   new Date().getTimezoneOffset(), new Date(1640973600000).getTimezoneOffset()].join(' ');
         }",
        Timeout::After(SCRIPT_TIME),
        clock.clone(),
        tuning,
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
    block_on(script.shared.worker.enter()).state =
        State::Stuck(Cutoff::after(clock, Duration::ZERO));
    assert_eq!(
        script.find_proxy(&target).unwrap(),
        "1640973600000 1640973600000 false false true true true true true true -420 -420"
    );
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
    assert!(PacScript::new("var x = 1;", Timeout::After(Duration::from_secs(5))).is_err());
    assert!(
        PacScript::new(
            &" ".repeat(limits::SCRIPT_BYTES + 1),
            Timeout::After(Duration::from_secs(5))
        )
        .is_err()
    );
}

#[test]
fn runaway_scripts_are_left_behind() {
    let text = "function FindProxyForURL(u, h) { while (true) {} }";
    let script = PacScript::new(text, Timeout::After(SCRIPT_TIME)).unwrap();
    assert!(
        script
            .find_proxy(&Target::parse("http://a.x/").unwrap())
            .is_err()
    );
    let deep = "function f() { return f(); } return f();";
    assert!(run(deep, "http://a.x/").is_err());
}
#[test]
fn a_call_waits_for_its_turn_no_longer_than_its_time() {
    use straumr_test_wait::{eventually, patience, watched};
    watched(patience(), || {
        let target = Target::parse("http://a.x/").unwrap();
        let clock = HandClock::new();
        let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        let script = PacScript::with_runtime(
            text,
            Timeout::After(SCRIPT_TIME),
            clock.handle(),
            Default::default(),
        )
        .unwrap();
        let mut held = block_on(script.shared.worker.enter());
        thread::scope(|scope| {
            let call = scope.spawn(|| script.find_proxy(&target));
            eventually("queued turn deadline", || {
                clock.waiting(straumr_test_support::Wait::One(SCRIPT_TIME))
            });
            clock.advance(SCRIPT_TIME);
            assert!(matches!(
                call.join().unwrap(),
                Err(Error::Script(ScriptFailure::BudgetSpent))
            ));
        });
        let (hung, questions) = mpsc::channel();
        held.state = State::Running(hung);
        drop(held);
        thread::scope(|scope| {
            let call = scope.spawn(|| script.find_proxy(&target));
            let _question = questions.recv_timeout(patience()).unwrap();
            clock.advance(SCRIPT_TIME);
            assert!(matches!(
                call.join().unwrap(),
                Err(Error::Script(ScriptFailure::NoAnswer))
            ));
        });
        assert!(matches!(
            script.find_proxy(&target),
            Err(Error::Script(ScriptFailure::Quarantined))
        ));
        assert_eq!(block_on(script.shared.worker.enter()).starts, 1);
        clock.advance(
            crate::PacScriptTuning::default()
                .quarantine
                .expect("finite test budget"),
        );
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
        assert_eq!(block_on(script.shared.worker.enter()).starts, 2);
    });
}
#[test]
fn script_limits_can_be_off_or_huge() {
    let target = Target::parse("http://a.x/").unwrap();
    for long in [
        Timeout::Off,
        Timeout::After(Duration::MAX - Duration::from_nanos(1)),
    ] {
        let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        let script = PacScript::new(text, long).unwrap();
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

        let tuning = crate::PacScriptTuning {
            quarantine: long,
            ..Default::default()
        };
        let clock = Arc::new(straumr_host::SystemClock);
        let timeout = Duration::from_secs(1);
        let script = PacScript::with_runtime(
            text,
            Timeout::After(timeout),
            straumr_base::Shared::new(clock),
            tuning,
        )
        .unwrap();
        // A worker that hangs. A script that loops can reach its iteration
        // limit first, and that is an answer.
        let (hung, _questions) = mpsc::channel();
        block_on(script.shared.worker.enter()).state = State::Running(hung);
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
        tuning: crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dns(move |host| {
                assert_eq!(host, "office");
                Ok(vec![found])
            }),
            ..Default::default()
        },
        ..Runtime::default()
    });
    arm(Cutoff::after(clock.handle(), SCRIPT_TIME), false);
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
    let soon = Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::from_secs(5));
    arm(soon, false);
    // Address literals and cached names cost no lookup.
    BUDGET.with_borrow_mut(|b| b.as_mut().unwrap().lookups = 0);
    assert_eq!(
        resolve("192.0.2.1").unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    let now = crate::testing::monotonic_now();
    NAMES.with_borrow_mut(|names| {
        names.know(
            "cached.x",
            straumr_base::time::TimeBase::System.reading(now),
            Vec::new(),
        );
    });
    assert!(resolve("cached.x").unwrap().is_empty());
    // A spent budget throws before asking the resolver.
    assert!(resolve("never.asked.invalid").is_err());
    let soon = Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::from_secs(5));
    arm(soon, false);
    let ok = spend(|b| glob_within("*", &"a".repeat(1000), &mut b.meter())).unwrap();
    assert!(ok);
    // The pattern's one byte: a lone star scans nothing.
    assert_eq!(
        BUDGET.with_borrow(|b| b.as_ref().unwrap().steps),
        limits::GLOB_STEPS - 1
    );
    // Past the deadline nothing is spent.
    let past = Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::ZERO);
    arm(past, false);
    assert!(spend(|_| Some(())).is_err());
}
/// Also those that ask nobody, such as for a cached name, and before an
/// argument is made into text, which can run more of the script.
#[test]
fn no_host_function_begins_past_the_deadline() {
    // It stands still, so the cached name does not get old.
    let clock = straumr_test_support::HandClock::new().handle();
    let time = |time| Cutoff::after(clock.clone(), time);
    let long = Duration::from_secs(60);
    RUNTIME.set(Runtime {
        clock: clock.clone(),
        ..Runtime::default()
    });
    NAMES.with_borrow_mut(|names| {
        let list = vec![IpAddr::from([192, 0, 2, 1])];
        names.know("cached.x", straumr_base::time::now(&*clock), list);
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
    assert_eq!(run(body, "http://a.x/").unwrap(), "DIRECT");
    // One with `?` is hours of work unbounded. Running out is an error,
    // never false, so padding a URL cannot turn a rule off.
    let body = "var t = 'a'.repeat(7000000), p = '*' + 'a'.repeat(900000) + '?b*';
        return shExpMatch(t, p) ? 'PROXY a:1' : 'DIRECT';";
    assert!(run(body, "http://a.x/").is_err());
}
#[test]
fn a_loop_at_load_hits_a_cacheable_execution_limit() {
    arm(
        Cutoff::after(Arc::new(straumr_host::SystemClock), SCRIPT_TIME),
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
    let script = PacScript::new(text, Timeout::After(Duration::from_secs(5))).unwrap();
    let target = Target::parse("http://a.x/").unwrap();
    for _ in 0..200 {
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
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
