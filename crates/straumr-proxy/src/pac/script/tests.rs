use super::worker::State;
use super::*;
use super::{
    names::{NAMES, resolve},
    program::host::FUNCTIONS,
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
    for &(name, _) in FUNCTIONS {
        let script = format!("var seen = 0; var arg = {{ toString: function () {{ seen++; return 'cached.x'; }} }};
         function FindProxyForURL(u, h) {{ if (u) return String(seen); seen = 0; {name}(arg, '192.0.2.0', '255.255.255.0'); return String(seen); }}");
        arm(time(long), false);
        let mut program = load(&script).unwrap();
        assert!(program.ask("", "").is_ok(), "{name}");
        arm(time(Duration::ZERO), false);
        assert!(program.ask("", "").is_err(), "{name}");
        assert_eq!(program.ask("read", "").unwrap(), "0", "{name}");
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

#[test]
fn portable_limits_refuse_oversize_values_and_keep_the_worker_usable() {
    let text = format!(
        "var calls = 0;
         function FindProxyForURL() {{
            switch (++calls) {{
                case 1: return String.fromCodePoint(128512).repeat({half});
                case 2: return String.fromCodePoint(128512).repeat({half}) + 'x';
                case 3: return String(new ArrayBuffer({buffer}).byteLength);
                case 4: new ArrayBuffer(1, {{maxByteLength: {buffer} + 1}}); break;
                case 5: shExpMatch('a'.repeat({argument} + 1), '*'); break;
                default: return 'DIRECT';
            }}
            return 'unexpected';
         }}",
        half = limits::ANSWER_UNITS / 2,
        buffer = limits::BUFFER_BYTES,
        argument = limits::ARGUMENT_UNITS,
    );
    let script = PacScript::new(&text, Timeout::After(SCRIPT_TIME)).unwrap();
    let target = Target::parse("http://a.x/").unwrap();
    let ask = || script.find_proxy(&target);
    assert_eq!(ask().unwrap(), "\u{1f600}".repeat(limits::ANSWER_UNITS / 2));
    assert!(matches!(
        ask(),
        Err(Error::Script(ScriptFailure::ExecutionLimit))
    ));
    assert_eq!(ask().unwrap(), limits::BUFFER_BYTES.to_string());
    for _ in 0..2 {
        assert!(matches!(
            ask(),
            Err(Error::Script(ScriptFailure::Threw { .. }))
        ));
    }
    assert_eq!(ask().unwrap(), "DIRECT");
}

#[test]
fn a_western_offset_is_still_in_december_at_the_epoch() {
    let script = PacScript::with_runtime(
        "function FindProxyForURL() {
           return [Date.now(), timeRange(23), timeRange(0,'GMT'),
                   weekdayRange('WED'), weekdayRange('THU','GMT'),
                   dateRange(1969), dateRange(1970,'GMT')].join(' ');
         }",
        Timeout::After(SCRIPT_TIME),
        Arc::new(straumr_host::SystemClock).into(),
        crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dates(|| 0, |_| -1800),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        script
            .find_proxy(&Target::parse("http://a.x/").unwrap())
            .unwrap(),
        "0 true true true true true true"
    );
}

#[test]
fn small_heap_bounds_parsing_loading_and_host_temporaries() {
    use program::bounded;
    const BYTES: usize = 32 << 10;
    let arm_load = || {
        arm(
            Cutoff::after(Arc::new(straumr_host::SystemClock), SCRIPT_TIME),
            true,
        );
    };
    for setup in [
        "var x=1;".repeat(500),
        "var keep=[]; while(true) keep.push('x'.repeat(2048));".into(),
        "var a=[]; for(var i=0;i<40;i++) a.push(new ArrayBuffer(1024));".into(),
        "var a={}; for(var i=0;i<500;i++) a[i]={next:a};".into(),
        "sortIpAddressList('::1;'.repeat(2000));".into(),
        "var s='a'.repeat(16000); var t=s+s;".into(),
    ] {
        arm_load();
        let source = format!("{setup} function FindProxyForURL(){{return 'DIRECT';}}");
        assert!(
            matches!(bounded(&source, BYTES), Err(ScriptFailure::ExecutionLimit)),
            "{setup}"
        );
    }
    arm_load();
    let mut program = bounded("function FindProxyForURL(){return 'DIRECT';}", BYTES).unwrap();
    assert_eq!(program.ask("", "").unwrap(), "DIRECT");
}

#[test]
fn retained_values_stay_charged_and_cycles_are_reclaimed_after_failure() {
    let mut program = program::bounded(
        "var kept=[];
         function FindProxyForURL(url,host){
             if(host==='grow') kept.push('x'.repeat(4096));
             if(host==='reset') kept=[];
             if(host==='loop'){
               var tmp=[];
               try{while(true){tmp.push([tmp,'x'.repeat(1024)]);}}
               catch(e){return 'DIRECT';}
             }
             return String(kept.length);
         }",
        64 << 10,
    )
    .unwrap();
    for _ in 0..20 {
        let mut accepted = 0;
        for _ in 0..16 {
            match program.ask("", "grow") {
                Ok(n) => {
                    accepted += 1;
                    assert_eq!(n, accepted.to_string());
                }
                Err(ScriptFailure::ExecutionLimit) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!((2..16).contains(&accepted));
        assert_eq!(program.ask("", "reset").unwrap(), "0");
        assert!(matches!(
            program.ask("", "loop"),
            Err(ScriptFailure::ExecutionLimit)
        ));
        assert_eq!(program.ask("", "ok").unwrap(), "0");
    }
}

#[test]
fn syntax_and_runtime_depth_are_independently_bounded() {
    for expression in [
        "(".repeat(10000) + "true" + &")".repeat(10000),
        "1+".repeat(10000) + "1",
    ] {
        let source = format!("var x={expression};function FindProxyForURL(){{return 'DIRECT';}}");
        assert!(matches!(load(&source), Err(ScriptFailure::ExecutionLimit)));
    }
}

#[test]
fn a_large_pac_table_survives_repeated_questions_on_one_heap() {
    use std::fmt::Write;
    let mut s = String::from("var domains={");
    for i in 0..2600 {
        write!(s, "'office-{i}.corp.example':1,").unwrap();
    }
    s.push_str("};var patterns=[");
    for i in 0..300 {
        write!(s, "'http://cdn-{i}.example/*',").unwrap();
    }
    s.push_str(
        "];
        var known=Object.prototype.hasOwnProperty;
        function listed(host){
            var at=0;
            do {
                if(known.call(domains,host.substring(at))) return true;
                at=host.indexOf('.',at)+1;
            } while(at>0);
            return false;
        }
        function FindProxyForURL(url,host){
            if(listed(host.toLowerCase())) return 'DIRECT';
            for(var i=0;i<patterns.length;i++){
                if(shExpMatch(url,patterns[i])) return 'PROXY cdn:80';
            }
            return 'PROXY other:80';
        }",
    );
    let mut program = program::bounded(&s, 2 << 20).unwrap();
    for _ in 0..3 {
        arm(
            Cutoff::after(Arc::new(straumr_host::SystemClock), SCRIPT_TIME),
            false,
        );
        assert_eq!(
            program.ask("", "X.OFFICE-0.CORP.EXAMPLE").unwrap(),
            "DIRECT"
        );
        assert_eq!(
            program
                .ask("http://cdn-299.example/a", "cdn-299.example")
                .unwrap(),
            "PROXY cdn:80"
        );
        assert_eq!(
            program
                .ask("http://other.example/a", "other.example")
                .unwrap(),
            "PROXY other:80"
        );
    }
}

#[test]
fn only_visible_target_bytes_cost_the_question_budget() {
    let path = "x".repeat(limits::QUESTION_BYTES);
    let script = PacScript::new(testing::PAC, Timeout::After(SCRIPT_TIME)).unwrap();
    let ask = |scheme| {
        script.find_proxy(&Target::parse(&format!("{scheme}://example.org/{path}")).unwrap())
    };
    assert!(matches!(
        ask("http"),
        Err(Error::Script(ScriptFailure::ExecutionLimit))
    ));
    assert_eq!(ask("https").unwrap(), "DIRECT");
}

#[test]
fn retained_closures_keep_only_reachable_scopes() {
    let mut p = program::bounded(
        "var read;
        function make(value){return function(){return value;};}
        function FindProxyForURL(url,host){
            if(host)read=make(host.repeat(4096));
            return read();
        }",
        32 << 10,
    )
    .unwrap();
    for ch in ["x", "y"].into_iter().cycle().take(40) {
        assert_eq!(p.ask("", ch).unwrap(), ch.repeat(4096));
        assert_eq!(p.ask("", "").unwrap(), ch.repeat(4096));
    }
}
