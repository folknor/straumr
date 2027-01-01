use super::super::{Capacity, Event, PacScript, arm};
use super::*;
use crate::{LookupError as Error, LookupResult as Result, PacScriptTuning, ScriptFailure, Target};
use futures_lite::future::block_on;
use std::sync::{Mutex, atomic::AtomicBool, atomic::AtomicUsize, atomic::Ordering::SeqCst, mpsc};
#[cfg(test)]
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_diagnostics::gather;
use straumr_test_support::HandClock;
use straumr_test_wait::eventually;

const SCRIPT_TIME: Duration = Duration::from_secs(60);
const OFFICE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

/// A resolver that keeps silent past the time a script waits, on a clock moved by hand,
/// until the test has its answer.
struct Slow {
    clock: Arc<HandClock>,
    asked: Arc<AtomicUsize>,
    answers: mpsc::Sender<Found>,
    runtime: Runtime,
}
impl Slow {
    fn new() -> Self {
        let clock = HandClock::new();
        let asked = Arc::new(AtomicUsize::new(0));
        let (answers, wait) = mpsc::channel::<Found>();
        let wait = Mutex::new(wait);
        let tuning = PacScriptTuning::default();
        let (moved, count) = (Arc::clone(&clock), Arc::clone(&asked));
        let runtime = Runtime {
            clock: clock.handle(),
            tuning: crate::PacScriptTuning {
                inputs: crate::PacInputs::default().dns(move |_| {
                    count.fetch_add(1, SeqCst);
                    moved.advance(tuning.dns_timeout.expect("finite test budget"));
                    // The test can be over, and a panic here would be printed beside the one
                    // that ended it.
                    let answer = wait.lock().unwrap().recv();
                    answer.unwrap_or_else(|_| Ok(Vec::new()))
                }),
                ..Default::default()
            },
            ..Runtime::default()
        };
        Self {
            clock,
            asked,
            answers,
            runtime,
        }
    }
    fn deadline(&self) -> Cutoff {
        Cutoff::after(self.clock.handle(), SCRIPT_TIME)
    }
    fn script(&self, text: &str) -> PacScript {
        PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), self.runtime.clone()).unwrap()
    }
}
/// Its time stands still, so a lookup has its answer however late its thread gets to run.
fn quick(resolver: impl Fn(&str) -> Found + Send + Sync + 'static) -> Runtime {
    Runtime {
        clock: HandClock::new().handle(),
        tuning: crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dns(resolver),
            ..Default::default()
        },
        ..Runtime::default()
    }
}
/// Arms a load or a call on the clock of the runtime that is set.
fn arm_long(loading: bool) {
    let clock = RUNTIME.with_borrow(|runtime| Arc::clone(&runtime.clock));
    arm(Cutoff::after(clock, SCRIPT_TIME), loading);
}
struct Answered {
    answer: Result<String>,
    events: straumr_diagnostics::PendingEvents,
}
fn ask(script: &PacScript) -> Answered {
    let target = Target::parse("http://a.x/").unwrap();
    let budget = Cutoff::after(Arc::clone(&script.clock), SCRIPT_TIME);
    let (answer, events) = gather(|| block_on(script.shared.worker.enter()).ask(&target, &budget));
    Answered { answer, events }
}
/// The answer, or how the failure is called: it can hold an error, which nothing compares.
fn told(answered: &Answered) -> std::result::Result<&str, &'static str> {
    match &answered.answer {
        Ok(answer) => Ok(answer),
        Err(Error::Script(why)) => Err(match why {
            ScriptFailure::Shortage(Shortage::WorkLimit) => "Limit",
            ScriptFailure::Shortage(Shortage::NameLookup) => "NameLookup",
            ScriptFailure::Shortage(Shortage::NameCapacity) => "NameCapacity",
            ScriptFailure::Threw { .. } => "Threw",
            ScriptFailure::NotText => "NotText",
            ScriptFailure::ExecutionLimit => "ExecutionLimit",
            other => panic!("{other:?}"),
        }),
        Err(other) => panic!("{other:?}"),
    }
}
fn causes(answered: &Answered) -> Vec<(bool, Shortage)> {
    let seen = answered
        .events
        .iter()
        .map(|event| match event.downcast_ref::<Event>().unwrap() {
            Event::ProxyPacShortage { loading, cause } => (*loading, *cause),
            other => panic!("{other:?}"),
        });
    seen.collect()
}
fn short() -> Vec<Shortage> {
    BUDGET.with_borrow(|budget| budget.as_ref().unwrap().short.clone())
}

/// Nobody waits for it twice, and nobody asks twice. That it is not known lasts until
/// the answer is there, whatever the lifetime of an answer.
#[test]
fn a_late_answer_is_used_as_soon_as_it_is_there() {
    for ttl in [
        Duration::ZERO.into(),
        Duration::from_secs(30).into(),
        Timeout::Off,
    ] {
        let mut slow = Slow::new();
        slow.runtime.tuning.dns_ttl = ttl;
        RUNTIME.set(slow.runtime.clone());
        NAMES.take();
        for expected in [Shortage::NameTimeout, Shortage::NamePending] {
            // Far beyond the lifetime of an answer.
            slow.clock.advance(Duration::from_secs(300));
            arm(slow.deadline(), false);
            for _ in 0..2 {
                assert!(resolve("office").unwrap().is_empty());
            }
            assert_eq!(short(), [expected]);
        }
        slow.answers.send(Ok(vec![OFFICE])).unwrap();
        // One call is told one thing about a name, also if the answer comes meanwhile.
        eventually("the answer", || {
            NAMES.with_borrow_mut(|names| {
                names.harvest();
                names.known("office").is_some()
            })
        });
        assert!(resolve("office").unwrap().is_empty());
        assert_eq!(slow.asked.load(SeqCst), 1);
        arm(slow.deadline(), false);
        if ttl.is_zero() {
            continue;
        }
        assert_eq!(resolve("office").unwrap(), [OFFICE]);
        assert_eq!((slow.asked.load(SeqCst), short()), (1, vec![]));
    }
}

/// An answer is as old as its lookup, however late somebody reads it.
#[test]
fn an_answer_that_nobody_read_in_time_is_not_used() {
    let slow = Slow::new();
    RUNTIME.set(slow.runtime.clone());
    NAMES.take();
    arm(slow.deadline(), false);
    assert!(resolve("office").unwrap().is_empty());
    slow.answers.send(Ok(vec![OFFICE])).unwrap();
    eventually("the lookup", || {
        NAMES.with_borrow(|names| match &names.entries["office"] {
            // Not read, which would take it out.
            Entry::Asked(asked) => asked.lookup.is_over(),
            Entry::Known(..) | Entry::Failed(_) => false,
        })
    });
    slow.clock.advance(Duration::from_secs(31));
    arm(slow.deadline(), false);
    slow.answers.send(Ok(Vec::new())).unwrap();
    assert!(resolve("office").unwrap().is_empty());
    assert_eq!(slow.asked.load(SeqCst), 2);
}

/// The end of a call does not shorten the wait of the next one.
#[test]
fn a_lookup_has_all_of_its_time() {
    let clock = HandClock::new();
    let (began_tx, began) = mpsc::channel();
    let (answers, wait) = mpsc::channel::<Found>();
    let wait = Mutex::new(wait);
    RUNTIME.set(Runtime {
        clock: clock.handle(),
        ..quick(move |_| {
            began_tx.send(()).unwrap();
            wait.lock().unwrap().recv().unwrap()
        })
    });
    let second = Duration::from_secs(1);
    arm(Cutoff::after(clock.handle(), second), false);
    let moved = Arc::clone(&clock);
    let end = std::thread::spawn(move || {
        began.recv().unwrap();
        moved.advance(second);
    });
    assert!(matches!(resolve("office"), Err(Refused::Late)));
    end.join().unwrap();
    arm(Cutoff::after(clock.handle(), SCRIPT_TIME), false);
    answers.send(Ok(vec![OFFICE])).unwrap();
    assert_eq!(resolve("office").unwrap(), [OFFICE]);
    assert_eq!(short(), []);
}

/// One that a call has read, and that is gone since, counts against the load all the same.
#[test]
fn an_answer_that_was_read_contradicts_the_load() {
    for (answer, contradicts) in [(vec![OFFICE], true), (Vec::new(), false)] {
        let slow = Slow::new();
        RUNTIME.set(slow.runtime.clone());
        NAMES.take();
        arm(slow.deadline(), true);
        assert!(resolve("office").unwrap().is_empty());
        slow.answers.send(Ok(answer)).unwrap();
        eventually("the answer", || {
            arm(slow.deadline(), false);
            resolve("office").unwrap();
            short().is_empty()
        });
        slow.clock.advance(Duration::from_secs(31));
        NAMES.with_borrow_mut(|names| {
            names.refresh(slow.clock.time(), Timeout::After(Duration::from_secs(30)));
            assert!(names.known("office").is_none());
        });
        assert_eq!(contradict_the_load(), contradicts);
        NAMES.with_borrow_mut(Names::forget_doubts);
        assert!(!contradict_the_load());
    }
}

/// A reply that nobody waited for has its events all the same, and those that come after
/// that stay with the thread.
#[test]
fn a_reply_that_is_too_late_is_drained() {
    use super::super::worker::{deliver, receive};
    let (to, from) = async_channel::bounded(1);
    let past = Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::ZERO);
    let (answer, events) = gather(|| receive::<()>(&past, &from));
    assert!(matches!(answer, Err(crate::work::answer::NoAnswer::Expired)) && events.is_empty());
    let event = Event::ProxyPacShortage {
        loading: false,
        cause: Shortage::NameTimeout,
    };
    let ((), events) = gather(|| {
        deliver(
            &to,
            Ok(()),
            gather(|| straumr_diagnostics::report!(event)).1,
        );
    });
    assert_eq!(events, [event]);
}

/// The script gets no answer then, and the same each time until its call is over.
#[test]
fn what_failed_here_is_asked_for_again_at_once() {
    let refused = |host| resolve(host) == Err(Refused::Short(Shortage::NameLookup));
    let failures = AtomicUsize::new(0);
    RUNTIME.set(quick(move |_| {
        if failures.fetch_add(1, SeqCst) == 0 {
            return Err(Unresolved::Local);
        }
        Ok(vec![OFFICE])
    }));
    arm_long(false);
    for _ in 0..2 {
        assert!(refused("office"));
    }
    assert_eq!(short(), [Shortage::NameLookup]);
    arm_long(false);
    assert_eq!(resolve("office").unwrap(), [OFFICE]);

    // One that panics is no answer either, and nothing begins without time for it.
    let clock = RUNTIME.with_borrow(|runtime| Arc::clone(&runtime.clock));
    let mut panicking = quick(|_| panic!("the resolver"));
    panicking.clock = Arc::clone(&clock);
    RUNTIME.set(panicking);
    arm_long(false);
    assert!(refused("other"));
    assert_eq!(short(), [Shortage::NameLookup]);
    let mut none = quick(|_| panic!("asked"));
    none.clock = clock;
    none.tuning.dns_timeout = Timeout::After(Duration::ZERO);
    RUNTIME.set(none);
    arm_long(true);
    assert!(resolve("third").unwrap().is_empty());
    assert_eq!(short(), [Shortage::NameTimeout]);
    assert!(!contradict_the_load());
}

/// That its time is up is what a call hears first, whatever else it had been told or would be.
#[test]
fn the_end_of_a_call_goes_before_a_failure_of_this_host() {
    let clock = HandClock::new();
    let end = || Cutoff::after(clock.handle(), SCRIPT_TIME);
    let moved = Arc::clone(&clock);
    let slips = Arc::new(AtomicBool::new(false));
    let late = Arc::clone(&slips);
    RUNTIME.set(Runtime {
        clock: clock.handle(),
        ..quick(move |_| {
            if late.load(SeqCst) {
                moved.slip(SCRIPT_TIME);
            }
            Err(Unresolved::Local)
        })
    });
    let is_late = |found| matches!(found, Err(Refused::Late));
    arm(end(), false);
    assert!(!is_late(resolve("office")));
    clock.advance(SCRIPT_TIME);
    assert!(is_late(resolve("office")), "it was told before");
    slips.store(true, SeqCst);
    arm(end(), false);
    assert!(is_late(resolve("office")));
}

/// A script that does without the name goes on, and is loaded again for the next question. One
/// that does not has no fault for that.
#[test]
fn a_script_decides_what_a_failure_of_this_host_means() {
    let failing = |failures| {
        let count = AtomicUsize::new(0);
        quick(move |_| match count.fetch_add(1, SeqCst) {
            n if n < failures => Err(Unresolved::Local),
            _ => Ok(vec![OFFICE]),
        })
    };
    let lacks = |loading| (loading, Shortage::NameLookup);
    let uncaught = PacScript::load_inline(LOADED, Timeout::After(SCRIPT_TIME), failing(1));
    assert!(matches!(
        uncaught.map(drop),
        Err(Error::Script(ScriptFailure::Shortage(Shortage::NameLookup)))
    ));
    // Caught, and asked for again or thrown on, it is the same one. What fails in another way
    // after it says nothing of the script, and not of this host either.
    let asks = "try { isResolvable('office'); } catch (e) { KEPT }";
    for (then, known) in [
        ("isResolvable('office');", true),
        ("throw e;", true),
        ("throw 1;", false),
        ("while (true) {}", false),
        ("", false),
    ] {
        let text = asks.replace("KEPT", then);
        let loaded = PacScript::load_inline(&text, Timeout::After(SCRIPT_TIME), failing(1));
        let Err(Error::Script(why)) = loaded.map(drop) else {
            panic!("{then}: it loads");
        };
        let expected = match known {
            true => matches!(why, ScriptFailure::Shortage(Shortage::NameLookup)),
            false => matches!(why, ScriptFailure::Inconclusive),
        };
        assert!(expected, "{then}: {why:?}");
    }

    let catches = format!(
        "var asked = 0, office; try {{ office = isResolvable('office'); }} catch (e) {{}} {}",
        LOADED.split_once(";\n").unwrap().1
    );
    let script = PacScript::load_inline(&catches, Timeout::After(SCRIPT_TIME), failing(1)).unwrap();
    assert_eq!(told(&ask(&script)), Ok("PROXY o:1; 1"));
    let script = PacScript::load_inline(&catches, Timeout::After(SCRIPT_TIME), failing(2)).unwrap();
    let answered = ask(&script);
    assert_eq!(told(&answered), Ok("DIRECT; 1"));
    assert_eq!(causes(&answered), [lacks(true)]);
    assert_eq!(told(&ask(&script)), Ok("PROXY o:1; 1"));

    // In a call, caught once and then not.
    let text = "function FindProxyForURL() {
        try { dnsResolve('office'); } catch (e) {} return dnsResolve('office'); }";
    let script = PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), failing(1)).unwrap();
    let answered = ask(&script);
    assert_eq!(told(&answered), Err("NameLookup"));
    assert_eq!(causes(&answered), [lacks(false)]);
    assert_eq!(told(&ask(&script)), Ok("192.0.2.7"));
}

/// Nobody waits for it any more, so nobody gets an exception for it. A script that was loaded in
/// doubt of the name is loaded again.
#[test]
fn a_late_failure_of_this_host_throws_nothing() {
    for (failure, contradicts) in [(Err(Unresolved::Local), true), (Ok(Vec::new()), false)] {
        let slow = Slow::new();
        RUNTIME.set(slow.runtime.clone());
        NAMES.take();
        arm(slow.deadline(), true);
        assert!(resolve("office").unwrap().is_empty());
        slow.answers.send(failure).unwrap();
        eventually("the lookup", || {
            NAMES.with_borrow_mut(|names| {
                names.harvest();
                !matches!(names.entries.get("office"), Some(Entry::Asked(_)))
            })
        });
        assert!(resolve("office").unwrap().is_empty(), "as it was told");
        assert_eq!(contradict_the_load(), contradicts);
    }
}

/// A lookup whose thread gets to run when its time is up is never begun. Nobody knows more
/// of the name then, so the script is to be loaded again, and that asks the resolver.
#[test]
fn a_lookup_that_never_began_is_asked_for_again() {
    // Its time passes just before the first thread of a lookup looks at it.
    let passed = AtomicBool::new(false);
    let clock = HandClock::asked(move |clock| {
        let lookup = std::thread::current().name()
            == Some(straumr_host::ThreadRole::Aside.thread_name().as_ref());
        if lookup && !passed.swap(true, SeqCst) {
            clock.advance(
                PacScriptTuning::default()
                    .dns_timeout
                    .expect("finite test budget"),
            );
        }
    });
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    RUNTIME.set(Runtime {
        clock: clock.handle(),
        ..quick(move |_| {
            count.fetch_add(1, SeqCst);
            Ok(vec![OFFICE])
        })
    });
    NAMES.take();
    arm_long(true);
    assert!(resolve("office").unwrap().is_empty());
    assert_eq!(short(), [Shortage::NameTimeout]);
    // The wait can be over before the thread has said that it did not begin.
    eventually("the end of the lookup", contradict_the_load);
    assert_eq!(asked.load(SeqCst), 0);
    NAMES.with_borrow_mut(Names::forget_doubts);
    arm_long(true);
    assert_eq!(resolve("office").unwrap(), [OFFICE]);
    assert_eq!((asked.load(SeqCst), short()), (1, vec![]));
    assert!(!contradict_the_load());
}

const LOADED: &str = "var asked = 0, office = isResolvable('office');
    function FindProxyForURL() { return (office ? 'PROXY o:1; ' : 'DIRECT; ') + ++asked; }";

/// The script that was loaded without the answer is loaded again with it, and with it alone.
#[test]
fn a_load_without_an_answer_is_done_again_with_it() {
    use Shortage::{NamePending, NameTimeout};
    let slow = Slow::new();
    let script = slow.script(LOADED);
    assert_eq!(told(&ask(&script)), Ok("DIRECT; 1"));
    assert_eq!(told(&ask(&script)), Ok("DIRECT; 2"));
    slow.answers.send(Ok(vec![OFFICE])).unwrap();
    let mut asked = 2;
    eventually("the answer", || {
        asked += 1;
        let answered = ask(&script);
        assert_eq!(causes(&answered), []);
        match told(&answered).unwrap() {
            "PROXY o:1; 1" => true,
            answer => {
                assert_eq!(answer, format!("DIRECT; {asked}"));
                false
            }
        }
    });
    assert_eq!(told(&ask(&script)), Ok("PROXY o:1; 2"));

    // That there is no such name is what it had gone by. Each question asks for it too, so
    // it tells whether the answer has been read.
    let asks_again = format!(
        "{LOADED} var find = FindProxyForURL;
        FindProxyForURL = function () {{ return find() + isResolvable('office'); }};"
    );
    let slow = Slow::new();
    let script = slow.script(&asks_again);
    let mut asked = 0;
    let mut is_known = || {
        asked += 1;
        let answered = ask(&script);
        assert_eq!(
            told(&answered),
            Ok(format!("DIRECT; {asked}false").as_str())
        );
        let causes = causes(&answered);
        assert!(causes.is_empty() || causes == [(false, NamePending)]);
        causes.is_empty()
    };
    // Once before the answer, so that the count of a script that is loaded again is seen to
    // begin anew.
    assert!(!is_known());
    slow.answers.send(Ok(Vec::new())).unwrap();
    eventually("the answer", &mut is_known);
    assert!(is_known());

    // A thread that begins anew tells of its load and of the question.
    let slow = Slow::new();
    let script = slow.script(&asks_again);
    block_on(script.shared.worker.enter()).state =
        super::super::worker::State::Stuck(Cutoff::after(slow.clock.handle(), Duration::ZERO));
    // Only the resolver moves the clock. By another hand the time could run out before the
    // lookup has begun, and then none is pending for the question.
    let answered = ask(&script);
    assert_eq!(told(&answered), Ok("DIRECT; 1false"));
    assert_eq!(
        causes(&answered),
        [(true, NameTimeout), (false, NamePending)]
    );
    assert_eq!(slow.asked.load(SeqCst), 2);
}

/// Without the answer it had said `DIRECT`. That must not go on once it is known to rest
/// on nothing, whatever the script makes of the answer.
#[test]
fn a_script_that_does_not_load_with_the_answer_has_no_routes() {
    let slow = Slow::new();
    let script = slow.script(
        "var office = isResolvable('office');\nif (office) throw 1;
        function FindProxyForURL() { dnsResolve('office'); return 'DIRECT'; }",
    );
    assert_eq!(told(&ask(&script)), Ok("DIRECT"));
    slow.answers.send(Ok(vec![OFFICE])).unwrap();
    eventually("the answer", || {
        !matches!(ask(&script).answer.as_deref(), Ok("DIRECT"))
    });
    for _ in 0..2 {
        assert!(matches!(
            ask(&script).answer,
            Err(Error::Script(ScriptFailure::DoesNotLoad { at: Some(at) })) if at.line == 2
        ));
    }
}

/// The names of a script keep no lookup from being found again.
#[test]
fn room_is_made_of_answers_only() {
    let slow = Slow::new();
    RUNTIME.set(slow.runtime.clone());
    NAMES.take();
    arm(slow.deadline(), false);
    assert!(resolve("office").unwrap().is_empty());
    let now = slow.clock.time() + SCRIPT_TIME;
    NAMES.with_borrow_mut(|names| {
        for i in 1..limits::CACHED_NAMES {
            names.know(&format!("{i}.test"), now, Vec::new());
        }
        assert_eq!(names.len(), limits::CACHED_NAMES);
        // Every answer goes, one for each new name, and the lookup stays.
        for i in 0..2 * limits::CACHED_NAMES {
            assert!(names.make_room());
            assert_eq!(names.len(), limits::CACHED_NAMES - 1);
            names.know(&format!("new-{i}.test"), now + SCRIPT_TIME, Vec::new());
        }
        assert!(matches!(names.entries["office"], Entry::Asked(_)));
    });
    drop(slow.answers.send(Ok(Vec::new())));
}

#[test]
fn a_load_that_catches_the_lookup_limit_retries_with_cached_answers() {
    let text = "var route = 'DIRECT';
        for (var i = 0; i < 32; i++) dnsResolve('n' + i);
        try { if (isResolvable('office')) route = 'PROXY o:1'; } catch (e) {}
        function FindProxyForURL() { return route; }";
    let runtime = quick(|_| Ok(vec![OFFICE]));
    let script = PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), runtime).unwrap();
    assert_eq!(told(&ask(&script)), Ok("PROXY o:1"));
}

/// Who ended the call, however the exception came through the script.
#[test]
fn a_refusal_is_told_from_an_exception_of_the_script() -> Result<()> {
    let runtime = quick(|_| Ok(Vec::new()));
    // More names than a call may ask for.
    let refused = "for (var i = 0; i < 33; i++) dnsResolve('n' + i);";
    let (limit, threw) = (Err("Limit"), Err("Threw"));
    for (body, expected) in [
        (refused.to_owned(), limit),
        (
            format!("try {{ {refused} }} finally {{ kept = 1; }}"),
            limit,
        ),
        (
            format!("try {{ {refused} }} catch (e) {{ throw e; }}"),
            limit,
        ),
        (format!("[1].map(function () {{ {refused} }});"), limit),
        (
            format!("[1, 2].sort(function () {{ try {{ {refused} }} finally {{}} }});"),
            limit,
        ),
        (
            format!("try {{ {refused} }} catch (e) {{ throw 1; }}"),
            threw,
        ),
        (
            format!("try {{ {refused} }} catch (e) {{ throw Object.create(e); }}"),
            threw,
        ),
        (
            format!("try {{ {refused} }} catch (e) {{}} return 'x';"),
            Ok("x"),
        ),
        (
            format!("try {{ {refused} }} catch (e) {{}} return 1;"),
            Err("NotText"),
        ),
        (
            format!("try {{ {refused} }} catch (e) {{}} while (true) {{}}"),
            Err("ExecutionLimit"),
        ),
    ] {
        let text = format!("var kept; function FindProxyForURL() {{ {body} }}");
        let script = PacScript::load_inline(&text, Timeout::After(SCRIPT_TIME), runtime.clone())?;
        let answered = ask(&script);
        assert_eq!(told(&answered), expected, "{body}");
        assert_eq!(causes(&answered), [(false, Shortage::WorkLimit)], "{body}");
    }
    // Kept from the call before, it is a thing of the script's like any other.
    let text = format!(
        "var kept; function FindProxyForURL() {{
            if (kept) {{ try {{ dnsResolve('x'.repeat(2000)); }} catch (e) {{}} throw kept; }} try {{ {refused} }} catch (e) {{ kept = e; }} return ''; }}"
    );
    let script = PacScript::load_inline(&text, Timeout::After(SCRIPT_TIME), runtime)?;
    assert_eq!(told(&ask(&script)), Ok(""));
    let answered = ask(&script);
    assert_eq!(told(&answered), Err("Threw"));
    // It is none of this call, though that has one like it.
    assert_eq!(causes(&answered), [(false, Shortage::WorkLimit)]);

    // Of two, the one that is thrown on.
    let lookup = "try { dnsResolve('office'); } catch (e) { kept.push(e); }";
    let limit = "try { dnsResolve('x'.repeat(2000)); } catch (e) { kept.push(e); }";
    for (body, first, last) in [
        (format!("{lookup} {limit}"), "NameLookup", "Limit"),
        (format!("{limit} {lookup}"), "Limit", "NameLookup"),
    ] {
        for (index, expected) in [(0, first), (1, last)] {
            let text = format!(
                "function FindProxyForURL() {{ var kept = []; {body} throw kept[{index}]; }}"
            );
            let runtime = quick(|_| Err(Unresolved::Local));
            let script = PacScript::load_inline(&text, Timeout::After(SCRIPT_TIME), runtime)?;
            assert_eq!(told(&ask(&script)), Err(expected), "{text}");
        }
    }
    Ok(())
}

/// The script is told null for silence too, and only this one is an answer: nothing is
/// reported, and it is kept.
#[test]
fn that_a_name_does_not_exist_is_an_answer() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let names = Arc::clone(&asked);
    let runtime = quick(move |name| {
        names.lock().unwrap().push(name.to_owned());
        Err(Unresolved::Missing)
    });
    let text = "function FindProxyForURL() { return '' + (dnsResolve('name.invalid') === null); }";
    let script = PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), runtime).unwrap();
    for _ in 0..2 {
        let answered = ask(&script);
        assert_eq!((told(&answered), causes(&answered)), (Ok("true"), vec![]));
    }
    assert_eq!(*asked.lock().unwrap(), ["name.invalid"]);
}

/// A resolver that says of each name what the test has put there for it, on a clock that
/// the test moves.
struct Told {
    clock: Arc<HandClock>,
    says: Arc<Mutex<HashMap<&'static str, Found>>>,
    asked: Arc<AtomicUsize>,
    runtime: Runtime,
}
impl Told {
    fn new(says: &[(&'static str, Found)]) -> Self {
        let clock = HandClock::new();
        let says = Arc::new(Mutex::new(says.iter().cloned().collect::<HashMap<_, _>>()));
        let asked = Arc::new(AtomicUsize::new(0));
        let (answers, count) = (Arc::clone(&says), Arc::clone(&asked));
        let runtime = Runtime {
            clock: clock.handle(),
            ..quick(move |name| {
                count.fetch_add(1, SeqCst);
                answers.lock().unwrap()[name].clone()
            })
        };
        Self {
            clock,
            says,
            asked,
            runtime,
        }
    }
    fn say(&self, name: &'static str, found: Found) {
        self.says.lock().unwrap().insert(name, found);
    }
    fn pass(&self, seconds: u64) {
        self.clock.advance(Duration::from_secs(seconds));
    }
}
const FOR_NOW: Found = Err(Unresolved::Unknown);

#[test]
fn localhost_names_need_no_dns_budget() {
    let mut runtime = quick(|_| panic!("unexpected system lookup"));
    runtime.tuning.dns_timeout = Timeout::After(Duration::ZERO);
    let script = PacScript::load_inline(
        "function FindProxyForURL() { return dnsResolveEx('a.LOCALHOST.'); }",
        Timeout::After(SCRIPT_TIME),
        runtime,
    )
    .unwrap();
    let answer = ask(&script);
    assert_eq!(told(&answer), Ok("127.0.0.1;::1"));
    assert!(causes(&answer).is_empty());
}

/// It is asked for again after a pause, and the script loaded once more if it was loaded
/// without knowing. In between nobody asks, and each load and call says what it lacked.
#[test]
fn a_name_that_nobody_can_say_anything_about_is_asked_for_after_a_pause() {
    let lacks = |loading| (loading, Shortage::NameUnavailable);
    let both = format!(
        "{LOADED} var find = FindProxyForURL;
        FindProxyForURL = function () {{ return find() + isResolvable('office'); }};"
    );
    let uncertain = Unresolved::Unknown;
    let resolver = Told::new(&[("office", Err(uncertain))]);
    let script =
        PacScript::load_inline(&both, Timeout::After(SCRIPT_TIME), resolver.runtime.clone())
            .unwrap();
    for expected in ["DIRECT; 1false", "DIRECT; 2false"] {
        let answered = ask(&script);
        assert_eq!(told(&answered), Ok(expected));
        assert_eq!(causes(&answered), [lacks(false)]);
    }
    resolver.pass(4);
    assert_eq!(told(&ask(&script)), Ok("DIRECT; 3false"));
    assert_eq!(resolver.asked.load(SeqCst), 1);
    // Still nobody knows.
    resolver.pass(1);
    let answered = ask(&script);
    assert_eq!(told(&answered), Ok("DIRECT; 1false"));
    assert_eq!(causes(&answered), [lacks(true), lacks(false)]);
    assert_eq!(resolver.asked.load(SeqCst), 2);
    resolver.say("office", Ok(vec![OFFICE]));
    assert_eq!(told(&ask(&script)), Ok("DIRECT; 2false"));
    resolver.pass(5);
    let answered = ask(&script);
    assert_eq!(told(&answered), Ok("PROXY o:1; 1true"));
    assert_eq!(causes(&answered), []);
    assert_eq!(resolver.asked.load(SeqCst), 3);

    // One that asks in its calls alone stays as it is.
    let calls = "var asked = 0; function FindProxyForURL() {
        return ++asked + '' + isResolvable('office') + isResolvable('office'); }";
    let resolver = Told::new(&[("office", FOR_NOW)]);
    let script =
        PacScript::load_inline(calls, Timeout::After(SCRIPT_TIME), resolver.runtime.clone())
            .unwrap();
    assert_eq!(told(&ask(&script)), Ok("1falsefalse"));
    resolver.say("office", Ok(vec![OFFICE]));
    assert_eq!(told(&ask(&script)), Ok("2falsefalse"));
    resolver.pass(5);
    assert_eq!(told(&ask(&script)), Ok("3truetrue"));
    assert_eq!(resolver.asked.load(SeqCst), 2);
}

/// The pause is no longer than an answer is kept, and no longer than itself.
#[test]
fn the_pause_goes_by_the_shorter_time() {
    for (ttl, pause) in [(0, 0), (2, 2), (30, 5), (u64::MAX, 5)] {
        let mut resolver = Told::new(&[("office", FOR_NOW)]);
        resolver.runtime.tuning.dns_ttl = match ttl {
            u64::MAX => Timeout::Off,
            ttl => Timeout::After(Duration::from_secs(ttl)),
        };
        RUNTIME.set(resolver.runtime.clone());
        NAMES.take();
        arm_long(true);
        for _ in 0..2 {
            assert!(resolve("office").unwrap().is_empty());
        }
        if pause > 0 {
            resolver.pass(pause - 1);
            assert!(!contradict_the_load());
            resolver.pass(1);
        }
        assert_eq!(resolver.asked.load(SeqCst), 1);
        assert!(contradict_the_load(), "{ttl}");
    }
}

/// The resolver gives up long after the script did. The pause begins there, however late
/// somebody looks, and the script is loaded again only when it is over.
#[test]
fn the_pause_begins_when_the_resolver_gives_up() {
    for (looks, contradicts) in [(4, false), (5, true), (60, true)] {
        let slow = Slow::new();
        RUNTIME.set(slow.runtime.clone());
        NAMES.take();
        arm(slow.deadline(), true);
        assert!(resolve("office").unwrap().is_empty());
        slow.clock.advance(Duration::from_secs(10));
        slow.answers.send(FOR_NOW).unwrap();
        eventually("the lookup", || {
            NAMES.with_borrow(|names| match &names.entries["office"] {
                Entry::Asked(asked) => asked.lookup.is_over(),
                _ => false,
            })
        });
        slow.clock.advance(Duration::from_secs(looks));
        assert_eq!(contradict_the_load(), contradicts, "{looks}");
    }
}

/// Only what the present load was told counts. The rest of an earlier one is no reason to
/// load it again.
#[test]
fn doubts_end_with_the_load_that_had_them() {
    let resolver = Told::new(&[("office", FOR_NOW), ("other", FOR_NOW)]);
    RUNTIME.set(resolver.runtime.clone());
    NAMES.take();
    arm_long(true);
    assert!(resolve("office").unwrap().is_empty());
    resolver.pass(2);
    assert!(resolve("other").unwrap().is_empty());
    resolver.pass(3);
    assert!(contradict_the_load());
    NAMES.with_borrow_mut(Names::forget_doubts);
    // It finds the office now, and does not ask for the other one.
    resolver.say("office", Ok(vec![OFFICE]));
    arm_long(true);
    assert_eq!(resolve("office").unwrap(), [OFFICE]);
    resolver.pass(10);
    assert!(!contradict_the_load());
}

/// The time that a load takes can end the pause of a name that it asked for first. The
/// question goes on with that load, or it could go on for ever, and the next one does not.
#[test]
fn a_question_loads_the_script_once() {
    let clock = HandClock::new();
    let asked = Arc::new(AtomicUsize::new(0));
    let (moved, count) = (Arc::clone(&clock), Arc::clone(&asked));
    let mut runtime = Runtime {
        clock: clock.handle(),
        ..quick(move |name| {
            if name == "office" {
                count.fetch_add(1, SeqCst);
            } else {
                moved.advance(Duration::from_secs(1));
            }
            FOR_NOW
        })
    };
    runtime.tuning.dns_ttl = Timeout::After(Duration::from_secs(1));
    let text = "isResolvable('office'); isResolvable('other');
        function FindProxyForURL() { return 'DIRECT'; }";
    let script = PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), runtime).unwrap();
    for loads in 2..5 {
        // The pauses of both names are over, so that this load asks for both.
        clock.advance(Duration::from_secs(1));
        assert_eq!(told(&ask(&script)), Ok("DIRECT"));
        assert_eq!(asked.load(SeqCst), loads);
    }
    // That of the first name ended in the last load.
    assert_eq!(told(&ask(&script)), Ok("DIRECT"));
    assert_eq!(asked.load(SeqCst), 5);
}

/// What a load is in doubt of goes last, and costs it another load.
#[test]
fn room_is_made_of_a_doubt_last() {
    let resolver = Told::new(&[("office", FOR_NOW), ("new", FOR_NOW)]);
    RUNTIME.set(resolver.runtime.clone());
    NAMES.take();
    arm_long(true);
    assert!(resolve("office").unwrap().is_empty());
    let later = resolver.clock.time() + Duration::from_secs(1);
    NAMES.with_borrow_mut(|names| {
        for i in 1..limits::CACHED_NAMES {
            names
                .entries
                .insert(format!("{i}.test"), Entry::Failed(later));
        }
        assert!(names.make_room());
        assert!(matches!(names.entries["office"], Entry::Failed(_)) && !names.stale);
        names
            .entries
            .retain(|_, entry| !matches!(entry, Entry::Failed(at) if *at == later));
        assert!(names.make_room() && names.len() == 1);
        for i in 1..limits::CACHED_NAMES {
            let doubted = format!("{i}.test");
            names.entries.insert(doubted.clone(), Entry::Failed(later));
            names.doubt(&doubted);
        }
        assert!(!names.stale);
        assert!(names.make_room());
        assert!(names.stale && !names.entries.contains_key("office"));
    });
}

/// The places belong to the runtime, so they are the same for the thread that a script gets
/// after another one.
#[test]
fn a_script_without_a_place_is_refused_until_one_is_free() {
    static ONE: Capacity = Capacity::new(1, 1);
    let runtime = Runtime {
        capacity: &ONE,
        ..quick(|_| Ok(vec![OFFICE]))
    };
    let text = "function FindProxyForURL() { return dnsResolve('office'); }";
    let load = || PacScript::load_inline(text, Timeout::After(SCRIPT_TIME), runtime.clone());
    let full = |answer| {
        matches!(
            answer,
            Err(Error::Script(ScriptFailure::Worker(
                WorkerFailure::Capacity
            )))
        )
    };
    let place = ONE.scripts.reserve().unwrap();
    assert!(full(load().map(drop)));
    drop(place);
    let script = load().unwrap();
    assert!(full(load().map(drop)));

    // No lookup while there is no place for it, and one that is known needs none.
    let place = ONE.lookups.reserve().unwrap();
    let answered = ask(&script);
    assert_eq!(told(&answered), Err("NameCapacity"));
    assert_eq!(causes(&answered), [(false, Shortage::NameCapacity)]);
    drop(place);
    assert_eq!(told(&ask(&script)), Ok("192.0.2.7"));
    let place = eventually_some("the end of the lookup", || ONE.lookups.reserve().ok());
    assert_eq!(told(&ask(&script)), Ok("192.0.2.7"));
    drop(place);

    // The thread before it is gone, and somebody else has its place.
    block_on(script.shared.worker.enter()).state = super::super::worker::State::Lost;
    let place = eventually_some("the end of the script", || ONE.scripts.reserve().ok());
    assert!(full(ask(&script).answer.map(drop)));
    drop(place);
    assert_eq!(told(&ask(&script)), Ok("192.0.2.7"));
}
fn eventually_some<T>(what: &str, mut get: impl FnMut() -> Option<T>) -> T {
    let mut got = None;
    eventually(what, || {
        got = get();
        got.is_some()
    });
    got.unwrap()
}

/// That all scripts of a program share theirs is seen in a test outside of the crate.
#[test]
fn each_runtime_of_a_unit_test_has_places_of_its_own() {
    let [one, other] = [(); 2].map(|()| Runtime::default().capacity);
    assert!(!std::ptr::eq(one, other) && !std::ptr::eq(one, Capacity::of_process()));
}

#[test]
fn dns_input_and_output_limits_refuse_without_truncating() {
    RUNTIME.set(quick(|name| {
        assert!(name.len() <= limits::DNS_NAME_BYTES);
        Ok(vec![
            IpAddr::from([127, 0, 0, 1]);
            limits::DNS_ADDRESSES + usize::from(name == "overflow")
        ])
    }));
    arm_long(false);
    assert_eq!(
        resolve(&"a".repeat(limits::DNS_NAME_BYTES)).unwrap().len(),
        limits::DNS_ADDRESSES
    );
    assert!(resolve(&"b".repeat(limits::DNS_NAME_BYTES + 1)).is_err());
    assert!(resolve("overflow").is_err());
}
