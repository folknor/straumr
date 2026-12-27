use super::super::{Event, PacScript, arm, gather};
use super::*;
use crate::{Error, PacScriptTuning, Result, ScriptFailure, Target};
use futures_lite::future::block_on;
use std::sync::{Mutex, atomic::AtomicBool, atomic::AtomicUsize, atomic::Ordering::SeqCst, mpsc};
use straumr_test_support::{HandClock, eventually};

const LONG: Duration = Duration::from_secs(60);
const OFFICE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

type Found = io::Result<Vec<IpAddr>>;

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
            resolver: Arc::new(move |_| {
                count.fetch_add(1, SeqCst);
                moved.advance(tuning.dns_timeout);
                // The test can be over, and a panic here would be printed beside the one
                // that ended it.
                let answer = wait.lock().unwrap().recv();
                answer.unwrap_or_else(|_| Ok(Vec::new()))
            }),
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
        Cutoff::after(self.clock.handle(), LONG)
    }
    fn script(&self, text: &str) -> PacScript {
        PacScript::load_inline(text, LONG, self.runtime.clone()).unwrap()
    }
}
/// Its time stands still, so a lookup has its answer however late its thread gets to run.
fn quick(resolver: impl Fn(&str) -> Found + Send + Sync + 'static) -> Runtime {
    Runtime {
        clock: HandClock::new().handle(),
        resolver: Arc::new(resolver),
        ..Runtime::default()
    }
}
/// Arms a load or a call on the clock of the runtime that is set.
fn arm_long(loading: bool) {
    let clock = RUNTIME.with_borrow(|runtime| Arc::clone(&runtime.clock));
    arm(Cutoff::after(clock, LONG), loading);
}
struct Answered {
    answer: Result<String>,
    events: Vec<Event>,
}
fn ask(script: &PacScript) -> Answered {
    let target = Target::parse("http://a.x/").unwrap();
    let budget = Cutoff::after(Arc::clone(&script.clock), LONG);
    let (answer, events) = gather(|| block_on(script.worker.enter()).ask(&target, &budget));
    Answered { answer, events }
}
fn told(answered: &Answered) -> std::result::Result<&str, ScriptFailure> {
    match &answered.answer {
        Ok(answer) => Ok(answer),
        Err(Error::Script(why)) => Err(*why),
        Err(other) => panic!("{other:?}"),
    }
}
fn causes(answered: &Answered) -> Vec<(bool, Shortage)> {
    let seen = answered.events.iter().map(|event| match event {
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
    for ttl in [Duration::ZERO, Duration::from_secs(30), Duration::MAX] {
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
            Entry::Known(..) => false,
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
    assert!(matches!(resolve("office"), Err(Refused { late: true })));
    end.join().unwrap();
    arm(Cutoff::after(clock.handle(), LONG), false);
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
            names.refresh(slow.clock.time(), Duration::from_secs(30));
            assert!(names.known("office").is_none());
            assert_eq!(names.contradict_the_load(), contradicts);
            names.forget_doubts();
            assert!(!names.contradict_the_load());
        });
    }
}

/// A reply that nobody waited for has its events all the same, and those that come after
/// that stay with the thread.
#[test]
fn a_reply_that_is_too_late_is_drained() {
    use super::super::{deliver, receive};
    let (to, from) = async_channel::bounded(1);
    let past = Cutoff::after(Arc::new(straumr_http::SystemClock), Duration::ZERO);
    let (answer, events) = gather(|| receive::<()>(&past, &from));
    assert!(matches!(answer, Err(NoAnswer::Expired)) && events.is_empty());
    let event = Event::ProxyPacShortage {
        loading: false,
        cause: Shortage::NameTimeout,
    };
    let ((), events) = gather(|| deliver(&to, Ok(()), vec![event]));
    assert_eq!(events, [event]);
}

#[test]
fn what_failed_here_is_asked_for_again_at_once() {
    let failures = AtomicUsize::new(0);
    RUNTIME.set(quick(move |_| {
        if failures.fetch_add(1, SeqCst) == 0 {
            let code = if cfg!(windows) { 10024 } else { 24 };
            return Err(io::Error::from_raw_os_error(code));
        }
        Ok(vec![OFFICE])
    }));
    arm_long(false);
    for _ in 0..2 {
        assert!(resolve("office").unwrap().is_empty());
    }
    assert_eq!(short(), [Shortage::NameLookup]);
    arm_long(false);
    assert_eq!(resolve("office").unwrap(), [OFFICE]);

    // One that panics is no answer either, and nothing begins without time for it.
    RUNTIME.set(quick(|_| panic!("the resolver")));
    arm_long(false);
    assert!(resolve("other").unwrap().is_empty());
    assert_eq!(short(), [Shortage::NameLookup]);
    let mut none = quick(|_| panic!("asked"));
    none.tuning.dns_timeout = Duration::ZERO;
    RUNTIME.set(none);
    arm_long(true);
    assert!(resolve("third").unwrap().is_empty());
    assert_eq!(short(), [Shortage::NameTimeout]);
    assert!(!NAMES.with_borrow_mut(Names::contradict_the_load));
}

/// A lookup whose thread gets to run when its time is up is never begun. Nobody knows more
/// of the name then, so the script is to be loaded again, and that asks the resolver.
#[test]
fn a_lookup_that_never_began_is_asked_for_again() {
    /// Its time passes just before the first thread of a lookup looks at it.
    struct Late {
        clock: Arc<HandClock>,
        passed: AtomicBool,
    }
    impl straumr_http::Clock for Late {
        fn now(&self) -> Instant {
            let lookup = std::thread::current().name() == Some("straumr-aside");
            if lookup && !self.passed.swap(true, SeqCst) {
                self.clock.advance(PacScriptTuning::default().dns_timeout);
            }
            self.clock.time()
        }
        fn sleep_until(&self, at: Instant) -> straumr_http::Sleep {
            self.clock.sleep_until(at)
        }
    }
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    RUNTIME.set(Runtime {
        clock: Arc::new(Late {
            clock: HandClock::new(),
            passed: AtomicBool::new(false),
        }),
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
    eventually("the end of the lookup", || {
        NAMES.with_borrow_mut(Names::contradict_the_load)
    });
    assert_eq!(asked.load(SeqCst), 0);
    NAMES.with_borrow_mut(Names::forget_doubts);
    arm_long(true);
    assert_eq!(resolve("office").unwrap(), [OFFICE]);
    assert_eq!((asked.load(SeqCst), short()), (1, vec![]));
    assert!(!NAMES.with_borrow_mut(Names::contradict_the_load));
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

    // What this host lacked can be there the next time, without a lookup to wait for.
    let failing = AtomicUsize::new(0);
    let runtime = quick(move |_| match failing.fetch_add(1, SeqCst) {
        0 => Err(io::ErrorKind::OutOfMemory.into()),
        _ => Ok(vec![OFFICE]),
    });
    let script = PacScript::load_inline(LOADED, LONG, runtime).unwrap();
    assert_eq!(told(&ask(&script)), Ok("PROXY o:1; 1"));

    // A thread that begins anew tells of its load and of the question.
    let slow = Slow::new();
    let script = slow.script(&asks_again);
    block_on(script.worker.enter()).state =
        super::super::State::Stuck(Cutoff::after(slow.clock.handle(), Duration::ZERO));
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
    eventually("the answer", || told(&ask(&script)) != Ok("DIRECT"));
    for _ in 0..2 {
        assert!(matches!(
            told(&ask(&script)),
            Err(ScriptFailure::DoesNotLoad { at: Some(at) }) if at.line == 2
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
    let now = slow.clock.time() + LONG;
    NAMES.with_borrow_mut(|names| {
        for i in 1..limits::CACHED_NAMES {
            names.know(&format!("{i}.test"), now, Vec::new());
        }
        assert_eq!(names.len(), limits::CACHED_NAMES);
        // Every answer goes, one for each new name, and the lookup stays.
        for i in 0..2 * limits::CACHED_NAMES {
            assert!(names.make_room());
            assert_eq!(names.len(), limits::CACHED_NAMES - 1);
            names.know(&format!("new-{i}.test"), now + LONG, Vec::new());
        }
        assert!(matches!(names.entries["office"], Entry::Asked(_)));
    });
    drop(slow.answers.send(Ok(Vec::new())));
}

/// Who ended the call, however the exception came through the script.
#[test]
fn a_refusal_is_told_from_an_exception_of_the_script() -> Result<()> {
    let runtime = quick(|_| Ok(Vec::new()));
    // More names than a call may ask for.
    let refused = "for (var i = 0; i < 33; i++) dnsResolve('n' + i);";
    let limit = Err(ScriptFailure::Limit);
    let threw = Err(ScriptFailure::Threw { at: None });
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
            Err(ScriptFailure::NotText),
        ),
        (
            format!("try {{ {refused} }} catch (e) {{}} while (true) {{}}"),
            Err(ScriptFailure::ExecutionLimit),
        ),
    ] {
        let text = format!("var kept; function FindProxyForURL() {{ {body} }}");
        let script = PacScript::load_inline(&text, LONG, runtime.clone())?;
        let answered = ask(&script);
        let told = told(&answered).map_err(|why| match why {
            ScriptFailure::Threw { .. } => ScriptFailure::Threw { at: None },
            why => why,
        });
        assert_eq!(told, expected, "{body}");
        assert_eq!(causes(&answered), [(false, Shortage::WorkLimit)], "{body}");
    }
    // Kept from the call before, it is a thing of the script's like any other.
    let text = format!(
        "var kept; function FindProxyForURL() {{
            if (kept) throw kept; try {{ {refused} }} catch (e) {{ kept = e; }} return ''; }}"
    );
    let script = PacScript::load_inline(&text, LONG, runtime)?;
    assert_eq!(told(&ask(&script)), Ok(""));
    let answered = ask(&script);
    assert!(matches!(told(&answered), Err(ScriptFailure::Threw { .. })));
    assert_eq!(causes(&answered), []);
    Ok(())
}
