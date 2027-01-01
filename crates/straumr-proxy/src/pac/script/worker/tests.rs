use super::super::testing::SCRIPT_TIME;
use super::super::worker::State;
use super::super::*;
use futures_lite::future::{block_on, poll_once};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use straumr_base::time::Timeout;
use straumr_diagnostics::gather;
use straumr_test_support::HandClock;
/// A caller that gives up while another one has the script is not asked
/// for afterwards. The script counts its calls.
#[test]
fn an_abandoned_caller_leaves_the_queue() {
    let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
    let script = PacScript::new(text, Timeout::After(Duration::from_secs(5))).unwrap();
    let clock: straumr_base::Shared<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::SystemClock).into();
    let time = || Allowance::new(clock.clone(), Duration::from_secs(5));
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
    let clock: straumr_base::Shared<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::SystemClock).into();
    let time = || Allowance::new(clock.clone(), limit);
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
    let (place, answer) = told.recv_timeout(straumr_test_wait::patience()).unwrap();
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
    let script = PacScript::with_runtime(
        "var asked = 0;
         function FindProxyForURL(u, h) { if (h == 'bad.x') Date.now(); return 'n' + ++asked; }",
        Timeout::After(SCRIPT_TIME),
        straumr_base::Shared::new(Arc::new(straumr_host::SystemClock)),
        crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dates(
                move || {
                    let broken = *now.lock().unwrap();
                    assert!(!broken, "a clock of a test");
                    0
                },
                |_| 0,
            ),
            ..Default::default()
        },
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
    let loads = PacScript::with_runtime(
        "Date.now(); function FindProxyForURL() { return 'DIRECT'; }",
        Timeout::After(SCRIPT_TIME),
        straumr_base::Shared::new(Arc::new(straumr_host::SystemClock)),
        crate::PacScriptTuning {
            inputs: crate::PacInputs::default().dates(|| panic!("a clock of a test"), |_| 0),
            ..Default::default()
        },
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
