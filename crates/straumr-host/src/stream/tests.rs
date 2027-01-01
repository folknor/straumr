use super::{
    bounds::Own,
    transport::{Pacing, TransportWaits, Until, Vain, Watch, Way, Woke, WrongClock},
    *,
};
use std::{
    cell::{Cell, RefCell},
    io::{self, ErrorKind},
    panic::{self, AssertUnwindSafe},
    rc::Rc,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use straumr_base::time::{Clock, Cutoff, Deadline, Reading, Sleep, TimeBase, TimeSource, Timeout};

const PACE: Duration = Pacing::SOCKET.length();

#[test]
fn scopes_nest_and_end_also_with_a_panic() {
    let (one, other) = (TransportWaits::default(), TransportWaits::default());
    let error = one.no_room();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert!(!one.suspended());
    without_waiting(&error, || {
        assert!(one.suspended() && !other.suspended());
        // What is said meanwhile is good for the next one.
        without_waiting(&one.no_room(), || assert!(one.suspended())).unwrap();
        assert!(one.suspended(), "the inner scope ended the outer one");
        without_waiting(&other.no_room(), || {
            assert!(one.suspended() && other.suspended());
        })
        .unwrap();
        assert!(!other.suspended());
        let panicked = panic::catch_unwind(AssertUnwindSafe(|| {
            without_waiting(&error, || panic::resume_unwind(Box::new(()))).unwrap();
        }));
        assert!(panicked.is_err() && one.suspended());
    })
    .unwrap();
    assert!(!one.suspended());
}

/// An error that somebody has kept is no hold on the thread that has the stream.
#[test]
fn another_thread_goes_on_waiting() {
    let waits = TransportWaits::default();
    without_waiting(&waits.no_room(), || {
        thread::scope(|scope| {
            let elsewhere = scope.spawn(|| waits.suspended());
            assert!(!elsewhere.join().unwrap());
        });
    })
    .unwrap();
}

#[test]
fn only_the_error_itself_counts() {
    let error = io::Error::other(TransportWaits::default().no_room());
    assert!(without_waiting(&error, || panic!("not done")).is_none());
}

/// A clock that every wait moves on by a second, and what became of the waits.
#[derive(Default)]
struct Fake {
    seconds: Rc<Cell<u32>>,
    fails: Option<ErrorKind>,
}
fn at(start: Reading, seconds: u32) -> Deadline {
    Deadline::At(start + Duration::from_secs(1) * seconds)
}
/// For a read without a bound.
fn own(waits: &TransportWaits, end: Deadline) -> Until {
    waits.until(
        Way::Read,
        &Cutoff::from_engine(
            asked(
                match end {
                    Deadline::At(at) => at,
                    Deadline::Never => start_time(),
                },
                || panic!("there is no bound"),
            ),
            end,
        ),
    )
}
/// A clock that says what the function does.
pub(super) fn start_time() -> Reading {
    TimeSource::new(())
        .base()
        .reading(std::time::Instant::now())
}
struct Asked<F>(F, TimeBase);
impl<F: Fn() -> Reading + Send + Sync> Clock for Asked<F> {
    fn base(&self) -> TimeBase {
        self.1
    }
    fn now(&self) -> std::time::Instant {
        let sample = (self.0)();
        sample.on(sample.base()).unwrap()
    }
    fn sleep_until(&self, _: std::time::Instant) -> Sleep {
        unreachable!("nobody waits for it")
    }
}
pub(super) fn asked(
    start: Reading,
    now: impl Fn() -> Reading + Send + Sync + 'static,
) -> straumr_base::Shared<dyn Clock> {
    Arc::new(Asked(now, start.base())).into()
}
/// A clock that is set.
fn other(now: impl Fn() -> Reading + Send + Sync + 'static) -> straumr_base::Shared<dyn Clock> {
    Arc::new(Asked(now, TimeSource::new(()).base())).into()
}
pub(super) fn hand(now: Reading) -> (Arc<Mutex<Reading>>, straumr_base::Shared<dyn Clock>) {
    let hand = Arc::new(Mutex::new(now));
    let time = Arc::clone(&hand);
    (hand, asked(now, move || *time.lock().unwrap()))
}
struct FakeWatch(Reading, Rc<Cell<u32>>, Option<ErrorKind>);
impl Watch for FakeWatch {
    fn now(&self) -> Reading {
        self.0 + Duration::from_secs(1) * self.1.get()
    }
    fn pause(&self, _: Duration) -> Result<(), WrongClock> {
        panic!("every wait took a second");
    }
    fn wait(&self, _: Deadline) -> io::Result<Woke> {
        self.1.set(self.1.get() + 1);
        self.2.map_or(Ok(Woke::MaybeReady), |kind| Err(kind.into()))
    }
}

#[test]
fn a_watch_distinguishes_time_bases_even_at_the_same_instant() {
    use straumr_base::time::Remaining;
    let start = start_time();
    let clock = asked(start, move || start);
    let other = other(move || start);
    let seconds = Rc::new(Cell::new(0));
    let watch = FakeWatch(start, Rc::clone(&seconds), None);
    let waits = TransportWaits::default();
    for clock in [clock.clone(), other.clone()] {
        let unlimited = waits.until(Way::Read, &Cutoff::after(clock, Timeout::Off));
        assert_eq!(unlimited.end(), Deadline::Never);
        assert_eq!(watch.left(unlimited.end()), Ok(Remaining::Unlimited));
    }

    let local = waits.until(Way::Read, &Cutoff::after(clock, PACE));
    assert_eq!(watch.left(local.end()), Ok(Remaining::For(PACE)));
    let foreign = waits.until(Way::Read, &Cutoff::after(other, PACE));
    assert_eq!(watch.left(foreign.end()), Err(WrongClock));
    for step in [Step::Blocked, Step::Again, Step::Interrupted] {
        let mut first = Some(step);
        let result = exchange(&waits.no_room(), |_| {
            waits.no_input(&foreign, || {
                Box::new(FakeWatch(start, Rc::clone(&seconds), None))
            });
            first.take().expect("a foreign deadline ends the exchange")
        });
        let Exchanged::<()>::Failed(error) = result else {
            panic!("{result:?}");
        };
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(seconds.get(), 0);
    }
}

impl Fake {
    fn silent(&self, waits: &TransportWaits, start: Reading, end: u32) {
        waits.no_input(&own(waits, at(start, end)), || {
            Box::new(FakeWatch(start, Rc::clone(&self.seconds), self.fails))
        });
    }
}

/// The end is that of the first read, however often the wait comes back early, and
/// the last look comes after it. A look that was cut short is none.
#[test]
fn an_exchange_ends_with_the_first_read_and_a_last_look() {
    let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
    let mut looks = Vec::new();
    let ended = exchange(&waits.no_room(), |look| {
        let last = look == Look::ReadOnly;
        assert!(waits.suspended());
        looks.push(last);
        fake.silent(&waits, start, fake.seconds.get() + 3);
        if looks.len() == 4 {
            return Step::Again;
        }
        Step::<()>::Blocked
    });
    assert!(matches!(ended, Exchanged::NotNow(_)));
    assert_eq!(looks, [false, false, false, true, true]);
    assert_eq!(fake.seconds.get(), 3);
    assert!(!waits.suspended());
}

/// Output that goes on byte by byte does not put the end off.
#[test]
fn progress_does_not_hide_the_end() {
    let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
    let mut steps = 0;
    let ended = exchange(&waits.no_room(), |look| {
        let last = look == Look::ReadOnly;
        fake.silent(&waits, start, 2);
        if last {
            return Step::Blocked;
        }
        steps += 1;
        fake.seconds.set(steps);
        Step::<()>::Again
    });
    assert!(matches!(ended, Exchanged::NotNow(_)));
    assert_eq!(steps, 2);
}

#[test]
fn nobody_waits_inside_of_a_scope_that_forbids_it() {
    let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
    let error = waits.no_room();
    let once = || {
        let mut steps = 0;
        let ended = exchange(&error, |look| {
            let last = look == Look::ReadOnly;
            assert!(!last);
            steps += 1;
            fake.silent(&waits, start, 9);
            Step::<()>::Blocked
        });
        assert!(matches!(ended, Exchanged::NotNow(_)));
        assert_eq!((steps, fake.seconds.get()), (1, 0));
    };
    without_waiting(&error, once).unwrap();
    // The outer exchange waits for the inner one.
    let mut outer = 0;
    let ended = exchange(&error, |_| {
        outer += 1;
        if outer == 2 {
            return Step::Done(());
        }
        once();
        Step::Blocked
    });
    assert!(matches!(ended, Exchanged::Done(())));
    assert_eq!(fake.seconds.get(), 1);
    // A stream in between that suspends the waits, as TLS does, is no such scope.
    fake.seconds.set(0);
    let ended = exchange(&error, |look| {
        let last = look == Look::ReadOnly;
        without_waiting(&error, || fake.silent(&waits, start, 2)).unwrap();
        if last { Step::Done(()) } else { Step::Blocked }
    });
    assert!(matches!(ended, Exchanged::Done(())));
    assert_eq!(fake.seconds.get(), 2);
}

#[test]
fn an_exchange_needs_a_transport_that_takes_part() {
    let bare = ErrorKind::WouldBlock.into();
    let ended = exchange(&bare, |_| -> Step<()> { panic!("not done") });
    assert!(matches!(ended, Exchanged::Unable));
    // It can be suspended and does not say how to wait.
    let waits = TransportWaits::default();
    let ended = exchange(&waits.no_room(), |_| Step::<()>::Blocked);
    assert!(matches!(ended, Exchanged::NotNow(_)));
    // A wait that fails is the end, and one that was interrupted is not.
    let start = start_time();
    for (kind, waited) in [(ErrorKind::OutOfMemory, 1), (ErrorKind::Interrupted, 3)] {
        let fake = Fake {
            fails: Some(kind),
            ..Fake::default()
        };
        let ended = exchange(&waits.no_room(), |_| {
            fake.silent(&waits, start, 3);
            Step::<()>::Blocked
        });
        match ended {
            Exchanged::Failed(error) => assert_eq!(error.kind(), ErrorKind::OutOfMemory),
            Exchanged::NotNow(_) => assert_eq!(kind, ErrorKind::Interrupted),
            ended => panic!("{ended:?}"),
        }
        assert_eq!(fake.seconds.get(), waited);
    }
}

#[test]
fn interrupted_exchange_waits_go_on_until_the_end() {
    let waits = TransportWaits::default();
    let start = start_time();
    let fake = Fake {
        fails: Some(ErrorKind::Interrupted),
        ..Fake::default()
    };
    let mut calls = 0;
    let ended = exchange(&waits.no_room(), |look| {
        let last = look == Look::ReadOnly;
        calls += 1;
        fake.silent(&waits, start, 1000);
        if last || calls % 2 == 1 {
            Step::<()>::Blocked
        } else {
            Step::Interrupted
        }
    });
    assert!(matches!(ended, Exchanged::NotNow(_)));
    assert_eq!(fake.seconds.get(), 1000);
}

#[test]
fn only_readiness_that_leads_nowhere_twice_costs_a_pause() {
    let (soon, late) = (PACE / 2, PACE);
    let mut vain = Vain::new(PACE);
    assert!(!vain.failed());
    vain.waited(Woke::MaybeReady, soon);
    assert!(!vain.failed());
    // One wait counts once, however many attempts follow.
    assert!(!vain.failed());
    for _ in 0..300 {
        vain.waited(Woke::MaybeReady, soon);
        assert!(vain.failed());
        assert!(!vain.failed(), "the next attempt gets to wait");
    }
    // A short step that ran out is no lie, and what waited is none either.
    for (woke, took) in [
        (Woke::NothingSeen, Duration::ZERO),
        (Woke::MaybeReady, late),
    ] {
        for _ in 0..3 {
            vain.waited(woke, took);
            assert!(!vain.failed());
        }
        vain.waited(Woke::MaybeReady, soon);
        assert!(!vain.failed());
        vain.waited(Woke::MaybeReady, soon);
        assert!(vain.failed());
    }
    vain.waited(Woke::MaybeReady, soon);
    vain.moved();
    assert!(!vain.failed());
}

#[test]
fn a_foreign_pause_deadline_ends_the_exchange() {
    struct Immediate(Reading, Deadline);
    impl Watch for Immediate {
        fn now(&self) -> Reading {
            self.0
        }
        fn pause(&self, _: Duration) -> Result<(), WrongClock> {
            self.left(self.1)?;
            Ok(())
        }
        fn wait(&self, _: Deadline) -> io::Result<Woke> {
            Ok(Woke::MaybeReady)
        }
    }
    let waits = TransportWaits::default();
    let start = start_time();
    let foreign = Deadline::At(start_time());
    let mut turns = 0;
    let ended = exchange::exchange_measured(
        &waits.no_room(),
        || start,
        |_| {
            turns += 1;
            assert!(turns <= 3, "the pause should have failed");
            waits.no_input(&own(&waits, Deadline::Never), || {
                Box::new(Immediate(start, foreign))
            });
            Step::<()>::Blocked
        },
    );
    let Exchanged::Failed(error) = ended else {
        panic!("{ended:?}")
    };
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(turns, 3);
}

/// A transport that waits in short steps is not paused, and after a pause there is a step before
/// the next wait. Nor is one that has waited while its own clock stood still.
#[test]
fn an_exchange_pauses_for_a_lie_alone_and_looks_again_after_it() {
    struct Seen {
        woke: Woke,
        log: RefCell<String>,
    }
    struct Steps(Reading, Rc<Seen>);
    impl Watch for Steps {
        fn now(&self) -> Reading {
            self.0
        }
        fn pause(&self, _: Duration) -> Result<(), WrongClock> {
            self.1.log.borrow_mut().push('p');
            Ok(())
        }
        fn wait(&self, _: Deadline) -> io::Result<Woke> {
            self.1.log.borrow_mut().push('w');
            Ok(self.1.woke)
        }
    }
    let start = start_time();
    for (woke, took, log) in [
        (Woke::NothingSeen, Duration::ZERO, "swswswsw"),
        (Woke::MaybeReady, Duration::ZERO, "swswspsw"),
        (Woke::MaybeReady, PACE, "swswswsw"),
    ] {
        let real = Cell::new(start);
        let measure = || {
            real.set(real.get() + took);
            real.get()
        };
        let waits = TransportWaits::default();
        let seen = Rc::new(Seen {
            woke,
            log: RefCell::default(),
        });
        let ended = exchange::exchange_measured(&waits.no_room(), measure, |_| {
            if seen.log.borrow().len() == log.len() {
                return Step::Done(());
            }
            seen.log.borrow_mut().push('s');
            waits.no_input(&own(&waits, Deadline::Never), || {
                Box::new(Steps(start, Rc::clone(&seen)))
            });
            Step::Blocked
        });
        assert!(matches!(ended, Exchanged::Done(())));
        assert_eq!(*seen.log.borrow(), log);
    }
}

#[test]
fn waits_that_lead_nowhere_are_spaced_out() {
    let (waits, start) = (TransportWaits::default(), start_time());
    struct Immediate(Rc<Cell<Reading>>);
    impl Watch for Immediate {
        fn now(&self) -> Reading {
            self.0.get()
        }
        fn pause(&self, length: Duration) -> Result<(), WrongClock> {
            self.0.set(self.now() + length);
            Ok(())
        }
        fn wait(&self, _: Deadline) -> io::Result<Woke> {
            Ok(Woke::MaybeReady)
        }
    }
    let now = Rc::new(Cell::new(start));
    let end = start + PACE * 3 + PACE / 2;
    let ended = exchange(&waits.no_room(), |_| {
        waits.no_input(&own(&waits, Deadline::At(end)), || {
            Box::new(Immediate(Rc::clone(&now)))
        });
        Step::<()>::Blocked
    });
    assert!(matches!(ended, Exchanged::NotNow(_)));
    assert_eq!(now.get(), end);
}

/// The end holds although no read of the later steps has said it.
#[test]
fn a_step_that_was_cut_short_is_held_to_the_end() {
    let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
    let mut steps = 0;
    let ended = exchange(&waits.no_room(), |look| {
        let last = look == Look::ReadOnly;
        steps += 1;
        if last {
            return Step::Done(steps);
        }
        if steps == 1 {
            fake.silent(&waits, start, 2);
        }
        assert!(steps < 4, "the end is forgotten");
        fake.seconds.set(steps - 1);
        Step::Again
    });
    assert!(matches!(ended, Exchanged::Done(4)), "{ended:?}");
}

/// A transport on a clock of its own, whose every wait takes all of its time.
struct Timed {
    waits: TransportWaits,
    now: Rc<Cell<Reading>>,
    own: Duration,
}
impl Timed {
    fn read(&self) -> io::Error {
        let own = Deadline::after(self.now.get(), self.own);
        let now = self.now.get();
        let until = self.waits.until(
            Way::Read,
            &Cutoff::from_engine(asked(now, move || now), own),
        );
        self.now.set(until.end().expect("finite deadline"));
        self.waits.nothing_by(&until)
    }
}
/// With so much left, however long the test takes.
fn bound(left: Duration) -> Bound {
    let begun = start_time();
    Bound {
        cutoff: Cutoff::after(other(move || begun), left),
        write: crate::stream::WritePolicy::FinalAttempt,
        transport: crate::stream::TransportTimeout::Keep,
    }
}

const HARD: bool = false;
fn bounded(
    end: Reading,
    clock: &straumr_base::Shared<dyn Clock>,
    last_look: bool,
    alone: bool,
) -> Bound {
    Bound {
        cutoff: Cutoff::from_engine(
            clock.clone(),
            Deadline::At(clock.base().reading(end.on(end.base()).unwrap())),
        ),
        write: if last_look {
            crate::stream::WritePolicy::FinalAttempt
        } else {
            crate::stream::WritePolicy::HardStop
        },
        transport: if alone {
            crate::stream::TransportTimeout::Ignore
        } else {
            crate::stream::TransportTimeout::Keep
        },
    }
}

/// A driver on the clock of the transport has its own end, and nobody asks for the time,
/// which would go on in between.
#[test]
fn a_bound_on_the_same_clock_keeps_its_end() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let end = start + PACE * 5;
    let silent = other(|| panic!("there is nothing to work out"));
    let system: straumr_base::Shared<dyn Clock> = Arc::new(crate::SystemClock).into();
    for (driver, transport) in [
        (silent.clone(), silent),
        (system, crate::SystemClock::shared().clone()),
    ] {
        let mut read = Operation::default();
        let until = read
            .within(Some(bounded(end, &driver, true, false)), || {
                waits.until(Way::Read, &Cutoff::after(transport.clone(), Timeout::Off))
            })
            .unwrap();
        assert_eq!(
            until.end(),
            Deadline::At(transport.base().reading(end.on(end.base()).unwrap()))
        );
        assert!(until.bounded());
    }
    // One that has passed was before a timeout that begins now.
    let (_, clock) = hand(start + PACE);
    let error = Operation::default()
        .within(Some(bounded(start, &clock, true, false)), || {
            waits.until(
                Way::Read,
                &Cutoff::from_engine(clock.clone(), Deadline::At(start + PACE)),
            )
        })
        .unwrap();
    assert!(error.bounded());
}

/// The thread is held up between the two clocks. The wait ends late then, and never early,
/// also if the times of the two look alike.
#[test]
fn a_bound_on_another_clock_never_ends_early() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let (hand, transport) = hand(start);
    let time = Arc::clone(&hand);
    let driver = other(move || {
        *time.lock().unwrap() += PACE;
        start
    });
    let until = Operation::default()
        .within(
            Some(bounded(start + PACE * 4 / 5, &driver, HARD, false)),
            || {
                waits.until(
                    Way::Write,
                    &Cutoff::from_engine(transport.clone(), Deadline::At(start + PACE * 3 / 2)),
                )
            },
        )
        .unwrap();
    assert!(!until.bounded(), "the own timeout is first");
    assert_eq!(until.end(), Deadline::At(start + PACE * 3 / 2));
    assert_eq!(until.bar(), Deadline::At(start + PACE * 9 / 5));
}

#[test]
fn a_bound_across_the_full_clock_range_keeps_its_mark_and_end() {
    let span = Duration::MAX - Duration::from_nanos(1);
    let last = Deadline::after(start_time(), span);
    let end = last.expect("finite deadline");
    if let Some(first) = end.checked_sub(Duration::MAX) {
        let waits = TransportWaits::default();
        let driver = other(move || first);
        let transport = asked(first, move || first);
        let bound = bounded(end, &driver, HARD, false);
        let until = Operation::default()
            .within(Some(bound), || {
                waits.until(Way::Write, &Cutoff::after(transport.clone(), Timeout::Off))
            })
            .unwrap();
        assert!(until.bounded());
        assert_eq!([until.end(), until.bar()], [last; 2]);
    }
}

/// Whoever ends the wait, no write begins after the first bound that forbids it.
#[test]
fn the_first_hard_bound_bars_writes_whatever_ends_the_wait() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let clock = asked(start, move || start);
    let at = |n: u32| start + PACE * n;
    let until = |own| waits.until(Way::Write, &Cutoff::from_engine(clock.clone(), own));
    for (own, outer, inner, end, cut) in [
        (Deadline::Never, (15, HARD), (10, true), 10, true),
        (Deadline::At(at(10)), (15, HARD), (20, true), 10, false),
        // At once.
        (Deadline::At(at(15)), (15, HARD), (15, true), 15, false),
        (Deadline::Never, (20, true), (15, HARD), 15, true),
    ] {
        let (mut around, mut within) = (Operation::default(), Operation::default());
        let (until, error) = around
            .within(Some(bounded(at(outer.0), &clock, outer.1, false)), || {
                let inner = bounded(at(inner.0), &clock, inner.1, false);
                within
                    .within(Some(inner), || {
                        let until = until(own);
                        (until.clone(), waits.no_room_by(&until))
                    })
                    .unwrap()
            })
            .unwrap();
        assert_eq!(until.end(), Deadline::At(at(end)));
        assert_eq!(until.bar(), Deadline::At(at(15)));
        assert_eq!(within.resume(&error), cut);
        assert!(!around.resume(&error));
    }
}

/// `alone` leaves out what is set on the transport, and not what a call was given.
#[test]
fn a_deadline_that_a_call_was_given_holds_in_every_bound() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let clock = asked(start, move || start);
    let at = |n: u32| start + PACE * n;
    let never = || Bound {
        cutoff: Cutoff::after(clock.clone(), Timeout::Off),
        ..bounded(start, &clock, true, true)
    };
    let set = |end: u32| {
        waits.until(
            Way::Write,
            &Cutoff::from_engine(clock.clone(), Deadline::At(at(end))),
        )
    };
    let given = |end: u32| waits.until_by(Way::Write, Own::given(Deadline::At(at(end))), &clock);
    let soft = || bounded(at(30), &clock, true, true);
    for bound in [&never as &dyn Fn() -> Bound, &soft] {
        let until = Operation::default()
            .within(Some(bound()), || given(10))
            .unwrap();
        assert_eq!([until.end(), until.bar()], [Deadline::At(at(10)); 2]);
        assert!(!until.bounded());
        let until = Operation::default()
            .within(Some(bound()), || set(10))
            .unwrap();
        assert_eq!(
            [until.end(), until.bar()],
            [bound().cutoff.end(), Deadline::Never]
        );
    }

    // Of a call that goes on the first one holds, or a later one that is shorter.
    for (first, second, holds) in [(20, 40, 20), (40, 20, 20)] {
        let mut write = Operation::default();
        for (given_end, bound) in [(first, 10), (second, 15)] {
            let error = write
                .within(Some(bounded(at(bound), &clock, true, false)), || {
                    waits.no_room_by(&given(given_end))
                })
                .unwrap();
            assert!(write.resume(&error));
        }
        let until = write
            .within(Some(bounded(at(30), &clock, true, true)), || given(50))
            .unwrap();
        assert_eq!([until.end(), until.bar()], [Deadline::At(at(holds)); 2]);
        assert!(!until.bounded());
    }

    // The two kinds do not take each other's place.
    let mut write = Operation::default();
    let error = write
        .within(Some(bounded(at(5), &clock, true, false)), || {
            waits.no_room_by(&given(20))
        })
        .unwrap();
    assert!(write.resume(&error));
    let until = write.within(None, || set(10)).unwrap();
    assert_eq!(until.end(), Deadline::At(at(10)));
    assert_eq!(until.bar(), Deadline::At(at(20)));
}

/// However often a bound cuts a read short, its own timeout is there once. After a
/// call that was not cut it begins anew.
#[test]
fn a_read_that_is_cut_keeps_its_own_end() {
    let start = start_time();
    let timed = Timed {
        waits: TransportWaits::default(),
        now: Rc::new(Cell::new(start)),
        own: PACE * 5,
    };
    let mut read = Operation::default();
    for _ in 0..2 {
        let begun = timed.now.get();
        for passed in [2, 4] {
            let error = read.within(Some(bound(PACE * 2)), || timed.read()).unwrap();
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            assert!(read.resume(&error));
            assert_eq!((timed.now.get() - begun).unwrap(), PACE * passed);
        }
        // Also if there is no bound any more.
        let error = read.within(None, || timed.read()).unwrap();
        assert!(!read.resume(&error));
        assert_eq!(timed.now.get(), begun + PACE * 5);
    }
    // An error of an earlier use is not this one's.
    let old = read
        .within(Some(bound(Duration::ZERO)), || timed.read())
        .unwrap();
    let new = read
        .within(Some(bound(Duration::ZERO)), || timed.read())
        .unwrap();
    assert!(!read.resume(&old) && read.resume(&new));
}

#[test]
fn a_bound_can_leave_the_own_timeout_out() {
    let timed = Timed {
        waits: TransportWaits::default(),
        now: Rc::new(Cell::new(start_time())),
        own: Duration::ZERO,
    };
    let begun = timed.now.get();
    let mut read = Operation::default();
    let mut alone = bound(PACE);
    alone.transport = TransportTimeout::Ignore;
    let error = read.within(Some(alone), || timed.read()).unwrap();
    assert!(read.resume(&error));
    assert!(timed.now.get() > begun);
    // Not that of a driver around it.
    let mut outer = Operation::default();
    let begun = timed.now.get();
    let error = outer
        .within(Some(bound(Duration::ZERO)), || {
            let mut alone = bound(PACE);
            alone.transport = TransportTimeout::Ignore;
            let error = read.within(Some(alone), || timed.read()).unwrap();
            assert!(!read.resume(&error));
            error
        })
        .unwrap();
    assert!(outer.resume(&error));
    assert_eq!(timed.now.get(), begun);
}

/// It leaves the timeout of the transport out and ends nothing itself, so its driver is
/// told of no end, whatever bound is around it or in it.
#[test]
fn a_bound_without_an_end_has_no_mark() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let own = Deadline::At(start + PACE * 5);
    let finite = |length: u32| Bound {
        cutoff: Cutoff::from_engine(
            asked(start, move || start),
            Deadline::At(start + PACE * length),
        ),
        write: crate::stream::WritePolicy::FinalAttempt,
        transport: crate::stream::TransportTimeout::Keep,
    };
    let never = |alone| Bound {
        cutoff: Cutoff::from_engine(
            other(|| panic!("there is nothing to ask it for")),
            Deadline::Never,
        ),
        write: crate::stream::WritePolicy::HardStop,
        transport: if alone {
            crate::stream::TransportTimeout::Ignore
        } else {
            crate::stream::TransportTimeout::Keep
        },
    };
    let until = || {
        waits.until(
            Way::Read,
            &Cutoff::from_engine(asked(start, move || start), own),
        )
    };
    let (mut outer, mut inner) = (Operation::default(), Operation::default());

    let alone = inner.within(Some(never(true)), until).unwrap();
    assert_eq!(alone.end(), Deadline::Never);
    assert!(!alone.bounded() && alone.bar() == Deadline::Never);
    let ordinary = inner.within(Some(never(false)), until).unwrap();
    assert_eq!(ordinary.end(), own);
    assert!(!ordinary.bounded());

    // One that ends counts, though the transport would have ended before it.
    let (around, error) = outer
        .within(Some(finite(9)), || {
            inner
                .within(Some(never(true)), || {
                    let until = until();
                    (until.clone(), waits.nothing_by(&until))
                })
                .unwrap()
        })
        .unwrap();
    assert!(around.bounded() && around.end() > own);
    assert!(outer.resume(&error) && !inner.resume(&error));
    let (mut outer, mut inner) = (Operation::default(), Operation::default());
    let (inside, error) = outer
        .within(Some(never(true)), || {
            inner
                .within(Some(finite(9)), || {
                    let until = until();
                    (until.clone(), waits.nothing_by(&until))
                })
                .unwrap()
        })
        .unwrap();
    assert!(inside.bounded() && inside.end() > own);
    assert!(!outer.resume(&error) && inner.resume(&error));
}

/// The driver of the inner one has a later end than the outer one's, and hears of a
/// timeout. The outer one knows its own.
#[test]
fn the_bound_that_ends_first_is_told() {
    let timed = Timed {
        waits: TransportWaits::default(),
        now: Rc::new(Cell::new(start_time())),
        own: PACE * 9,
    };
    let (mut outer, mut inner) = (Operation::default(), Operation::default());
    let error = outer
        .within(Some(bound(PACE)), || {
            let error = inner
                .within(Some(bound(PACE * 5)), || timed.read())
                .unwrap();
            assert!(!inner.resume(&error));
            error
        })
        .unwrap();
    assert!(outer.resume(&error));
}

/// TLS finds no room in time, and looks for input because of that. What that read
/// says is the doing of the same bound.
#[test]
fn a_read_for_want_of_room_has_the_mark_of_the_write() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let mut write = Operation::default();
    let clock = asked(start, move || start);
    let read = |waits: &TransportWaits| {
        waits.until(Way::Read, &Cutoff::after(clock.clone(), Timeout::Off))
    };
    let error = write
        .within(Some(bound(Duration::ZERO)), || {
            let until = waits.until(Way::Write, &Cutoff::after(clock.clone(), Timeout::Off));
            let no_room = waits.no_room_by(&until);
            without_waiting(&no_room, || waits.nothing_by(&read(&waits))).unwrap()
        })
        .unwrap();
    assert!(write.resume(&error));
    // A write that ran into its own timeout leaves none.
    let mut write = Operation::default();
    let error = write
        .within(Some(bound(PACE * 9)), || {
            let until = waits.until(
                Way::Write,
                &Cutoff::from_engine(clock.clone(), Deadline::At(start)),
            );
            without_waiting(&waits.no_room_by(&until), || {
                waits.nothing_by(&read(&waits))
            })
            .unwrap()
        })
        .unwrap();
    assert!(!write.resume(&error));
}

/// TLS sends before it reads. A read that goes on and is stopped by its output has not looked for
/// input, so what was left of its timeout stays.
#[test]
fn a_read_that_its_output_cuts_keeps_its_own_end() {
    let timed = Timed {
        waits: TransportWaits::default(),
        now: Rc::new(Cell::new(start_time())),
        own: PACE * 5,
    };
    let begun = timed.now.get();
    let mut read = Operation::default();
    let error = read.within(Some(bound(PACE * 2)), || timed.read()).unwrap();
    assert!(read.resume(&error));
    for _ in 0..3 {
        let error = read
            .within(Some(bound(Duration::ZERO)), || {
                let now = timed.now.get();
                let clock = asked(now, move || now);
                let until = timed
                    .waits
                    .until(Way::Write, &Cutoff::after(clock.clone(), Timeout::Off));
                let no_room = timed.waits.no_room_by(&until);
                without_waiting(&no_room, || timed.read()).unwrap()
            })
            .unwrap();
        assert!(read.resume(&error));
    }
    let error = read.within(None, || timed.read()).unwrap();
    assert!(!read.resume(&error));
    assert_eq!(timed.now.get(), begun + PACE * 5);
    // That was the end of it, and the next one begins anew.
    drop(read.within(None, || timed.read()).unwrap());
    assert_eq!(timed.now.get(), begun + PACE * 10);
}

/// The last step need not get as far as the transport.
#[test]
fn an_exchange_tells_which_end_it_was() {
    let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
    for (own, cut) in [(1, false), (3, true)] {
        fake.seconds.set(0);
        let mut read = Operation::default();
        let seconds = Rc::clone(&fake.seconds);
        let bound = bound(Duration::from_secs(2));
        let ended = read
            .within(Some(bound), || {
                exchange(&waits.no_room(), |look| {
                    let last = look == Look::ReadOnly;
                    if !last {
                        let now = start + Duration::from_secs(1) * seconds.get();
                        let until = waits.until(
                            Way::Read,
                            &Cutoff::from_engine(asked(now, move || now), at(start, own)),
                        );
                        waits.no_input(&until, || {
                            Box::new(FakeWatch(start, Rc::clone(&fake.seconds), None))
                        });
                        drop(waits.nothing_by(&until));
                    }
                    Step::<()>::Blocked
                })
            })
            .unwrap();
        let Exchanged::NotNow(error) = ended else {
            panic!("{ended:?}")
        };
        assert_eq!(read.resume(&error), cut);
    }
}

#[test]
fn an_exchange_keeps_the_first_mark_across_equal_observations() {
    for same_step in [true, false] {
        let (waits, fake, start) = (TransportWaits::default(), Fake::default(), start_time());
        let clock = asked(start, move || start);
        let mut operations = [Operation::default(), Operation::default()];
        let mut steps = 0;
        let result = exchange(&waits.no_room(), |look| {
            let last = look == Look::ReadOnly;
            steps += 1;
            assert!(steps <= 4);
            if last {
                // Neither the deferred last look nor its retry observes an empty read.
                return if steps == 3 {
                    Step::Interrupted
                } else {
                    Step::<()>::Blocked
                };
            }
            for (index, op) in operations.iter_mut().enumerate() {
                if if same_step {
                    steps == 1
                } else {
                    steps == index + 1
                } {
                    op.within(
                        Some(bounded(start + Duration::from_secs(2), &clock, true, false)),
                        || {
                            let until =
                                waits.until(Way::Read, &Cutoff::after(clock.clone(), Timeout::Off));
                            waits.no_input(&until, || {
                                Box::new(FakeWatch(start, Rc::clone(&fake.seconds), None))
                            });
                        },
                    )
                    .unwrap();
                }
            }
            if same_step && steps == 2 {
                fake.seconds.set(2);
                return Step::Again;
            }
            Step::Blocked
        });
        let Exchanged::NotNow(err) = result else {
            panic!("{result:?}")
        };
        assert_eq!(steps, 4);
        assert!(operations[0].resume(&err));
        assert!(!operations[1].resume(&err));
    }
}

#[test]
fn an_interrupted_exchange_without_a_clock_returns_control() {
    let waits = TransportWaits::default();
    let mut calls = 0;
    let result = exchange(&waits.no_room(), |_| {
        calls += 1;
        assert!(calls <= Budget::LIMIT);
        Step::<()>::Interrupted
    });
    assert_eq!(calls, Budget::LIMIT);
    assert!(matches!(result, Exchanged::Deferred));
}

#[test]
fn an_exchange_cannot_defer_an_expired_bound_forever() {
    for interrupted in [true, false] {
        let waits = TransportWaits::default();
        let mut operation = Operation::default();
        let mut looks = Vec::new();
        let result = operation
            .within(Some(bound(Duration::ZERO)), || {
                exchange(&waits.no_room(), |look| {
                    let last = look == Look::ReadOnly;
                    looks.push(last);
                    assert!(looks.len() <= 3);
                    if interrupted {
                        Step::<()>::Interrupted
                    } else {
                        Step::Again
                    }
                })
            })
            .unwrap();
        assert!(matches!(result, Exchanged::Deferred));
        assert_eq!(looks, [false, true, true]);
    }
}

#[test]
fn the_escaping_error_selects_one_transport_and_one_continuation() {
    for selected in 0..2 {
        let start = start_time();
        let timed = [3, 5].map(|n| Timed {
            waits: TransportWaits::default(),
            now: Rc::new(Cell::new(start)),
            own: PACE * n,
        });
        let mut op = Operation::default();
        let errors = op
            .within(Some(bound(PACE)), || {
                let a = timed[0].read();
                let b = Operation::default()
                    .within(None, || timed[1].read())
                    .unwrap();
                [a, b]
            })
            .unwrap();
        let error = &errors[selected];
        assert_eq!(op.cut(error), Some(Cut::BoundElapsed));
        assert_eq!(op.cut(error), Some(Cut::BoundElapsed));
        assert!(op.resume(error));
        assert!(!op.resume(&errors[1 - selected]));
        op.within(None, || {
            drop(timed[1 - selected].read());
            drop(timed[selected].read());
        })
        .unwrap();
        assert_eq!(timed[selected].now.get(), start + timed[selected].own);
        assert_eq!(
            timed[1 - selected].now.get(),
            start + PACE + timed[1 - selected].own
        );
    }
}

#[test]
fn a_wait_cannot_report_for_another_socket_or_direction() {
    let a = TransportWaits::default();
    let b = TransportWaits::default();
    let until = own(&a, Deadline::Never);
    assert!(std::panic::catch_unwind(|| b.nothing_by(&until)).is_err());
    assert!(std::panic::catch_unwind(|| a.no_room_by(&until)).is_err());
}

/// A refusal also leaves the call before it as it was.
#[test]
fn a_teardown_call_is_bounded_or_refused_before_work() {
    struct Last(std::sync::mpsc::Sender<bool>, Operation, io::Error);
    impl Drop for Last {
        fn drop(&mut self) {
            let ran = Cell::new(false);
            let result = self.1.within(Some(bound(Duration::ZERO)), || {
                ran.set(true);
                exchange::expired_bound().is_some()
            });
            self.0
                .send(match result {
                    Ok(bounded) => bounded,
                    Err(NoWaitScope) => {
                        !ran.get() && self.1.cut(&self.2) == Some(Cut::BoundElapsed)
                    }
                })
                .unwrap();
        }
    }
    thread_local! {
        static LAST: Cell<Option<Last>> = const { Cell::new(None) };
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // It is registered before the scopes, which are gone by the time it is dropped.
        LAST.set(None);
        let (waits, mut operation) = (TransportWaits::default(), Operation::default());
        let error = operation
            .within(Some(bound(Duration::ZERO)), || {
                let clock: straumr_base::Shared<dyn Clock> = Arc::new(crate::SystemClock).into();
                waits.nothing_by(
                    &waits.until(Way::Read, &Cutoff::after(clock.clone(), Timeout::Off)),
                )
            })
            .unwrap();
        LAST.set(Some(Last(tx, operation, error)));
    })
    .join()
    .unwrap();
    assert!(rx.recv().unwrap());
}

#[test]
fn early_bounds_pause_once_on_the_drivers_clock() {
    let start = start_time();
    let waits = TransportWaits::default();
    for last in [false, true] {
        for left in [Duration::ZERO, PACE / 2, PACE * 2] {
            let (time, clock) = hand(start);
            let end = start + PACE * 2;
            let mut operation = Operation::default();
            let error = operation
                .within(Some(bounded(end, &clock, last, false)), || {
                    let until = waits.until(Way::Read, &Cutoff::after(clock.clone(), Timeout::Off));
                    waits.nothing_by(&until)
                })
                .unwrap();
            *time.lock().unwrap() = end - left;
            let mut delay = None;
            assert!(operation.resume_with(&error, |d| delay = Some(d)));
            assert_eq!(delay, (!left.is_zero()).then_some(left.min(PACE)));
            assert!(!operation.resume_with(&error, |_| panic!("already resumed")));
        }
    }
}

/// A logger with a socket of its own waits as long as that says, and leaves what was kept for the
/// call around it.
#[test]
fn work_apart_has_no_part_in_the_call_around_it() {
    let start = start_time();
    let [stream, logger] = [3, 7].map(|n| Timed {
        waits: TransportWaits::default(),
        now: Rc::new(Cell::new(start)),
        own: PACE * n,
    });
    let clock = asked(start, move || start);
    let mut read = Operation::default();
    let cut = read.within(Some(bound(PACE)), || stream.read()).unwrap();
    assert!(read.resume(&cut));
    let (aside, error) = read
        .within(Some(bound(PACE)), || {
            let aside = apart(|| {
                // It does not go on with what a call of this transport has left either.
                let late = Deadline::At(start + PACE * 9);
                let until = stream
                    .waits
                    .until(Way::Read, &Cutoff::from_engine(clock.clone(), late));
                assert!(until.end() == late && !until.bounded());
                let panicked = panic::catch_unwind(AssertUnwindSafe(|| {
                    apart(|| panic::resume_unwind(Box::new(())))
                }));
                assert!(panicked.is_err());
                logger.read()
            });
            (aside, stream.read())
        })
        .unwrap();
    assert_eq!(logger.now.get(), start + logger.own);
    assert!(read.cut(&aside).is_none());
    assert!(read.resume(&error));
    let error = read.within(None, || stream.read()).unwrap();
    assert!(!read.resume(&error));
    assert_eq!(stream.now.get(), start + stream.own);
}

/// Whoever waits is the innermost one on its own side of `apart`. The one around it neither forbids
/// that nor takes its silence, also if they end together.
#[test]
fn an_exchange_apart_from_another_waits_for_itself() {
    let (waits, start) = (TransportWaits::default(), start_time());
    let error = waits.no_room();
    let inner = |own: Option<&mut Operation>| {
        let fake = Fake::default();
        let clock = asked(start, move || start);
        // Of its own, or of the bound.
        let end = match &own {
            None => at(start, 2),
            Some(_) => Deadline::Never,
        };
        let silent = || {
            let until = waits.until(Way::Read, &Cutoff::from_engine(clock.clone(), end));
            waits.no_input(&until, || {
                Box::new(FakeWatch(start, Rc::clone(&fake.seconds), None))
            });
        };
        let ended = apart(|| {
            assert!(!waits.suspended());
            let all = || {
                exchange(&error, |_| {
                    silent();
                    Step::<()>::Blocked
                })
            };
            match own {
                Some(operation) => operation
                    .within(Some(bound(Duration::from_secs(2))), all)
                    .unwrap(),
                None => all(),
            }
        });
        assert_eq!(fake.seconds.get(), 2);
        let Exchanged::NotNow(error) = ended else {
            panic!("{ended:?}")
        };
        error
    };
    without_waiting(&error, || {
        inner(None);
        assert!(waits.suspended());
    })
    .unwrap();

    // That it has is no mark of the one around it.
    let (mut around, mut within) = (Operation::default(), Operation::default());
    let (own, no_room) = around
        .within(Some(bound(Duration::ZERO)), || {
            let clock = asked(start, move || start);
            let until = waits.until(Way::Write, &Cutoff::after(clock.clone(), Timeout::Off));
            let no_room = waits.no_room_by(&until);
            let own = without_waiting(&no_room, || inner(Some(&mut within))).unwrap();
            (own, no_room)
        })
        .unwrap();
    assert!(around.cut(&own).is_none() && within.resume(&own));
    assert!(around.resume(&no_room));

    let mut steps = 0;
    let ended = around
        .within(Some(bound(Duration::from_secs(2))), || {
            exchange(&error, |_| {
                steps += 1;
                let error = inner(Some(&mut within));
                assert!(within.resume(&error));
                // A scope that suspends the transport there leaves nothing here either.
                apart(|| {
                    without_waiting(&waits.no_room(), || {
                        Fake::default().silent(&waits, start, 2);
                    })
                })
                .unwrap();
                Step::<()>::Blocked
            })
        })
        .unwrap();
    // No read of this one has found nothing, so it knows no wait.
    let Exchanged::NotNow(error) = ended else {
        panic!("{ended:?}")
    };
    assert!(steps == 1 && around.cut(&error).is_none());
}

/// Before its first silence an exchange asks the bounds around it, which are not those of whoever
/// it is apart from.
#[test]
fn a_bound_that_is_over_does_not_end_an_exchange_apart() {
    let waits = TransportWaits::default();
    let mut looks = 0;
    let ended = Operation::default()
        .within(Some(bound(Duration::ZERO)), || {
            apart(|| {
                exchange(&waits.no_room(), |look| {
                    let last = look == Look::ReadOnly;
                    assert!(!last);
                    looks += 1;
                    if looks == 3 {
                        Step::Done(())
                    } else {
                        Step::Again
                    }
                })
            })
        })
        .unwrap();
    assert!(matches!(ended, Exchanged::Done(())));
}

/// A watch is somebody else's. Its drop comes in the middle of an exchange, of which it sees
/// nothing and which it does not end.
#[test]
fn a_watch_that_goes_wrong_as_it_is_dropped_harms_no_exchange() {
    struct Bad(FakeWatch, Rc<TransportWaits>, Rc<Cell<u32>>);
    impl Watch for Bad {
        fn now(&self) -> Reading {
            self.0.now()
        }
        fn pause(&self, length: Duration) -> Result<(), WrongClock> {
            self.0.pause(length)
        }
        fn wait(&self, end: Deadline) -> io::Result<Woke> {
            self.0.wait(end)
        }
    }
    impl Drop for Bad {
        fn drop(&mut self) {
            let waits = &self.1;
            let apart = !waits.suspended() && exchange::expired_bound().is_none();
            let again = exchange(&waits.no_room(), |_| Step::Done(waits.suspended()));
            if apart && matches!(again, Exchanged::Done(true)) {
                self.2.set(self.2.get() + 1);
            }
            panic!("on purpose");
        }
    }
    let waits = Rc::new(TransportWaits::default());
    let (start, fake, good) = (start_time(), Fake::default(), Rc::new(Cell::new(0)));
    let mut made = 0;
    let ended = Operation::default()
        .within(Some(bound(Duration::ZERO)), || {
            exchange(&waits.no_room(), |_| {
                // Twice in a step: the second one takes the place of the first inside of it.
                for _ in 0..2 {
                    let end = at(start, 2);
                    let until = waits.until(
                        Way::Read,
                        &Cutoff::from_engine(asked(start, move || start), end),
                    );
                    waits.no_input(&until, || {
                        made += 1;
                        Box::new(Bad(
                            FakeWatch(start, Rc::clone(&fake.seconds), None),
                            Rc::clone(&waits),
                            Rc::clone(&good),
                        ))
                    });
                    assert!(waits.suspended());
                }
                Step::<()>::Blocked
            })
        })
        .unwrap();
    assert!(matches!(ended, Exchanged::NotNow(_)), "{ended:?}");
    assert!(made >= 2);
    assert_eq!(good.get(), made);
}
