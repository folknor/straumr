//! Scripted observations and elapsed-time traces of the one loop, independent of any transport.
use super::*;
use crate::stream::tests::{asked, hand, start_time};
use ErrorKind::{Interrupted, WouldBlock};
use std::sync::Arc;
use std::{cell::RefCell, collections::VecDeque, rc::Rc, sync::Mutex};
const MS: Duration = Duration::from_millis(1);
/// What a step comes to, and how long it takes.
#[derive(Clone, Copy, Debug)]
enum Does {
    Attempt(u32, Result<u8, ErrorKind>),
    Wait(u32, Result<Woke, ErrorKind>),
    /// How much was asked for, and how much came of it.
    Pause(u32, u32),
    PauseFailed(ErrorKind),
    /// The process does not run for a while.
    Gap(u32),
}
use Does::{Attempt as Try, Gap, Pause, Wait};
use Woke::{MaybeReady, NothingSeen};

/// What the transport belongs to, and what becomes of each look at it.
type Around = Box<dyn FnMut(&Mutex<Reading>) -> io::Result<Deadline>>;

struct Script {
    now: Arc<Mutex<Reading>>,
    steps: Rc<RefCell<VecDeque<Does>>>,
    limits: Rc<RefCell<Vec<u128>>>,
    around: Around,
}
impl Script {
    fn next(&mut self) -> Does {
        loop {
            let step = self.steps.borrow_mut().pop_front();
            match step.expect("one step too many") {
                Gap(length) => self.pass(length),
                step => return step,
            }
        }
    }
    fn pass(&self, length: u32) {
        *self.now.lock().unwrap() += MS * length;
    }
}
impl Attempts for Script {
    type Done = u8;
    const PACING: Pacing = Pacing::SOCKET;

    fn look(&mut self) -> io::Result<Deadline> {
        (self.around)(&self.now)
    }
    fn attempt(&mut self) -> io::Result<Attempt<u8>> {
        let step = self.next();
        let Try(length, result) = step else {
            panic!("an attempt in place of {step:?}")
        };
        self.pass(length);
        match result {
            Ok(done) => Ok(Attempt::Done(done)),
            Err(Interrupted) => Ok(Attempt::Interrupted),
            Err(WouldBlock) => Ok(Attempt::NotNow),
            Err(kind) => Err(kind.into()),
        }
    }
    fn wait(&mut self, end: Deadline) -> io::Result<Woke> {
        let step = self.next();
        let Wait(length, result) = step else {
            panic!("a wait in place of {step:?}")
        };
        let left = end.left(self.measure()).expect("one clock");
        self.limits
            .borrow_mut()
            .push(left.capped(MS * 1_000_000).as_millis());
        self.pass(length);
        result.map_err(io::Error::from)
    }
    fn pause(&mut self, limit: Duration) -> io::Result<()> {
        let step = self.next();
        if let Does::PauseFailed(kind) = step {
            return Err(kind.into());
        }
        let Pause(asked, length) = step else {
            panic!("a pause in place of {step:?}")
        };
        assert_eq!(limit, MS * asked);
        self.pass(length);
        Ok(())
    }
    fn watch(&self, _: Deadline) -> Box<dyn Watch> {
        panic!("nobody exchanges anything")
    }
    fn measure(&self) -> Reading {
        *self.now.lock().unwrap()
    }
}

const NOT_NOW: Does = Try(0, Err(WouldBlock));
const CUT: Does = Try(1, Err(Interrupted));

/// The result and the limits of the waits, in milliseconds. Every step is used.
type Ran = (Result<u8, ErrorKind>, Vec<u128>);

fn play<T>(
    steps: &[Does],
    around: impl FnMut(&Mutex<Reading>) -> io::Result<Deadline> + 'static,
    call: impl FnOnce(Reading, &straumr_base::Shared<dyn Clock>, Script) -> T,
) -> (T, Vec<u128>) {
    let start = start_time();
    let (now, clock) = hand(start);
    let steps = Rc::new(RefCell::new(steps.iter().copied().collect::<VecDeque<_>>()));
    let limits = Rc::<RefCell<Vec<u128>>>::default();
    let script = Script {
        now,
        steps: Rc::clone(&steps),
        limits: Rc::clone(&limits),
        around: Box::new(around),
    };
    let result = call(start, &clock, script);
    let steps = steps.borrow();
    assert!(steps.is_empty(), "left over: {steps:?}");
    (result, limits.take())
}

#[test]
fn a_foreign_connection_deadline_stops_the_call_before_an_attempt() {
    for way in [Way::Read, Way::Write] {
        let (result, _) = play(
            &[],
            |_| Ok(Deadline::At(start_time())),
            |_, clock, script| {
                let waits = TransportWaits::default();
                match way {
                    Way::Read => waits.read(Timeout::Off, clock, script),
                    Way::Write => waits.write(Timeout::Off, clock, script),
                }
            },
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
}

fn run(timeout: u32, look_again: bool, steps: &[Does]) -> Ran {
    run_as(timeout, look_again, true, steps)
}
fn run_as(timeout: u32, look_again: bool, may_wait: bool, steps: &[Does]) -> Ran {
    play(
        steps,
        |_| Ok(Deadline::Never),
        |start, clock, mut script| {
            let end = Deadline::after(start, MS * timeout);
            let limits = Limits {
                end,
                bar: if look_again { Deadline::Never } else { end },
                may_wait,
            };
            match complete(&mut script, clock, &limits, || None) {
                Ok(Ended::Done(done)) => Ok(done),
                Ok(Ended::NotNow(_)) => Err(WouldBlock),
                Err(error) => {
                    assert_ne!(error.kind(), WouldBlock, "that would be silence");
                    Err(error.kind())
                }
            }
        },
    )
}

#[test]
fn a_reading_of_another_clock_allows_nothing() {
    let (now, other) = (Reading::system(), Deadline::At(start_time()));
    for (end, bar) in [(other, Deadline::Never), (Deadline::Never, other)] {
        let limits = Limits {
            end,
            bar,
            may_wait: false,
        };
        assert_eq!(limits.opportunity(now), None);
    }
}

/// Each wait gets what is left of the one timeout.
#[test]
fn interruptions_do_not_start_the_time_over() {
    let interrupted = Wait(30, Err(Interrupted));
    let steps = [
        NOT_NOW,
        interrupted,
        NOT_NOW,
        interrupted,
        NOT_NOW,
        interrupted,
        NOT_NOW,
        interrupted,
        NOT_NOW,
    ];
    assert_eq!(
        run(100, true, &steps),
        (Err(WouldBlock), vec![100, 70, 40, 10])
    );
    // An attempt that was cut short says nothing, also with no time at all.
    assert_eq!(run(0, true, &[CUT, CUT, NOT_NOW]).0, Err(WouldBlock));
    assert_eq!(run(0, true, &[CUT, CUT, Try(0, Ok(1))]).0, Ok(1));
    let mut endless = [CUT; Budget::LIMIT];
    assert_eq!(run(0, true, &endless).0, Err(ErrorKind::Other));
    endless[Budget::LIMIT - 1] = Try(0, Ok(1));
    assert_eq!(run(0, true, &endless).0, Ok(1));
}

/// The process can be stopped before, in and after every step. What came by the
/// time it goes on is found, and if nothing did there is no new wait.
#[test]
fn input_that_came_while_the_process_was_stopped_is_not_silence() {
    let found = Try(0, Ok(7));
    for (last, expected) in [(found, Ok(7)), (NOT_NOW, Err(WouldBlock))] {
        for steps in [
            vec![Try(5000, Err(WouldBlock)), last],
            vec![NOT_NOW, Wait(5000, Err(Interrupted)), last],
            vec![NOT_NOW, Wait(5000, Ok(NothingSeen)), last],
        ] {
            assert_eq!(run(100, true, &steps).0, expected, "{steps:?}");
        }
    }
    // It was stopped behind the last look but one.
    let steps = [NOT_NOW, Wait(99, Ok(NothingSeen)), Gap(1), NOT_NOW, found];
    assert_eq!(run(100, true, &steps).0, Ok(7));
}

#[test]
fn a_write_by_a_deadline_is_not_begun_after_it() {
    let steps = [NOT_NOW, Wait(5000, Ok(MaybeReady))];
    assert_eq!(run(100, false, &steps).0, Err(WouldBlock));
    assert_eq!(run(0, false, &[]).0, Err(WouldBlock));
    // Not even if the first attempt came to nothing.
    let steps = [Try(101, Err(Interrupted))];
    assert_eq!(run(100, false, &steps).0, Err(WouldBlock));
    // What was begun in time counts, however late it ends.
    assert_eq!(run(100, false, &[Try(5000, Ok(3))]).0, Ok(3));
}

#[test]
fn without_waits_there_is_one_attempt() {
    for look_again in [false, true] {
        let once = |steps: &[Does]| run_as(100, look_again, false, steps).0;
        assert_eq!(once(&[CUT, NOT_NOW]), Err(WouldBlock));
        assert_eq!(once(&[CUT, Try(0, Ok(1))]), Ok(1));
    }
    assert_eq!(run_as(0, false, false, &[]).0, Err(WouldBlock));
}

#[test]
fn attempts_end_even_if_every_one_is_interrupted() {
    let cuts = [CUT; Budget::LIMIT];
    for (look_again, wait) in [(false, false), (true, false), (false, true), (true, true)] {
        assert_eq!(
            run_as(1000, look_again, wait, &cuts),
            (Err(ErrorKind::Other), vec![])
        );
    }
}

/// The caller is told of the end that it set, and not of a turn.
#[test]
fn a_bar_that_passes_in_the_last_attempt_of_a_turn_ended_the_call() {
    let mut cuts = [Try(0, Err(Interrupted)); Budget::LIMIT];
    cuts[Budget::LIMIT - 1] = Try(100, Err(Interrupted));
    assert_eq!(run(100, false, &cuts).0, Err(WouldBlock));
    assert_eq!(run(100, true, &cuts).0, Err(ErrorKind::Other));
}

#[test]
fn interrupted_waits_end_no_call_that_has_time_left() {
    // As under a profiler, and with an attempt that is cut short now and then.
    let turns = Budget::LIMIT * 3;
    let cut = Try(0, Err(Interrupted));
    let mut steps = [cut, NOT_NOW, Wait(10, Err(Interrupted))].repeat(turns);
    steps.push(Try(0, Ok(7)));
    let (result, waits) = run(1_000_000, true, &steps);
    assert_eq!(result, Ok(7));
    assert_eq!(waits.len(), turns);
}

/// A wait that the system refuses may be refused for good.
#[test]
fn a_wait_that_fails_is_no_silence() {
    let lie = Wait(0, Ok(MaybeReady));
    for kind in [WouldBlock, ErrorKind::TimedOut] {
        let over = Err(ErrorKind::ConnectionAborted);
        assert_eq!(run(100, true, &[NOT_NOW, Wait(0, Err(kind))]).0, over);
    }
    let steps = [NOT_NOW, lie, NOT_NOW, lie, NOT_NOW];
    let steps = [&steps[..], &[Does::PauseFailed(ErrorKind::InvalidInput)]].concat();
    assert_eq!(run(100, true, &steps).0, Err(ErrorKind::InvalidInput));
}

#[test]
fn readiness_that_leads_nowhere_does_not_spin() {
    let p = u32::try_from(Pacing::SOCKET.length().as_millis()).unwrap();
    let full = 10 * p;
    let last = 6 * p - 1;
    let lie = Wait(0, Ok(MaybeReady));
    let steps = [
        NOT_NOW,
        lie,
        NOT_NOW,
        lie,
        NOT_NOW,
        // What is there by then is not waited for.
        Pause(p, p),
        NOT_NOW,
        lie,
        NOT_NOW,
        // A signal ends a pause too.
        Pause(p, 1),
        NOT_NOW,
        lie,
        NOT_NOW,
        Pause(p, p),
        NOT_NOW,
        // Now it did wait.
        Wait(2 * p, Ok(MaybeReady)),
        NOT_NOW,
        lie,
        NOT_NOW,
        Wait(last, Ok(NothingSeen)),
        NOT_NOW,
    ];
    assert_eq!(
        run(full, true, &steps),
        (
            Err(WouldBlock),
            [full, full, 9 * p, 9 * p - 1, 8 * p - 1, last, last]
                .map(u128::from)
                .to_vec()
        )
    );
}

#[test]
fn a_pause_ends_with_the_time() {
    let lie = Wait(0, Ok(MaybeReady));
    let steps = [NOT_NOW, lie, NOT_NOW, lie, NOT_NOW, Pause(4, 4), NOT_NOW];
    assert_eq!(run(4, true, &steps), (Err(WouldBlock), vec![4, 4]));
}

/// The server and the clock are looked at before each attempt, and one reading of the clock
/// has to do for the end of the connection and for that of the call.
#[test]
fn nothing_begins_after_the_end_around_the_transport() {
    let read = |steps: &[Does], looks: &[u32], stall: u32| {
        let mut looks = VecDeque::from(looks.to_vec());
        let mut begun = None;
        let around = move |now: &Mutex<Reading>| {
            let mut now = now.lock().unwrap();
            let begun = *begun.get_or_insert(*now);
            // Once it is over the next look says so.
            let end = looks.pop_front().ok_or(ErrorKind::ConnectionAborted)?;
            *now += MS * stall;
            Ok(Deadline::At(begun + MS * end))
        };
        let (read, waits) = play(steps, around, |_, clock, script| {
            TransportWaits::default().read(Timeout::After(MS * 1000), clock, script)
        });
        (read.map_err(|error| error.kind()), waits)
    };
    let over = Err(ErrorKind::ConnectionAborted);
    // It ends between the look and the attempt, which is not made then.
    assert_eq!(read(&[], &[5], 5), (over, vec![]));
    // It is waited for no longer than that.
    let steps = [NOT_NOW, Wait(40, Ok(NothingSeen))];
    assert_eq!(read(&steps, &[40, 40], 0), (over, vec![40]));
}

/// Each reading is later than the one before. None that was seen may be past the end when an
/// attempt begins.
#[test]
fn an_attempt_goes_by_the_last_reading() {
    struct Connection(Arc<Mutex<Reading>>, Reading);
    impl Connection {
        fn over(&self) -> bool {
            *self.0.lock().unwrap() >= self.1
        }
    }
    impl Attempts for Connection {
        type Done = ();
        const PACING: Pacing = Pacing::LAYERED;
        fn look(&mut self) -> io::Result<Deadline> {
            if self.over() {
                return Err(ErrorKind::ConnectionAborted.into());
            }
            Ok(Deadline::At(self.1))
        }
        fn attempt(&mut self) -> io::Result<Attempt<()>> {
            assert!(!self.over(), "begun after the end");
            Ok(Attempt::NotNow)
        }
        fn wait(&mut self, _: Deadline) -> io::Result<Woke> {
            Ok(NothingSeen)
        }
        fn pause(&mut self, _: Duration) -> io::Result<()> {
            panic!("it never claimed to be ready")
        }
        fn watch(&self, _: Deadline) -> Box<dyn Watch> {
            panic!("it has ended")
        }
    }
    for length in 1..8 {
        let start = start_time();
        let time = Arc::new(Mutex::new(start));
        let hand = Arc::clone(&time);
        let clock = asked(start, move || {
            let mut time = hand.lock().unwrap();
            *time += MS;
            *time
        });
        let connection = Connection(time, start + MS * length);
        let timeout = Timeout::After(MS * 100);
        let read = TransportWaits::default().read(timeout, &clock, connection);
        assert_eq!(read.unwrap_err().kind(), ErrorKind::ConnectionAborted);
    }
}

/// Also behind an attempt that was put off, and never in place of input.
#[test]
fn a_loss_is_told_before_any_wait() {
    let read = |waits: &TransportWaits, steps: &[Does]| {
        play(
            steps,
            |_| {
                crate::stream::say_loss(|| ErrorKind::BrokenPipe.into());
                Ok(Deadline::Never)
            },
            |_, clock, script| waits.read(Timeout::After(MS * 50), clock, script),
        )
        .0
    };
    let waits = TransportWaits::default();
    for first in [NOT_NOW, CUT] {
        let mut call = crate::stream::Operation::default();
        let (told, lost) = call
            .within(None, || {
                crate::stream::read_until_loss(|| read(&waits, &[first]))
            })
            .unwrap();
        let told = told.unwrap_err();
        assert!(matches!(
            crate::stream::after_read(&told),
            crate::stream::AfterRead::NewsOfLoss
        ));
        assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
        assert_eq!(call.cut(&told), Some(crate::stream::Cut::OutputLost));
    }
    let (read, _) = crate::stream::read_until_loss(|| read(&waits, &[Try(0, Ok(7))]));
    assert_eq!(read.unwrap(), 7);
}

/// Nothing of it may come out as silence, and it gets no second turn.
#[test]
fn a_deferral_ends_the_call_as_it_is() {
    struct Defers;
    impl Attempts for Defers {
        type Done = ();
        const PACING: Pacing = Pacing::LAYERED;
        fn attempt(&mut self) -> io::Result<Attempt<()>> {
            Err(crate::stream::deferred())
        }
        fn wait(&mut self, _: Deadline) -> io::Result<Woke> {
            panic!("it waits")
        }
        fn pause(&mut self, _: Duration) -> io::Result<()> {
            panic!("it pauses")
        }
        fn watch(&self, _: Deadline) -> Box<dyn Watch> {
            panic!("it was silent")
        }
    }
    let (waits, (_, clock)) = (TransportWaits::default(), hand(start_time()));
    let ended = crate::stream::exchange(&waits.no_room(), |_| {
        crate::stream::Step::Done(waits.read(Timeout::Off, &clock, Defers))
    });
    let crate::stream::Exchanged::Done(Err(error)) = ended else {
        panic!("{ended:?}")
    };
    assert!(matches!(
        crate::stream::after_read(&error),
        crate::stream::AfterRead::Deferred
    ));
}
