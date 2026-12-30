//! Scripted observations and elapsed-time traces, independent of socket pairs.
use super::*;
use crate::Budget;
use ErrorKind::{Interrupted, TimedOut, WouldBlock};
use std::{cell::Cell, collections::VecDeque};
const MS: Duration = Duration::from_millis(1);
/// What a step comes to, and how long it takes.
#[derive(Clone, Copy, Debug)]
enum Does {
    Attempt(u32, Result<u8, ErrorKind>),
    Wait(u32, Result<bool, ErrorKind>),
    /// How much was asked for, and how much came of it.
    Pause(u32, u32),
    PauseFailed(ErrorKind),
    /// The process does not run for a while.
    Gap(u32),
}
use Does::{Attempt, Gap, Pause, Wait};

struct Script<'a> {
    now: &'a Cell<crate::Reading>,
    steps: &'a mut VecDeque<Does>,
    limits: &'a mut Vec<Duration>,
}
impl Script<'_> {
    fn next(&mut self) -> Does {
        loop {
            match self.steps.pop_front().expect("one step too many") {
                Gap(length) => self.pass(length),
                step => return step,
            }
        }
    }
    fn pass(&self, length: u32) {
        self.now.set(self.now.get() + MS * length);
    }
}
impl Steps<u8> for Script<'_> {
    fn now(&self) -> crate::Reading {
        self.now.get()
    }
    fn attempt(&mut self) -> io::Result<u8> {
        let step = self.next();
        let Attempt(length, result) = step else {
            panic!("an attempt in place of {step:?}")
        };
        self.pass(length);
        result.map_err(io::Error::from)
    }
    fn wait(&mut self, limit: Duration) -> io::Result<bool> {
        let step = self.next();
        let Wait(length, result) = step else {
            panic!("a wait in place of {step:?}")
        };
        self.limits.push(limit);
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
}

const NOT_NOW: Does = Attempt(0, Err(WouldBlock));

/// The result and the limits of the waits, in milliseconds. Every step is used.
fn run(timeout: u32, look_again: bool, steps: &[Does]) -> (Result<u8, ErrorKind>, Vec<u128>) {
    run_as(timeout, look_again, true, steps)
}
fn run_as(
    timeout: u32,
    look_again: bool,
    may_wait: bool,
    steps: &[Does],
) -> (Result<u8, ErrorKind>, Vec<u128>) {
    let start = crate::Reading::system();
    let now = Cell::new(start);
    let mut steps = steps.iter().copied().collect();
    let mut limits = Vec::new();
    let script = Script {
        now: &now,
        steps: &mut steps,
        limits: &mut limits,
    };
    let end = Deadline::after(start, MS * timeout);
    let bar = if look_again { Deadline::Never } else { end };
    let result = complete(script, end, bar, may_wait).map_err(|error| error.kind());
    assert!(steps.is_empty(), "left over: {steps:?}");
    (result, limits.iter().map(Duration::as_millis).collect())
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
    let cut = Attempt(1, Err(Interrupted));
    assert_eq!(run(0, true, &[cut, cut, NOT_NOW]).0, Err(WouldBlock));
    assert_eq!(run(0, true, &[cut, cut, Attempt(0, Ok(1))]).0, Ok(1));
    let mut endless = [cut; Budget::LIMIT];
    assert_eq!(run(0, true, &endless).0, Err(ErrorKind::Other));
    endless[Budget::LIMIT - 1] = Attempt(0, Ok(1));
    assert_eq!(run(0, true, &endless).0, Ok(1));
}

/// The process can be stopped before, in and after every step. What came by the
/// time it goes on is found, and if nothing did there is no new wait.
#[test]
fn input_that_came_while_the_process_was_stopped_is_not_silence() {
    let found = Attempt(0, Ok(7));
    for last in [found, NOT_NOW] {
        let expected = match last {
            Attempt(_, result) => result,
            step => panic!("{step:?}"),
        };
        for steps in [
            vec![Attempt(5000, Err(WouldBlock)), last],
            vec![NOT_NOW, Wait(5000, Err(Interrupted)), last],
            vec![NOT_NOW, Wait(5000, Ok(false)), last],
        ] {
            assert_eq!(run(100, true, &steps).0, expected, "{steps:?}");
        }
    }
    // It was stopped behind the last look but one.
    let steps = [NOT_NOW, Wait(99, Ok(false)), Gap(1), NOT_NOW, found];
    assert_eq!(run(100, true, &steps).0, Ok(7));
}

#[test]
fn a_write_by_a_deadline_is_not_begun_after_it() {
    let steps = [NOT_NOW, Wait(5000, Ok(true))];
    assert_eq!(run(100, false, &steps).0, Err(WouldBlock));
    assert_eq!(run(0, false, &[]).0, Err(WouldBlock));
    // Not even if the first attempt came to nothing.
    let steps = [Attempt(101, Err(Interrupted))];
    assert_eq!(run(100, false, &steps).0, Err(WouldBlock));
    // What was begun in time counts, however late it ends.
    assert_eq!(run(100, false, &[Attempt(5000, Ok(3))]).0, Ok(3));
}

#[test]
fn without_waits_there_is_one_attempt() {
    let cut = Attempt(1, Err(Interrupted));
    for look_again in [false, true] {
        let once = |steps: &[Does]| run_as(100, look_again, false, steps).0;
        assert_eq!(once(&[cut, NOT_NOW]), Err(WouldBlock));
        assert_eq!(once(&[cut, Attempt(0, Ok(1))]), Ok(1));
    }
    assert_eq!(run_as(0, false, false, &[]).0, Err(WouldBlock));
}

#[test]
fn attempts_end_even_if_every_one_is_interrupted() {
    let cuts = [Attempt(1, Err(Interrupted)); Budget::LIMIT];
    for (look_again, wait) in [(false, false), (true, false), (false, true), (true, true)] {
        assert_eq!(
            run_as(1000, look_again, wait, &cuts),
            (Err(ErrorKind::Other), vec![])
        );
    }
}

#[test]
fn interrupted_waits_end_no_call_that_has_time_left() {
    // As under a profiler, and with an attempt that is cut short now and then.
    let turns = Budget::LIMIT * 3;
    let cut = Attempt(0, Err(Interrupted));
    let mut steps = [cut, NOT_NOW, Wait(10, Err(Interrupted))].repeat(turns);
    steps.push(Attempt(0, Ok(7)));
    let (result, waits) = run(1_000_000, true, &steps);
    assert_eq!(result, Ok(7));
    assert_eq!(waits.len(), turns);
}

#[test]
fn readiness_errors_are_not_backpressure() {
    let lie = Wait(0, Ok(true));
    assert_eq!(
        run(100, true, &[NOT_NOW, Wait(0, Err(WouldBlock))]).0,
        Err(ErrorKind::Other)
    );
    let error = crate::sockets::poll_failure(WouldBlock.into());
    assert_eq!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        WouldBlock
    );
    for (error, expected) in [
        (WouldBlock, ErrorKind::Other),
        (ErrorKind::InvalidInput, ErrorKind::InvalidInput),
    ] {
        let steps = [
            NOT_NOW,
            lie,
            NOT_NOW,
            lie,
            NOT_NOW,
            Does::PauseFailed(error),
        ];
        assert_eq!(run(100, true, &steps).0, Err(expected));
    }
}

#[test]
fn readiness_that_leads_nowhere_does_not_spin() {
    let p = u32::try_from(PACE.as_millis()).unwrap();
    let full = 10 * p;
    let last = 6 * p - 1;
    let lie = Wait(0, Ok(true));
    let steps = [
        NOT_NOW,
        lie,
        NOT_NOW,
        lie,
        NOT_NOW,
        Pause(p, p),
        lie,
        NOT_NOW,
        // A signal ends a pause too.
        Pause(p, 1),
        lie,
        NOT_NOW,
        Pause(p, p),
        // Now it did wait.
        Wait(2 * p, Ok(true)),
        NOT_NOW,
        lie,
        NOT_NOW,
        Wait(last, Ok(false)),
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
    let lie = Wait(0, Ok(true));
    let steps = [NOT_NOW, lie, NOT_NOW, lie, NOT_NOW, Pause(4, 4), NOT_NOW];
    assert_eq!(run(4, true, &steps), (Err(WouldBlock), vec![4, 4]));
}

#[test]
fn only_the_system_can_say_that_the_connection_is_lost() {
    let lost = Attempt(0, Err(TimedOut));
    assert_eq!(run(100, true, &[lost]).0, Err(ErrorKind::ConnectionAborted));
}
