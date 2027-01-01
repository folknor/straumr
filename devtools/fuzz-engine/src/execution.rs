//! One input through one target: how long it took, and what became of it. Whatever runs an input
//! does it here, so that all of them mean the same by a failure.
//!
//! A failure ends whatever the input was run for. The target may have left anything behind.

use std::{
    cell::Cell,
    collections::BTreeSet,
    fmt, io,
    panic::{AssertUnwindSafe, catch_unwind},
    time::{Duration, Instant},
};

use straumr_base::panics::discard;

use crate::coverage::Counters;
use crate::target::{Marks, Seed, Target};
use crate::watchdog::Watch;

/// A target taking longer than this fails the run when it returns. This
/// measures the call itself. The supervisor also stops a stalled worker.
pub const INPUT_LIMIT: Duration = Duration::from_secs(5);

/// More turns than all loops of a target take together for any input. Fewer of the slowest kind
/// take longer than [`INPUT_LIMIT`].
pub const TURN_LIMIT: u64 = 2_000_000;

thread_local! {
    static TURNS: Cell<u64> = const { Cell::new(0) };
}

/// Count a turn of a loop in a target. Every `loop` and `while` begins with this, and so does
/// what the code under test calls as often as it likes, such as a clock.
///
/// That is the one way in which work without an end is found, whether it is a call that never
/// has a result, a wake that comes again and again, or input that is not consumed. It
/// panics once an input had [`TURN_LIMIT`] of them. If the code under test catches that, the
/// input fails when the target returns. The supervisor is for a single call that never
/// returns. Each thread counts for itself.
pub fn turn() {
    let turns = TURNS.get() + 1;
    TURNS.set(turns);
    assert!(turns <= TURN_LIMIT, "this input has no end");
}

#[derive(Debug, PartialEq)]
pub(crate) enum Failure {
    /// The hook has said how by then.
    Panicked,
    /// The target took all of its turns, and did not hear of it.
    Endless,
    TooSlow,
    /// The target reports something that nobody has seen it do.
    Unstated(&'static str),
}

#[derive(Debug)]
pub(crate) struct Failed {
    pub(crate) why: Failure,
    pub(crate) took: Duration,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.why {
            Failure::Panicked => f.write_str("panicked")?,
            Failure::Endless => f.write_str("had no end")?,
            Failure::TooSlow => f.write_str("was too slow")?,
            Failure::Unstated(mark) => write!(f, "reached {mark:?}, which no seed states")?,
        }
        write!(f, " ({:?})", self.took)
    }
}

#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) marks: BTreeSet<&'static str>,
    pub(crate) took: Duration,
}

/// The time is that of the target alone.
fn execute(target: &Target, input: &[u8], now: fn() -> Instant) -> Result<Ran, Failed> {
    let mut marks = Marks::default();
    TURNS.set(0);
    let start = now();
    let result = catch_unwind(AssertUnwindSafe(|| (target.run)(input, &mut marks)));
    let took = now().duration_since(start);
    let why = match result {
        Err(panic) => {
            discard(panic);
            Failure::Panicked
        }
        Ok(()) if TURNS.get() > TURN_LIMIT => Failure::Endless,
        Ok(()) if took > INPUT_LIMIT => Failure::TooSlow,
        Ok(()) => {
            return Ok(Ran {
                marks: marks.0,
                took,
            });
        }
    };
    Err(Failed { why, took })
}

/// Runs an input that is not a seed. Every mark of the target is one that a seed states.
fn run_other(
    now: fn() -> Instant,
    target: &Target,
    stated: &BTreeSet<&'static str>,
    input: &[u8],
) -> Result<Ran, Failed> {
    let ran = execute(target, input, now)?;
    match ran.marks.difference(stated).next() {
        Some(mark) => Err(Failed {
            why: Failure::Unstated(mark),
            took: ran.took,
        }),
        None => Ok(ran),
    }
}

/// Keep the checkpoint outside the coverage window in both the timed run
/// and minimisation. A checkpoint I/O error is distinct from a target failure.
pub(crate) fn measured<'a>(
    watch: &mut Watch,
    counters: &'a mut Counters,
    target: &Target,
    stated: &BTreeSet<&'static str>,
    input: &[u8],
) -> io::Result<Result<(Ran, &'a [u8]), Failed>> {
    let now = watch.now;
    watch.input(target, false, input, || {
        counters.around(|| run_other(now, target, stated, input))
    })
}

pub(crate) fn replay_input(
    watch: &mut Watch,
    target: &Target,
    stated: &BTreeSet<&'static str>,
    input: &[u8],
) -> io::Result<Result<Ran, Failed>> {
    let now = watch.now;
    watch.input(target, false, input, || {
        run_other(now, target, stated, input)
    })
}

/// Keep failed expectations distinct from failures of the harness, even
/// when the operating system reports invalid data.
#[derive(Debug)]
pub(crate) enum RunError {
    Seeds(String),
    Finding(String),
    Harness(io::Error),
}

impl From<io::Error> for RunError {
    fn from(error: io::Error) -> Self {
        Self::Harness(error)
    }
}

impl From<RunError> for io::Error {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Seeds(message) | RunError::Finding(message) => Self::other(message),
            RunError::Harness(error) => error,
        }
    }
}

/// Runs every seed of `target`, which has to reach what it states, and returns all the marks
/// that they state together. Each is named before it runs, for one that ends the process.
#[expect(clippy::print_stderr, reason = "identify the seed under test")]
pub(crate) fn check_seeds(
    watch: &mut Watch,
    target: &Target,
    seeds: &[Seed],
) -> Result<BTreeSet<&'static str>, RunError> {
    let now = watch.now;
    let mut stated = BTreeSet::new();
    for seed in seeds {
        eprintln!("{}: seed {}", target.name, seed.name);
        let expected: BTreeSet<_> = seed.reaches.iter().copied().collect();
        let reached = watch
            .input(target, true, &seed.input, || {
                execute(target, &seed.input, now)
            })?
            .map_err(|failed| {
                RunError::Seeds(format!("{}: seed {} {failed}", target.name, seed.name))
            })?
            .marks;
        if reached != expected {
            return Err(RunError::Seeds(format!(
                "{}: seed {} misses {:?} and reaches {:?} unexpectedly",
                target.name,
                seed.name,
                expected.difference(&reached).collect::<Vec<_>>(),
                reached.difference(&expected).collect::<Vec<_>>(),
            )));
        }
        stated.extend(expected);
    }
    if stated.is_empty() {
        return Err(RunError::Seeds(format!(
            "{}: no seed reaches anything",
            target.name
        )));
    }
    Ok(stated)
}

#[cfg(test)]
mod tests {
    use std::panic::panic_any;

    use super::*;

    const TARGET: Target = Target {
        name: "t",
        run: |input, marks| {
            struct Bomb;
            impl Drop for Bomb {
                fn drop(&mut self) {
                    panic!("again");
                }
            }
            marks.reached("read");
            match input {
                [0] => panic!("a panic"),
                [1] => panic_any(Bomb),
                [2] => marks.reached("other"),
                [4] => loop {
                    turn();
                },
                [5] => {
                    let endless = || loop {
                        turn();
                    };
                    discard(catch_unwind(endless).unwrap_err());
                }
                _ => {}
            }
        },
        words: &[],
        seeds: Vec::new,
        mutate: None,
    };

    #[test]
    fn whatever_becomes_of_an_input_is_a_failure_with_a_name() {
        let stated = BTreeSet::from(["read"]);
        let why = |input| {
            run_other(Instant::now, &TARGET, &stated, &[input]).map_err(|failed| failed.why)
        };
        assert_eq!(why(0).unwrap_err(), Failure::Panicked);
        assert_eq!(why(1).unwrap_err(), Failure::Panicked);
        assert_eq!(why(2).unwrap_err(), Failure::Unstated("other"));
        assert_eq!(why(4).unwrap_err(), Failure::Panicked);
        assert_eq!(why(5).unwrap_err(), Failure::Endless);
        assert_eq!(why(3).unwrap().marks, stated);
        let seeds = [Seed::new("bad", [0], &["read"])];
        let error = check_seeds(&mut Watch::default(), &TARGET, &seeds).unwrap_err();
        let error = io::Error::from(error).to_string();
        assert!(error.starts_with("t: seed bad panicked ("), "{error}");
    }

    /// A target that turns its input away does not pass for one that reads it, and
    /// neither does a mark that no seed stands for.
    #[test]
    fn a_seed_reaches_what_it_states_and_nothing_else() {
        const fn target(seeds: fn() -> Vec<Seed>) -> Target {
            Target {
                name: "t",
                run: |input, marks| {
                    if let [first, rest @ ..] = input {
                        marks.reached("read");
                        if *first == 1 && rest.is_empty() {
                            marks.reached("one");
                        }
                    }
                },
                words: &[],
                seeds,
                mutate: None,
            }
        }
        let check = |seeds| {
            let target = target(seeds);
            check_seeds(&mut Watch::default(), &target, &seeds())
                .map_err(|error| io::Error::from(error).to_string())
        };
        let good = check(|| {
            vec![
                Seed::new("a", [1], &["one", "read"]),
                Seed::new("b", [], &[]),
            ]
        });
        assert_eq!(good.unwrap(), BTreeSet::from(["one", "read"]));
        for (seeds, said) in [
            (
                (|| vec![Seed::new("a", [], &["read"])]) as fn() -> Vec<Seed>,
                "t: seed a misses [\"read\"] and reaches [] unexpectedly",
            ),
            (
                || vec![Seed::new("a", [1], &["read"])],
                "t: seed a misses [] and reaches [\"one\"] unexpectedly",
            ),
            (
                || {
                    vec![
                        Seed::new("a", [1], &["read", "one"]),
                        Seed::new("same bytes", [1], &["read"]),
                    ]
                },
                "t: seed same bytes misses [] and reaches [\"one\"] unexpectedly",
            ),
            (
                || vec![Seed::new("a", [], &[])],
                "t: no seed reaches anything",
            ),
            (Vec::new, "t: no seed reaches anything"),
        ] {
            assert_eq!(check(seeds).unwrap_err(), said);
        }
    }
}
