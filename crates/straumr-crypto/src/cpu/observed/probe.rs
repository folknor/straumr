use super::{Features, Level, TOKENS, cap, cap::questions, with_only};
use crate::cpu::{detect, process};

/// What `level` leaves of this CPU within the caps of the process and the
/// thread. It does not ask `host`, whose answer is what is to be checked.
fn left(level: Level) -> Features {
    let found = process::limit(detect());
    level.limit(cap().map_or(found, |mask| found.intersection(mask)))
}

fn enter<R>(what: &str, level: Level, f: impl FnOnce() -> R) -> R {
    let left = left(level);
    with_only(level.features, || {
        for token in TOKENS {
            assert_eq!(
                (token.granted)(),
                left.contains(token.required),
                "{what}: {} at {}",
                token.name,
                level.name
            );
        }
        let before = questions();
        let result = f();
        assert!(
            questions() != before,
            "{what}: nothing was chosen by the CPU at {}, so the level shows nothing",
            level.name
        );
        result
    })
}

/// Runs `f` on this thread as if the CPU were the given level, as
/// far as the process has it. The level ends with `f`, also by a panic, and
/// does not reach the threads `f` starts. What was made before keeps the
/// kernels it was made for.
///
/// # Panics
/// If the detector answers for another one, or
/// if `f` never asked it at this level. Nested levels count separately.
pub fn at_level<R>(level: Level, f: impl FnOnce() -> R) -> R {
    enter("at_level", level, f)
}

/// Runs `suite` at every level, but once for those that leave the same of
/// this CPU. It has to make its keys and connections itself.
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
#[expect(
    clippy::print_stderr,
    reason = "record which CPU level the probe exercises"
)]
pub(crate) fn probe_every_level(what: &str, suite: impl Fn()) {
    assert!(cap().is_none(), "{what}: started under a level");
    let mut seen = std::vec::Vec::new();
    for level in crate::cpu::levels::LEVELS {
        let left = left(*level);
        if !seen.contains(&left) {
            std::eprintln!("{what}: level {} with {left:?}", level.name);
            seen.push(left);
            enter(what, *level, &suite);
        }
    }
}

#[cfg(test)]
mod tests;
