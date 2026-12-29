use super::{Features, Level, cap, cap::questions, named, with_only};

/// What `level` leaves of this CPU within the caps of the process and the
/// thread. It does not ask `host`, whose answer is what is to be checked.
fn left(level: Level) -> Features {
    super::super::detect()
        .intersection(super::super::process::settings().cap().features)
        .intersection(cap())
        .intersection(level.features)
}

fn enter<R>(what: &str, level: Level, f: impl FnOnce() -> R) -> R {
    let left = left(level);
    with_only(level.features, || {
        for token in super::super::TOKENS {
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

/// Runs `f` on this thread as if the CPU were the level called `name`, as
/// far as the process has it. The level ends with `f`, also by a panic, and
/// does not reach the threads `f` starts. What was made before keeps the
/// kernels it was made for.
///
/// # Panics
/// If there is no such level, if the detector answers for another one, or
/// if `f` never asked it at this level. Nested levels count separately.
pub fn at_level<R>(name: &str, f: impl FnOnce() -> R) -> R {
    enter("at_level", named(name), f)
}

#[test]
#[should_panic(expected = "nothing was chosen by the CPU at host")]
fn nested_queries_do_not_count_for_the_outer_level() {
    at_level("host", || {
        at_level("portable", || super::super::available(Features(0)));
    });
}

#[test]
#[should_panic(expected = "nothing was chosen by the CPU at host")]
fn unwinding_a_nested_level_restores_the_query_count() {
    at_level("host", || {
        let result = std::panic::catch_unwind(|| {
            at_level("portable", || {
                super::super::available(Features(0));
                panic!("inner panic");
            });
        });
        assert!(result.is_err());
    });
}

/// Runs `suite` at every level, but once for those that leave the same of
/// this CPU. It has to make its keys and connections itself.
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub(crate) fn probe_every_level(what: &str, suite: impl Fn()) {
    assert!(cap() == Features(u32::MAX), "{what}: started under a level");
    let mut seen = std::vec::Vec::new();
    for level in super::LEVELS {
        let left = left(*level);
        if !seen.contains(&left) {
            super::report_level(what, *level, left);
            seen.push(left);
            enter(what, *level, &suite);
        }
    }
}
