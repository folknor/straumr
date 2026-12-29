//! The soak: many in-memory connection pairs exchanging messages under simulated clocks for a
//! long time, with the heap sampled by a counting allocator.
//!
//! It passes when every connection is within its bounds after each call that is made on it, the
//! heap does not grow from the first to the last tenth of the rounds after the warm-up by more
//! than a tenth and 1 MiB, the traffic goes on in each tenth, and all memory is back once the
//! pairs are dropped. A slower growth that is freed with the connections passes. The more
//! rounds, the slower it has to be.
//!
//! Ignored by default. `brokkr test -p straumr-ws test_soak_memory_bounded_no_growth` runs it
//! with the default settings within the usual time limit. For longer, under the same lock:
//!
//! ```sh
//! STRAUMR_WS_SOAK_PAIRS=10000 STRAUMR_WS_SOAK_ROUNDS=5000 brokkr test -p straumr-ws \
//!     --sweep all --release --timeout 280 test_soak_memory_bounded_no_growth
//! ```
//!
//! `docs/test-environment.md` has the settings. The bounds alone are checked in every run of
//! the gate, by `soak_parts.rs`. Keep this the only test in here: the allocator counts for the
//! whole process.

#[path = "support/soak_settings.rs"]
mod soak_settings;
#[path = "support/soak.rs"]
mod support;
#[path = "support/test_env.rs"]
mod test_env;

use straumr_test_support::Heap;
use support::{Progress, Seen, Soak, Trend};

#[global_allocator]
static GLOBAL: Heap = Heap::new();

#[test]
#[ignore = "long-running: a soak, see STRAUMR_WS_SOAK_PAIRS and STRAUMR_WS_SOAK_ROUNDS"]
fn test_soak_memory_bounded_no_growth() {
    let pairs = usize::try_from(soak_settings::SOAK_PAIRS.read()).unwrap();
    let rounds = soak_settings::SOAK_ROUNDS.read();
    let mut trend = Trend::over(rounds);
    let mut seen = Seen::default();

    // Nothing is printed until the pairs are gone: a captured line is on the heap too.
    let base = GLOBAL.current();
    let mut soak = Soak::new(pairs);
    for _ in 0..rounds {
        soak.round();
        match trend.add(GLOBAL.current() - base) {
            Progress::WarmUp => {
                let _not_compared = soak.take_seen();
            }
            Progress::Measuring => {}
            Progress::Tenth => {
                let tenth = soak.take_seen();
                tenth.assert_ordinary_traffic();
                seen.add(tenth);
            }
        }
    }
    drop(soak);
    let after = GLOBAL.current();

    println!("{pairs} pairs, {rounds} rounds: {seen:?}");
    assert_eq!(after, base, "memory is left when the pairs are gone");
    seen.assert_timers();
    match trend.verdict() {
        Ok((early, late)) => println!("mean heap {early} -> {late}"),
        Err((early, late)) => panic!("memory grew: {early} -> {late}"),
    }
}
