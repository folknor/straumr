//! What the soak is made of: its workload for a moment, for the bounds alone, its verdict on
//! made-up heaps, and the settings of the tests of this crate. The soak itself is in
//! `soak.rs`, whose allocator allows no other test beside it.

#[path = "support/model_settings.rs"]
mod model_settings;
#[path = "support/soak_settings.rs"]
mod soak_settings;
#[path = "support/soak.rs"]
mod support;
#[path = "support/test_env.rs"]
#[expect(
    dead_code,
    reason = "the settings test passes its own values to parse and never reads the environment"
)]
mod test_env;

use std::env::VarError;

use model_settings::MODEL_SEEDS;
use soak_settings::{SOAK_PAIRS, SOAK_ROUNDS};
use support::{Progress, Seen, Soak, Trend};

/// Too short to say anything about growth.
#[test]
fn soak_workload_stays_within_bounds() {
    let mut soak = Soak::new(100);
    let mut seen = Seen::default();
    for _ in 0..5 {
        for _ in 0..100 {
            soak.round();
        }
        let part = soak.take_seen();
        part.assert_ordinary_traffic();
        seen.add(part);
    }
    println!("{seen:?}");
    seen.assert_timers();
}

/// The verdict on a heap given by the number of the round, from 1.
fn verdict(rounds: u64, heap: impl Fn(u64) -> usize) -> Result<(u128, u128), (u128, u128)> {
    let mut trend = Trend::over(rounds);
    for round in 1..=rounds {
        let _progress = trend.add(heap(round));
    }
    trend.verdict()
}

#[test]
fn soak_trend_allows_a_tenth_and_the_noise() {
    let early = 100 << 20;
    let most = early + early / 10 + usize::try_from(Trend::NOISE).unwrap();
    let grown = |late| verdict(1000, move |round| if round <= 910 { early } else { late });
    assert_eq!(verdict(1000, |_| early), Ok((early as u128, early as u128)));
    assert_eq!(grown(most), Ok((early as u128, most as u128)));
    assert_eq!(grown(most + 1), Err((early as u128, most as u128 + 1)));
    assert_eq!(grown(0), Ok((early as u128, 0)));
    // One byte in one round is a fraction of the mean, and too much all the same.
    let one_more = |round| match round {
        ..=910 => early,
        911 => most + 1,
        _ => most,
    };
    assert_eq!(verdict(1000, one_more), Err((early as u128, most as u128)));
}

#[test]
fn soak_trend_compares_the_outer_tenths_after_the_warm_up() {
    // The last round of the warm-up, those of the first tenth, and the first of the last.
    for (rounds, warm, first, last) in [
        (500, 100, 140, 461),
        (501, 101, 141, 462),
        (509, 109, 149, 470),
        (1000, 100, 190, 911),
    ] {
        let heap = |round| {
            if round <= warm || (first < round && round < last) {
                usize::MAX
            } else if round <= first {
                7
            } else {
                5
            }
        };
        assert_eq!(verdict(rounds, heap), Ok((7, 5)), "{rounds}");

        let mut trend = Trend::over(rounds);
        let progress: Vec<_> = (0..rounds).map(|_| trend.add(0)).collect();
        let count = |what| progress.iter().filter(|p| **p == what).count() as u64;
        assert_eq!(count(Progress::WarmUp), warm);
        assert_eq!(count(Progress::Tenth), 10);
        assert_eq!(progress.last(), Some(&Progress::Tenth));
    }
    // The totals are larger than an address.
    let most = usize::MAX as u128;
    assert_eq!(verdict(500, |_| usize::MAX), Ok((most, most)));
}

#[test]
#[should_panic(expected = "499 rounds are too few for a trend")]
fn soak_trend_refuses_too_few_rounds() {
    let _trend = Trend::over(499);
}

#[test]
#[should_panic(expected = "the run ended early")]
fn soak_trend_refuses_a_run_that_ended_early() {
    let mut trend = Trend::over(500);
    for _ in 0..499 {
        let _progress = trend.add(1);
    }
    let _verdict = trend.verdict();
}

#[test]
fn test_settings_refuse_what_would_show_nothing() {
    for (setting, name, least, default) in [
        (MODEL_SEEDS, "MODEL_SEEDS", 6, 3000),
        (SOAK_PAIRS, "SOAK_PAIRS", 1000, 1000),
        (SOAK_ROUNDS, "SOAK_ROUNDS", 500, 1000),
    ] {
        // Whole names are for their owner alone to spell.
        assert_eq!(setting.name, format!("STRAUMR_WS_{name}"));
        let given = |value: &str| setting.parse(Ok(value.into()));
        assert_eq!(setting.parse(Err(VarError::NotPresent)), Ok(default));
        assert_eq!(given(&least.to_string()), Ok(least));
        assert_eq!(given(&u64::MAX.to_string()), Ok(u64::MAX));
        for few in 0..least {
            let error = given(&few.to_string()).unwrap_err();
            assert!(error.contains(&format!("at least {least}")), "{error}");
        }
        for bad in ["", " ", " 5000", "-5000", "5000.0", "18446744073709551616"] {
            let error = given(bad).unwrap_err();
            assert!(error.contains("must be a whole number"), "{error}");
        }
        let foreign = setting.parse(Err(VarError::NotUnicode("?".into())));
        assert!(foreign.unwrap_err().starts_with(setting.name));
    }
    assert_eq!(SOAK_ROUNDS.least, Trend::LEAST_ROUNDS);
}
