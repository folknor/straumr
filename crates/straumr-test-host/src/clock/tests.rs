use super::*;

#[test]
fn skew_must_fit_the_system_clock() {
    use std::panic::catch_unwind;
    assert!(catch_unwind(|| SkewedClock::new(|| Duration::MAX).now()).is_err());
}
