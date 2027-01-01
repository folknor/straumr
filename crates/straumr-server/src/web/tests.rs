use super::*;

/// Also without a server, on whose clock nobody waits otherwise.
#[test]
fn a_wait_for_the_stop_ends_by_the_clock_of_the_request() {
    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);
    straumr_test_wait::watched(straumr_test_wait::patience(), || {
        let clock = straumr_test_support::HandClock::new();
        let source = crate::StopSource::new();
        let mut info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        info.clocks.monotonic = Some(clock.handle());
        let _mover = clock.run_out(straumr_test_support::Wait::One(HOUR), || true);
        assert!(!info.wait_stop(HOUR));
        source.stop();
        assert!(info.wait_stop(HOUR));
    });
}
