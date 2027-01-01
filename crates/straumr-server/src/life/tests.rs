use super::*;

#[test]
fn a_later_abort_cannot_change_what_ended_the_connection() {
    let hall = Hall::detached();
    let clock = crate::clock::system();
    let now = straumr_base::time::now(clock.as_ref());
    let limits = Limits::listener(Arc::clone(&hall), Deadline::At(now), clock);
    let ended = Cancelled::ConnectionDeadline;
    assert_eq!(limits.sample(|| now).unwrap_err(), ended);
    hall.abort();
    assert_eq!(limits.deadline().unwrap_err(), ended);
    assert_eq!(limits.reason(), ended);
    assert_eq!(
        limits.sample(|| panic!("the end is known")).unwrap_err(),
        ended
    );
}

#[test]
fn an_abandoned_listener_task_never_asks_the_clock() {
    let clock = straumr_test_host::AskedClock::new(|| panic!("clock in teardown"));
    let limits = Limits::listener(Hall::detached(), Deadline::Never, clock.handle());
    assert_eq!(limits.reason(), Cancelled::Forced);
    assert!(matches!(
        limits.lost(),
        Some(crate::time::Halt::Over(Cancelled::Forced))
    ));
}
