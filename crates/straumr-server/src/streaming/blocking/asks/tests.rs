use super::*;

#[test]
fn duplicate_wait_preserves_the_original() {
    let cell = ParkCell::default();
    assert!(cell.wait::<()>(Ask::called()).is_pending());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || cell.wait::<()>(Ask::called())
        ))
        .is_err()
    );
    assert!(cell.take().is_some());
    assert!(cell.take().is_none());
}
