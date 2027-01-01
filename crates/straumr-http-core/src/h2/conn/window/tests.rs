use super::*;

#[test]
fn credit_goes_back_at_a_third_of_the_window() {
    assert!(!credit_is_due(33_332, 100_000, 66_668));
    assert!(credit_is_due(33_333, 100_000, 66_667));
    // The peer has no more left than this gives back.
    assert!(!credit_is_due(10, 100_000, 11));
    assert!(credit_is_due(10, 100_000, 10));
    assert!(credit_is_due(1, 100_000, 0));
    assert!(!credit_is_due(0, 100_000, 0));
}

#[test]
fn a_reduced_stream_must_repay_its_debt_before_sending() {
    let old = WindowSize::new(10).unwrap();
    let new = WindowSize::new(2).unwrap();
    let mut window = SendWindow::new(old);
    window.debit(7);
    window.shift(old, old, new).unwrap();
    assert_eq!(window.available(), 0);
    let paid = window.credit(Increment::new(5).unwrap()).unwrap();
    assert_eq!(paid.available(), 0);
    assert_eq!(
        paid.credit(Increment::new(1).unwrap()).unwrap().available(),
        1
    );
}

#[test]
fn exhausted_windows_refuse_overrun_without_wrapping() {
    let max = WindowSize::new(frame::MAX_WINDOW).unwrap();
    let full = SendWindow::new(max);
    assert_eq!(
        full.credit(Increment::new(1).unwrap()).unwrap_err(),
        ConnErrorKind::FlowControl
    );
    let mut empty = ReceiveWindow::new(max);
    empty.receive(max.value()).unwrap();
    assert_eq!(empty.receive(1), Err(ConnErrorKind::FlowControl));
    assert_eq!(empty.left(), 0);
    assert_eq!(empty.release(0, max), None);
    assert_eq!(
        empty.release(max.value(), max),
        Some(Increment::new(frame::MAX_WINDOW).unwrap())
    );
    assert_eq!(empty.left(), max.value());
}
