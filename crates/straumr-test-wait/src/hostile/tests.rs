use super::*;

#[test]
fn both_panics_carry_payloads_that_panic_twice() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let (task, seen) = waker();
    let wake = catch_unwind(AssertUnwindSafe(|| task.wake_by_ref()));
    let end = catch_unwind(AssertUnwindSafe(|| drop(task)));
    for result in [wake, end] {
        let mut payload = result.unwrap_err();
        for _ in 0..2 {
            payload = catch_unwind(AssertUnwindSafe(|| drop(payload))).unwrap_err();
        }
        drop(payload);
    }
    assert_eq!(seen.counts(), (1, 1));
}
