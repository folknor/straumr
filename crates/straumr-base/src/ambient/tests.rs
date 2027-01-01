use super::*;

#[test]
fn work_apart_is_within_nothing_else_and_ends_with_a_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let around = within();
    apart(|| {
        let inner = within();
        assert_ne!(inner, around);
        // A poll and a read are parts of the work that makes them.
        assert_eq!(poll(within).0, inner);
        assert_eq!(listen(true, within).0, inner);
        let panic = || foreign(|| panic!("on purpose"));
        assert!(catch_unwind(AssertUnwindSafe(panic)).is_err());
        assert_eq!(within(), inner);
    });
    assert_eq!(within(), around);
}
