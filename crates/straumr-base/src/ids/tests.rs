use super::*;

#[test]
fn exhausted_numbers_never_restart() {
    let last = Numbers::after(u64::MAX - 1);
    assert_eq!(last.last(), u64::MAX - 1);
    assert_eq!(last.issue("full").get(), u64::MAX);
    for _ in 0..2 {
        assert!(std::panic::catch_unwind(|| last.issue("full")).is_err());
        assert_eq!(last.last(), u64::MAX);
        assert_eq!(last.try_issue(), None);
    }
}
