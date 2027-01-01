use super::*;

#[test]
fn counts_are_checked_before_any_progress() {
    for transfer in [Transfer::Read, Transfer::Write] {
        assert_eq!(transfer.check(7, usize::MAX).unwrap_err().offered, 7);
        assert_eq!(transfer.check(7, 7), Ok(7));
        assert_eq!(transfer.check(7, 0), Ok(0));
    }
}
