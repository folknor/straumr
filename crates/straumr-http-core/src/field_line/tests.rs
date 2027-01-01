use super::*;

#[test]
fn canonical_line_bounds() {
    let cap = (isize::MAX as usize).min(u32::MAX as usize);
    assert_eq!(field_layout(cap - 5, 1, 0, usize::MAX).unwrap().1, cap);
    for n in [cap - 4, u32::MAX as usize, isize::MAX as usize, usize::MAX] {
        assert!(field_layout(n, 1, 0, usize::MAX).is_err());
        assert!(field_layout(0, 1, n, usize::MAX).is_err());
    }
}
