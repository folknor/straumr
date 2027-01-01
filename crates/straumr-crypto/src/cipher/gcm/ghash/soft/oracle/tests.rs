use super::*;

#[test]
fn product_and_reduction_use_shared_masks() {
    for x in [0, u128::MAX] {
        let masks = crate::ct::barrier::count_masks(|| {
            assert_eq!(bitwise(x, 1 << 127), x);
        });
        assert_eq!(masks, 2 * 128);
    }
}
