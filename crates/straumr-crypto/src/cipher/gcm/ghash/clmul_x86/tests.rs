use super::*;

#[test]
fn table_reduction_uses_shared_mask() {
    if let Some(isa) = WideXmm::get() {
        let masks = crate::ct::barrier::count_masks(|| {
            let _ = ghash_table(isa, 1 << 127);
        });
        assert_eq!(masks, 1);
    }
}
