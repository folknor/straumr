use super::*;

#[test]
fn idle_index_retention() {
    assert!(release_roots(0));
    assert!(!release_roots(usize::MAX));
}
