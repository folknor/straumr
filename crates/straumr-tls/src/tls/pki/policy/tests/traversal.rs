use super::*;

#[test]
fn depth_limit_reserves_space_for_leaf_and_allows_shorter_paths() {
    let depth = crate::tls::pki::limits::VERIFY_LIMITS.depth;
    let chain = build_deep_chain(depth, &[], &[]);
    let mut roots = roots(&[]);
    assert_eq!(why(verify(&roots, &chain)), Fault::from(Reason::PathDepth));
    // Trust the topmost intermediate directly, so the remaining
    // path now has exactly the permitted number of certificates.
    roots.add_der(chain.last().unwrap().clone()).unwrap();
    verify(&roots, &chain).unwrap();
}
