use super::*;

/// What the drop does, short of the drop: the memory cannot be looked at after it.
#[test]
fn a_wipe_reaches_every_limb() {
    fn wipes_on_drop<T: straumr_base::wipe::ZeroizeOnDrop>(_: &T) {}
    let mut limbs = Limbs::copied(&[1, 2, Limb::MAX]);
    wipes_on_drop(&limbs.0);
    straumr_base::wipe::Zeroize::zeroize(&mut limbs.0);
    assert_eq!(*limbs, [0; 3]);
}
