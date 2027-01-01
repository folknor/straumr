use super::*;

/// The way that is taken after a fault gives the same as the plain power, whatever
/// it is blinded with.
#[test]
fn the_full_width_path_is_the_plain_power() {
    let two = crate::test_util::rsa_test_key_a();
    let three = super::super::fixtures::three_prime_key(b"full width");
    for key in [&two, &three] {
        for value in [0, 1, 2, u64::MAX] {
            let c = BoxedUint::from_u64(value);
            let plain = key.public.mont.pow(&c, &key.d);
            for salt in [[0; 16], [7; 16]].map(straumr_base::wipe::Zeroizing::new) {
                let pair = Blinder::draw(key, 3, &salt, &c).unwrap();
                let m = raw_private_full_width(key, &c, &pair);
                assert!(m == plain, "{value}");
            }
        }
    }
}
