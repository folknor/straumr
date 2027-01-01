use crate::ct::barrier::mask_from_bit_u128;

/// GF(2¹²⁸) reduction constant `R = 11100001 ‖ 0¹²⁰` in the GCM bit ordering.
const R: u128 = 0xe1000000000000000000000000000000;

/// Multiplies two field elements in GF(2¹²⁸) using the GCM bit convention,
/// in constant time (128 fixed iterations, no branches or table lookups).
pub(in crate::cipher) fn bitwise(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    let mut i = 0;
    while i < 128 {
        // GCM bit i of x is u128 bit (127 - i): process from the left.
        let xi = (x >> (127 - i)) & 1;
        z ^= mask_from_bit_u128(xi).wide() & v;
        // Shift v right (toward GCM bit 127); reduce if the bit shifted out set.
        let lsb = v & 1;
        v >>= 1;
        v ^= mask_from_bit_u128(lsb).wide() & R;
        i += 1;
    }
    z
}

#[test]
fn product_and_reduction_use_shared_masks() {
    for x in [0, u128::MAX] {
        let masks = crate::ct::barrier::count_masks(|| {
            assert_eq!(bitwise(x, 1 << 127), x);
        });
        assert_eq!(masks, 2 * 128);
    }
}
