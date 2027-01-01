use super::*;

/// Absorbing and squeezing in arbitrary pieces must match feeding and
/// reading one byte at a time (the lane-at-a-time paths against the
/// byte-wise reference), for rates spanning 72 to 168 bytes.
#[test]
fn chunked_absorb_and_squeeze_match_bytewise() {
    let input: [u8; 700] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0xa5);
    struct Test;
    impl<const R: usize> Parameters<R> for Test {
        const DOMAIN: u8 = 0x1f;
    }
    fn check<const R: usize>(input: &[u8]) {
        let rate = R;
        let mut bytewise = Keccak::<Test, R>::new();
        for b in input {
            bytewise.update(core::slice::from_ref(b));
        }
        let mut bytewise = bytewise.finalize();
        let mut expect = [0u8; 600];
        for b in &mut expect {
            bytewise.squeeze(core::slice::from_mut(b));
        }

        for step in [1usize, 3, 7, 8, 13, 64, 167, 169, 600] {
            let mut k = Keccak::<Test, R>::new();
            for c in input.chunks(step) {
                k.update(c);
            }
            let mut k = k.finalize();
            let mut got = [0u8; 600];
            let pattern = [step, 5, 8, 1, 200];
            let mut sizes = pattern.iter().cycle();
            let mut rest = &mut got[..];
            while !rest.is_empty() {
                let n = (*sizes.next().unwrap()).min(rest.len());
                let (h, t) = rest.split_at_mut(n);
                k.squeeze(h);
                rest = t;
            }
            assert_eq!(got, expect, "rate {rate} step {step}");
        }
    }
    check::<72>(&input);
    check::<104>(&input);
    check::<136>(&input);
    check::<144>(&input);
    check::<168>(&input);
}
