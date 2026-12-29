// The limb layout and carry chain follow poly1305-donna via purecrypto (see NOTICE).
#[inline]
pub(super) fn multiply(h: [u64; 5], r: [u32; 5], s: [u32; 4]) -> [u32; 5] {
    let [h0, h1, h2, h3, h4] = h;
    let [r0, r1, r2, r3, r4] = r.map(u64::from);
    let [s1, s2, s3, s4] = s.map(u64::from);

    // h *= r mod 2¹³⁰−5 (schoolbook with the 5·r wrap-around terms)
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    carry([d0, d1, d2, d3, d4])
}

/// Partial carry propagation back into 26-bit limbs.
#[inline]
pub(super) fn carry([d0, d1, d2, d3, d4]: [u64; 5]) -> [u32; 5] {
    let mut c = d0 >> 26;
    let nh0 = (d0 as u32) & 0x03ff_ffff;
    let d1 = d1 + c;
    c = d1 >> 26;
    let nh1 = (d1 as u32) & 0x03ff_ffff;
    let d2 = d2 + c;
    c = d2 >> 26;
    let nh2 = (d2 as u32) & 0x03ff_ffff;
    let d3 = d3 + c;
    c = d3 >> 26;
    let nh3 = (d3 as u32) & 0x03ff_ffff;
    let d4 = d4 + c;
    c = d4 >> 26;
    let nh4 = (d4 as u32) & 0x03ff_ffff;
    let nh0 = nh0 as u64 + c * 5;
    let carry = (nh0 >> 26) as u32;
    [(nh0 as u32) & 0x03ff_ffff, nh1 + carry, nh2, nh3, nh4]
}
